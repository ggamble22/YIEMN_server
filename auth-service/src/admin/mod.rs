//! Admin dashboard: a read-only view of server status and stored accounts.
//!
//! Served on the internal port only (see `crate::internal_app`):
//! - `GET /admin` serves the dashboard page (`index.html`).
//! - `GET /v1/admin/*` is its JSON API, protected by `ADMIN_TOKEN`.
//!
//! The dashboard is disabled (404) unless `ADMIN_TOKEN` is set. Secrets
//! never leave the server: no password hashes, no refresh-token hashes.

pub mod metrics;

use std::time::Instant;

use axum::{
    Json,
    extract::{FromRequestParts, Path, Query, State},
    http::{HeaderValue, header, request::Parts},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    config::{PhotoModeration, PhotoStorage, StorageBackend},
    error::ApiError,
    middleware::rate_limit::client_ip,
    models::{PublicUser, Session},
    state::AppState,
    tls::TlsMode,
    validate,
};

const PAGE: &str = include_str!("index.html");
const MAX_PAGE_SIZE: usize = 200;

// ---------- auth ----------

/// Requires `Authorization: Bearer <ADMIN_TOKEN>`.
pub struct AdminAuth;

impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let expected = state
            .config
            .admin_token
            .as_deref()
            .ok_or(ApiError::NotFound)?;
        let ip = client_ip(
            &parts.headers,
            &parts.extensions,
            state.config.trust_forwarded_for,
        );
        if ip.is_some_and(|ip| state.admin_failures.is_blocked(ip)) {
            return Err(ApiError::TooManyRequests);
        }
        let presented = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        if presented.as_bytes().ct_eq(expected.as_bytes()).into() {
            // Audit trail: who looked at what, and when.
            tracing::info!(path = %parts.uri.path(), "admin API access");
            Ok(Self)
        } else {
            ::metrics::counter!("admin_auth_failures_total").increment(1);
            tracing::warn!(ip = ?ip, path = %parts.uri.path(), "wrong admin token");
            if let Some(ip) = ip {
                state.admin_failures.check(ip); // count the failure
            }
            Err(ApiError::Unauthorized)
        }
    }
}

// ---------- metrics ----------

/// GET /metrics — Prometheus scrape endpoint.
pub async fn prometheus(State(st): State<AppState>) -> Response {
    match &st.metrics {
        Some(handle) => handle.render().into_response(),
        None => ApiError::NotFound.into_response(),
    }
}

// ---------- page ----------

/// GET /admin — the dashboard page. It holds no data itself; it asks for the
/// admin token and then calls the JSON API.
pub async fn page(State(st): State<AppState>) -> Result<Response, ApiError> {
    if st.config.admin_token.is_none() {
        return Err(ApiError::NotFound);
    }
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
                     connect-src 'self'; img-src 'self' https: data:; frame-ancestors 'none'; \
                     base-uri 'none'; form-action 'none'",
                ),
            ),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        PAGE,
    )
        .into_response())
}

// ---------- status ----------

/// GET /v1/admin/status
pub async fn status(State(st): State<AppState>, _: AdminAuth) -> Json<Value> {
    let started = Instant::now();
    let ping = st.repo.ping().await;
    let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
    let stats = match st.repo.stats().await {
        Ok(stats) => Some(stats),
        Err(err) => {
            tracing::warn!(error = %err, "storage stats unavailable");
            None
        }
    };
    let now = Utc::now();
    let cfg = &st.config;

    Json(json!({
        "service": "auth-service",
        "version": env!("CARGO_PKG_VERSION"),
        "now": now,
        "started_at": st.started_at,
        "uptime_secs": (now - st.started_at).num_seconds(),
        "database": {
            "backend": match cfg.storage {
                StorageBackend::DynamoDb => "dynamodb",
                StorageBackend::Memory => "memory",
            },
            "table": cfg.dynamodb_table,
            "reachable": ping.is_ok(),
            "error": ping.err().map(|e| e.to_string()),
            "latency_ms": (latency_ms * 10.0).round() / 10.0,
            "stats": stats,
        },
        "config": {
            "tls": match &cfg.tls {
                TlsMode::Off => "off",
                TlsMode::Files { .. } => "certificate",
                TlsMode::SelfSigned { .. } => "self-signed",
            },
            "bind_addr": cfg.bind_addr.to_string(),
            "photo_storage": match cfg.photo_storage {
                PhotoStorage::S3 => "s3",
                PhotoStorage::Memory => "memory",
            },
            "photo_moderation": match cfg.photo_moderation {
                PhotoModeration::Rekognition => "rekognition",
                PhotoModeration::Off => "off",
            },
            "photo_icon_roles": cfg.photo_icon_roles,
            "rate_limit_per_minute": cfg.rate_limit_per_minute,
            "access_token_ttl_secs": cfg.access_token_ttl_secs,
            "refresh_token_ttl_secs": cfg.refresh_token_ttl_secs,
        },
        // Counters since this instance started. With several replicas, each
        // reports its own; use Prometheus for fleet-wide numbers.
        "metrics": st.metrics.as_ref().map(|h| metrics::summarize(&h.render())),
    }))
}

// ---------- users ----------

#[derive(Deserialize)]
pub struct UsersQuery {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<String>,
    /// Exact email lookup (case-insensitive).
    #[serde(default)]
    pub email: Option<String>,
    /// Exact user-id lookup.
    #[serde(default)]
    pub id: Option<String>,
}

#[derive(Serialize)]
pub struct UsersResponse {
    pub users: Vec<PublicUser>,
    pub next_cursor: Option<String>,
}

/// GET /v1/admin/users?limit=&cursor= — browse; or `?email=` / `?id=` to look one up.
pub async fn users(
    State(st): State<AppState>,
    _: AdminAuth,
    Query(q): Query<UsersQuery>,
) -> Result<Json<UsersResponse>, ApiError> {
    let base = &st.config.photo_public_base_url;
    let single = |user: Option<crate::models::User>| UsersResponse {
        users: user.iter().map(|u| PublicUser::new(u, base)).collect(),
        next_cursor: None,
    };

    if let Some(email) = q.email.as_deref().filter(|e| !e.trim().is_empty()) {
        let user = st
            .repo
            .get_user_by_email(&validate::normalize_email(email))
            .await?;
        return Ok(Json(single(user)));
    }
    if let Some(id) = q.id.as_deref().filter(|i| !i.trim().is_empty()) {
        let id = Uuid::parse_str(id.trim())
            .map_err(|_| ApiError::Validation("id is not a valid user id".into()))?;
        return Ok(Json(single(st.repo.get_user(id).await?)));
    }

    let limit = q.limit.unwrap_or(50).clamp(1, MAX_PAGE_SIZE);
    let page = st.repo.list_users(limit, q.cursor.as_deref()).await?;
    Ok(Json(UsersResponse {
        users: page
            .users
            .iter()
            .map(|u| PublicUser::new(u, base))
            .collect(),
        next_cursor: page.next_cursor,
    }))
}

#[derive(Serialize)]
pub struct AdminSession {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub expired: bool,
    pub user_agent: Option<String>,
}

impl AdminSession {
    fn new(s: &Session, now: DateTime<Utc>) -> Self {
        Self {
            id: s.id,
            created_at: s.created_at,
            expires_at: s.expires_at,
            expired: s.expires_at <= now,
            user_agent: s.user_agent.clone(),
        }
    }
}

#[derive(Serialize)]
pub struct UserDetail {
    pub user: PublicUser,
    pub sessions: Vec<AdminSession>,
}

/// GET /v1/admin/users/{id} — one user plus their signed-in devices.
pub async fn user_detail(
    State(st): State<AppState>,
    _: AdminAuth,
    Path(id): Path<String>,
) -> Result<Json<UserDetail>, ApiError> {
    let id = Uuid::parse_str(&id).map_err(|_| ApiError::NotFound)?;
    let user = st.repo.get_user(id).await?.ok_or(ApiError::NotFound)?;
    let now = Utc::now();
    let sessions = st
        .repo
        .list_sessions(id)
        .await?
        .iter()
        .map(|s| AdminSession::new(s, now))
        .collect();
    Ok(Json(UserDetail {
        user: PublicUser::new(&user, &st.config.photo_public_base_url),
        sessions,
    }))
}
