//! User accounts + authentication service.
//!
//! The crate is a library so the HTTP app can be built in-process by
//! integration tests (see `tests/api.rs`); `main.rs` is a thin launcher.

pub mod admin;
pub mod auth;
pub mod aws;
pub mod config;
pub mod error;
pub mod media;
pub mod middleware;
pub mod models;
pub mod observability;
pub mod repo;
pub mod routes;
pub mod state;
pub mod tls;
pub mod validate;

use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::{Method, header},
    middleware as axum_mw,
    routing::{get, post, put},
};
use tower::ServiceBuilder;
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    timeout::TimeoutLayer,
    trace::TraceLayer,
};

use crate::state::AppState;

/// Maximum accepted request body. Auth payloads are tiny; this blocks abuse.
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Build the public HTTP application.
#[allow(deprecated)] // `TimeoutLayer::new` is deprecated in newer tower-http patch releases.
pub fn app(state: AppState) -> Router {
    // Unauthenticated, credential-accepting endpoints are rate limited per client IP.
    let auth_routes = Router::new()
        .route("/signup", post(routes::auth::signup))
        .route("/login", post(routes::auth::login))
        .route("/refresh", post(routes::auth::refresh))
        .route_layer(axum_mw::from_fn_with_state(
            state.clone(),
            middleware::rate_limit::rate_limit,
        ))
        .route("/logout", post(routes::auth::logout))
        .route("/logout-all", post(routes::auth::logout_all));

    let user_routes = Router::new()
        .route(
            "/me",
            get(routes::users::me).patch(routes::users::update_me),
        )
        .route("/icons", get(routes::users::icons))
        .route(
            "/me/photo",
            // Route-level limit overrides the small global one below.
            put(routes::users::upload_photo)
                .layer(DefaultBodyLimit::max(state.config.photo_max_bytes)),
        );

    let mut api_v1 = Router::new()
        .nest("/auth", auth_routes)
        .nest("/users", user_routes)
        .route("/photos/{*key}", get(routes::users::get_photo));
    let admin_public = state.config.admin_public;
    if admin_public {
        api_v1 = api_v1.nest("/admin", admin_api());
    }

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(state.config.cors_allowed_origins.clone()))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::OPTIONS,
        ])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);

    let mut public = Router::new()
        .route("/healthz", get(routes::health::healthz))
        .route("/readyz", get(routes::health::readyz))
        .nest("/v1", api_v1);
    if admin_public {
        // Opt-in (ADMIN_PUBLIC=true): the dashboard on the public HTTPS port.
        public = public.route("/admin", get(admin::page));
    }
    public
        // route_layer so the matched route template (not the raw path) is the metric label.
        .route_layer(axum_mw::from_fn(middleware::metrics::track_metrics))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(
            ServiceBuilder::new()
                .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
                .layer(TraceLayer::new_for_http())
                .layer(PropagateRequestIdLayer::x_request_id())
                .layer(TimeoutLayer::new(state.config.request_timeout))
                .layer(cors),
        )
        .with_state(state)
}

/// Build the internal-only HTTP application (the `METRICS_ADDR` port, 9090 by
/// default): Prometheus metrics and the admin dashboard. This port is never
/// exposed through the public ingress; reach it locally or with
/// `kubectl port-forward`.
#[allow(deprecated)] // see `app`
pub fn internal_app(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(admin::prometheus))
        .route("/admin", get(admin::page))
        .nest("/v1/admin", admin_api())
        // So photo icons with relative URLs also show in the dashboard.
        .route("/v1/photos/{*key}", get(routes::users::get_photo))
        .layer(
            ServiceBuilder::new()
                .layer(TraceLayer::new_for_http())
                .layer(TimeoutLayer::new(state.config.request_timeout)),
        )
        .with_state(state)
}

fn admin_api() -> Router<AppState> {
    Router::new()
        .route("/status", get(admin::status))
        .route("/users", get(admin::users))
        .route("/users/{id}", get(admin::user_detail))
}
