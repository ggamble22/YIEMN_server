//! Shared, cheaply-clonable application state.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use metrics_exporter_prometheus::PrometheusHandle;
use tokio::sync::Semaphore;

use crate::{
    auth::{jwt::JwtKeys, password::PasswordService},
    config::Config,
    media::{Moderator, PhotoStore},
    middleware::rate_limit::RateLimiter,
    repo::Repo,
};

/// Wrong admin tokens allowed per IP per minute before it's blocked.
pub const ADMIN_FAILURES_PER_MINUTE: u32 = 10;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub repo: Arc<dyn Repo>,
    pub jwt: Arc<JwtKeys>,
    pub passwords: Arc<PasswordService>,
    pub limiter: Arc<RateLimiter>,
    /// Wrong admin tokens per client IP: blocks guessing.
    pub admin_failures: Arc<RateLimiter>,
    pub photos: Arc<dyn PhotoStore>,
    pub moderator: Arc<dyn Moderator>,
    /// Bounds concurrent image decodes (CPU + memory heavy).
    pub photo_jobs: Arc<Semaphore>,
    pub started_at: DateTime<Utc>,
    /// This instance's metrics, for the admin dashboard. `None` in tests.
    pub metrics: Option<PrometheusHandle>,
}

impl AppState {
    pub fn new(
        config: Config,
        repo: Arc<dyn Repo>,
        photos: Arc<dyn PhotoStore>,
        moderator: Arc<dyn Moderator>,
    ) -> anyhow::Result<Self> {
        let jwt = JwtKeys::new(
            &config.jwt_secret,
            &config.jwt_issuer,
            config.access_token_ttl_secs,
        );
        let passwords = PasswordService::new(config.max_concurrent_hashes)?;
        let limiter = RateLimiter::per_minute(config.rate_limit_per_minute);
        let photo_jobs = Semaphore::new(config.max_concurrent_photo_jobs.max(1));
        Ok(Self {
            config: Arc::new(config),
            repo,
            jwt: Arc::new(jwt),
            passwords: Arc::new(passwords),
            limiter: Arc::new(limiter),
            admin_failures: Arc::new(RateLimiter::per_minute(ADMIN_FAILURES_PER_MINUTE)),
            photos,
            moderator,
            photo_jobs: Arc::new(photo_jobs),
            started_at: Utc::now(),
            metrics: None,
        })
    }
}
