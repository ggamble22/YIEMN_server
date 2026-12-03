//! HTTPS (TLS) setup.
//!
//! Three modes, chosen by config:
//! - **Off**: plain HTTP. Right when something in front terminates TLS
//!   (the Kubernetes ingress, a cloud load balancer).
//! - **Files**: serve HTTPS with a PEM certificate chain + private key from
//!   disk (e.g. Let's Encrypt, or a Kubernetes TLS secret mounted as files).
//! - **Self-signed**: generate a throwaway certificate at startup. Local
//!   development only: browsers will warn, and every restart makes a new one.

use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use anyhow::Context;
use axum_server::tls_rustls::RustlsConfig;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsMode {
    Off,
    Files { cert: PathBuf, key: PathBuf },
    SelfSigned { hosts: Vec<String> },
}

impl TlsMode {
    pub fn is_enabled(&self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Build the rustls server config, or `None` for plain HTTP.
pub async fn server_config(mode: &TlsMode) -> anyhow::Result<Option<RustlsConfig>> {
    if !mode.is_enabled() {
        return Ok(None);
    }
    // Several crates in the tree pull in rustls; pick one crypto backend
    // explicitly so rustls never has to guess. Err = already installed: fine.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let config =
        match mode {
            TlsMode::Off => unreachable!(),
            TlsMode::Files { cert, key } => RustlsConfig::from_pem_file(cert, key)
                .await
                .with_context(|| {
                    format!(
                        "loading TLS certificate `{}` / key `{}`",
                        cert.display(),
                        key.display()
                    )
                })?,
            TlsMode::SelfSigned { hosts } => {
                let (cert_pem, key_pem) = self_signed_pem(hosts)?;
                RustlsConfig::from_pem(cert_pem.into_bytes(), key_pem.into_bytes())
                    .await
                    .context("loading generated self-signed certificate")?
            }
        };
    Ok(Some(config))
}

/// Watch the certificate and key files and load new ones without a restart
/// (Let's Encrypt renewals, rotated Kubernetes secrets). Checks every
/// `every`; if a reload fails, keeps serving the previous certificate and
/// tries again next time.
pub fn spawn_reloader(config: RustlsConfig, cert: PathBuf, key: PathBuf, every: Duration) {
    tokio::spawn(async move {
        let mut loaded = modified(&cert, &key).await;
        let mut tick = tokio::time::interval(every);
        tick.tick().await; // the first tick fires immediately
        loop {
            tick.tick().await;
            let current = modified(&cert, &key).await;
            if current.is_none() || current == loaded {
                continue;
            }
            // Give whoever is writing the files a moment to finish both.
            tokio::time::sleep(every.min(Duration::from_secs(2))).await;
            match config.reload_from_pem_file(&cert, &key).await {
                Ok(()) => {
                    loaded = modified(&cert, &key).await;
                    tracing::info!(cert = %cert.display(), "reloaded TLS certificate");
                }
                Err(err) => tracing::error!(
                    error = %err,
                    "failed to reload TLS certificate; still serving the previous one"
                ),
            }
        }
    });
}

async fn modified(cert: &Path, key: &Path) -> Option<(SystemTime, SystemTime)> {
    let cert = tokio::fs::metadata(cert).await.ok()?.modified().ok()?;
    let key = tokio::fs::metadata(key).await.ok()?.modified().ok()?;
    Some((cert, key))
}

/// Generate a self-signed certificate valid for `hosts`. Returns `(cert, key)` as PEM.
pub fn self_signed_pem(hosts: &[String]) -> anyhow::Result<(String, String)> {
    let certified = rcgen::generate_simple_self_signed(hosts.to_vec())
        .context("generating self-signed certificate")?;
    Ok((certified.cert.pem(), certified.key_pair.serialize_pem()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_pem_pair() {
        let (cert, key) = self_signed_pem(&["localhost".into(), "127.0.0.1".into()]).unwrap();
        assert!(cert.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(key.contains("PRIVATE KEY-----"));
    }

    #[tokio::test]
    async fn off_means_plain_http() {
        assert!(server_config(&TlsMode::Off).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn reloads_changed_certificate_files() {
        let dir = std::env::temp_dir().join(format!("tls-reload-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("tls.crt"), dir.join("tls.key"));
        let write_pair = || {
            let (c, k) = self_signed_pem(&["localhost".into()]).unwrap();
            std::fs::write(&cert, c).unwrap();
            std::fs::write(&key, k).unwrap();
        };

        write_pair();
        let mode = TlsMode::Files {
            cert: cert.clone(),
            key: key.clone(),
        };
        let config = server_config(&mode).await.unwrap().unwrap();
        let before = config.get_inner();
        spawn_reloader(
            config.clone(),
            cert.clone(),
            key.clone(),
            Duration::from_millis(50),
        );

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            std::sync::Arc::ptr_eq(&before, &config.get_inner()),
            "unchanged files: no reload"
        );

        write_pair(); // "renewal"
        let mut reloaded = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if !std::sync::Arc::ptr_eq(&before, &config.get_inner()) {
                reloaded = true;
                break;
            }
        }
        assert!(reloaded, "new certificate files are picked up");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn self_signed_config_loads() {
        let mode = TlsMode::SelfSigned {
            hosts: vec!["localhost".into()],
        };
        assert!(server_config(&mode).await.unwrap().is_some());
    }
}
