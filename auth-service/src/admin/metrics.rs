//! Turn this instance's Prometheus text output into a few dashboard numbers.

use std::collections::BTreeMap;

use serde::Serialize;

#[derive(Debug, Default, PartialEq, Serialize)]
pub struct MetricsSummary {
    pub requests_total: f64,
    /// Requests by status class: `"2xx"`, `"4xx"`, `"5xx"`, …
    pub requests_by_class: BTreeMap<String, f64>,
    pub signups: f64,
    pub logins: f64,
    pub login_failures: f64,
    pub rate_limited: f64,
    pub refresh_reuse_detected: f64,
    pub photo_uploads: f64,
    pub photo_uploads_rejected: f64,
    pub admin_auth_failures: f64,
}

/// Parse Prometheus exposition text. Unknown lines are ignored.
pub fn summarize(text: &str) -> MetricsSummary {
    let mut m = MetricsSummary::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((series, value)) = line.rsplit_once(' ') else {
            continue;
        };
        let Ok(value) = value.parse::<f64>() else {
            continue;
        };
        let (name, labels) = match series.split_once('{') {
            Some((name, rest)) => (name, rest.trim_end_matches('}')),
            None => (series, ""),
        };
        match name {
            "http_requests_total" => {
                m.requests_total += value;
                if let Some(status) = label(labels, "status") {
                    let class = format!("{}xx", status.chars().next().unwrap_or('?'));
                    *m.requests_by_class.entry(class).or_default() += value;
                }
            }
            "auth_signups_total" => m.signups += value,
            "auth_logins_total" => m.logins += value,
            "auth_login_failures_total" => m.login_failures += value,
            "auth_rate_limited_total" => m.rate_limited += value,
            "auth_refresh_reuse_detected_total" => m.refresh_reuse_detected += value,
            "photo_uploads_total" => m.photo_uploads += value,
            "photo_uploads_rejected_total" => m.photo_uploads_rejected += value,
            "admin_auth_failures_total" => m.admin_auth_failures += value,
            _ => {}
        }
    }
    m
}

/// Value of `key` in a label set like `method="GET",status="200"`.
fn label<'a>(labels: &'a str, key: &str) -> Option<&'a str> {
    labels.split(',').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k.trim() == key).then(|| v.trim().trim_matches('"'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_counters() {
        let text = r#"
# TYPE http_requests_total counter
http_requests_total{method="GET",path="/healthz",status="200"} 10
http_requests_total{method="POST",path="/v1/auth/login",status="401"} 3
http_requests_total{method="POST",path="/v1/auth/login",status="200"} 2
http_requests_total{method="GET",path="/x",status="503"} 1
auth_logins_total 2
auth_login_failures_total 3
http_request_duration_seconds_bucket{le="0.005"} 7
"#;
        let m = summarize(text);
        assert_eq!(m.requests_total, 16.0);
        assert_eq!(m.requests_by_class["2xx"], 12.0);
        assert_eq!(m.requests_by_class["4xx"], 3.0);
        assert_eq!(m.requests_by_class["5xx"], 1.0);
        assert_eq!((m.logins, m.login_failures), (2.0, 3.0));
    }

    #[test]
    fn ignores_garbage() {
        assert_eq!(
            summarize("nonsense\n\n# comment\nfoo bar"),
            MetricsSummary::default()
        );
    }
}
