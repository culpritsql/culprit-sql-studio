//! Shared HTTP policy for direct store and recovery adapters.
use chrono::{DateTime, Utc};
use culprit_model::error::{FailureClass, HttpFailure};
use std::time::Duration;
use ureq::http::Response;

/// The adapter validates its endpoint before choosing whether to permit HTTP.
pub fn direct_agent(https_only: bool, timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(https_only)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .build()
        .into()
}

/// Classify a rejection at receipt so a date-form Retry-After uses the same clock as its response.
pub fn rejection_class<T>(response: &Response<T>, received_at: DateTime<Utc>) -> FailureClass {
    let retry_after = response.headers().get("Retry-After").and_then(|value| value.to_str().ok());
    FailureClass::Http(HttpFailure::classify(response.status().as_u16(), retry_after, received_at))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentialed_adapter_agents_never_follow_redirects_or_use_an_ambient_proxy() {
        let timeout = Duration::from_secs(3);
        for https_only in [true, false] {
            let agent = direct_agent(https_only, timeout);
            let config = agent.config();
            assert_eq!(config.https_only(), https_only);
            assert!(config.proxy().is_none());
            assert_eq!(config.max_redirects(), 0);
            assert!(!config.http_status_as_error());
            assert_eq!(config.timeouts().global, Some(timeout));
        }
    }

    #[test]
    fn retry_after_and_http_authentication_keep_the_model_classification() {
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        let received_at = DateTime::parse_from_rfc2822("Sun, 06 Nov 1994 08:49:30 +0000").unwrap().with_timezone(&Utc);
        for (status, header, expected) in [
            (429, "17", HttpFailure::Throttled { retry_after_seconds: Some(17) }),
            (429, date, HttpFailure::Throttled { retry_after_seconds: Some(7) }),
            (401, "17", HttpFailure::Authentication),
        ] {
            let response = Response::builder().status(status).header("Retry-After", header).body(()).unwrap();
            assert_eq!(rejection_class(&response, received_at), FailureClass::Http(expected));
        }
    }
}
