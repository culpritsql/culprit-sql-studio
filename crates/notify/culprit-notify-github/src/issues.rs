use super::{SINK_KIND, receipt};
use culprit_model::Secret;
use culprit_model::{
    Error, ErrorCode, Result,
    error::{FailureClass, HttpFailure},
    format, i18n, key, t,
};
use culprit_notify::{
    HttpMethod, MAX_ALERT_RESPONSE_BYTES, NotificationTransport, ObservedHttpResponse, OutboundHttpRequest,
    ResponseBodyError, SinkDeliveryReceipt,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

pub(super) const ALERT_LABEL: &str = "culprit";
const ALERT_LABEL_COLOR: &str = "1d76db";
const MAX_OPEN_ISSUES: usize = 100;
pub(super) const MAX_OPEN_PAGES: usize = 20;
const LIST_RESPONSE_BYTES: usize = 20 * 1024 * 1024;
const ISSUE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
struct IssueCandidate {
    number: u64,
    // A null body is a valid issue. A missing body makes the lookup inconclusive.
    #[serde(deserialize_with = "Option::deserialize")]
    body: Option<String>,
    pull_request: Option<serde::de::IgnoredAny>,
}

pub(super) struct GitHubIssues<'a> {
    repository: String,
    token: Secret,
    transport: &'a dyn NotificationTransport,
    cancellation: &'a CancellationToken,
}

impl<'a> GitHubIssues<'a> {
    pub(super) fn new(
        repository: String,
        token: Secret,
        transport: &'a dyn NotificationTransport,
        cancellation: &'a CancellationToken,
    ) -> Self {
        Self { repository, token, transport, cancellation }
    }

    pub(super) async fn find_open(&self, marker: &str) -> Result<Option<u64>> {
        for page in 1..=MAX_OPEN_PAGES {
            let path = if page == 1 {
                format!("issues?state=open&labels={ALERT_LABEL}&per_page={MAX_OPEN_ISSUES}")
            } else {
                format!("issues?state=open&labels={ALERT_LABEL}&per_page={MAX_OPEN_ISSUES}&page={page}")
            };
            let response = self.request(HttpMethod::Get, &path, None, LIST_RESPONSE_BYTES).await?;
            let failure = response.http_failure();
            if response.status != 403
                && let (HttpFailure::Throttled { .. }, Err(body_failure)) = (failure, &response.body)
            {
                return Err(list_body_error(*body_failure).with_class(FailureClass::Http(failure)));
            }
            expect_status(&response, 200)?;
            let body = response.body.map_err(list_body_error)?;
            let issues: Vec<IssueCandidate> = serde_json::from_slice(&body)
                .map_err(|_| Error::new(ErrorCode::QueryFailed, t!("notify.github.invalid_list")))?;
            if let Some(issue) = issues.iter().find(|issue| {
                issue.pull_request.is_none()
                    && issue.body.as_deref().and_then(|body| body.lines().next()) == Some(marker)
            }) {
                return Ok(Some(issue.number));
            }
            if issues.len() < MAX_OPEN_ISSUES {
                return Ok(None);
            }
        }
        Err(Error::new(
            ErrorCode::QueryFailed,
            t!(
                "notify.github.lookup_limit",
                label = ALERT_LABEL,
                limit = format::count((MAX_OPEN_ISSUES * MAX_OPEN_PAGES) as f64)
            ),
        ))
    }

    pub(super) async fn comment(&self, number: u64, said: &str) -> Result<()> {
        let path = format!("issues/{number}/comments");
        let comment = json!({ "body": said });
        let response = self.request(HttpMethod::Post, &path, Some(&comment), ISSUE_RESPONSE_BYTES).await?;
        expect_status(&response, 201)
    }

    /// A closed issue looks as if the trouble were over. `said` stands below it if it isn't.
    pub(super) async fn close(&self, number: u64, said: Option<&str>) -> Result<()> {
        if let Some(said) = said {
            self.comment(number, said).await?;
        }
        let reason = if said.is_some() { "not_planned" } else { "completed" };
        let payload = json!({ "state": "closed", "state_reason": reason });
        let response =
            self.request(HttpMethod::Patch, &format!("issues/{number}"), Some(&payload), ISSUE_RESPONSE_BYTES).await?;
        expect_status(&response, 200)?;
        response.into_complete().map(|_| ())
    }

    async fn prepare_label(&self) -> Result<()> {
        // User tokens need the repository's push verdict even when they can edit labels.
        // GitHub identifies installation tokens by ghs_; their Issues write grant authorizes creation.
        let installation = self.token.expose_secret().starts_with("ghs_");
        if !installation {
            self.require_user_push().await?;
        }
        let path = format!("labels/{ALERT_LABEL}");
        let current = self.request(HttpMethod::Get, &path, None, MAX_ALERT_RESPONSE_BYTES).await?;
        if current.status == 404 {
            let payload = json!({ "name": ALERT_LABEL, "color": ALERT_LABEL_COLOR });
            let created = self.request(HttpMethod::Post, "labels", Some(&payload), MAX_ALERT_RESPONSE_BYTES).await?;
            expect_operation_status(&created, 201, key!("notify.github.label_creation_failed"))?;
            active_label_name(created)?;
        } else {
            expect_operation_status(&current, 200, key!("notify.github.label_read_failed"))?;
            let name = active_label_name(current)?;
            if installation {
                let payload = json!({ "new_name": name });
                let verified = self.request(HttpMethod::Patch, &path, Some(&payload), MAX_ALERT_RESPONSE_BYTES).await?;
                expect_operation_status(&verified, 200, key!("notify.github.label_access"))?;
                active_label_name(verified)?;
            }
        }
        Ok(())
    }

    async fn require_user_push(&self) -> Result<()> {
        let response = self.request(HttpMethod::Get, "", None, MAX_ALERT_RESPONSE_BYTES).await?;
        expect_operation_status(&response, 200, key!("notify.github.repository_access"))?;
        let repository: Value = serde_json::from_slice(&response.into_complete()?.body).unwrap_or(Value::Null);
        if repository.pointer("/permissions/push").and_then(Value::as_bool) != Some(true) {
            return Err(Error::new(ErrorCode::PermissionDenied, t!("notify.github.push_required")));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) async fn create(&self, payload: &Value) -> Result<SinkDeliveryReceipt> {
        self.create_cached(payload, false).await.map(|(receipt, _)| receipt)
    }

    pub(super) async fn create_cached(
        &self,
        payload: &Value,
        label_ready: bool,
    ) -> Result<(SinkDeliveryReceipt, bool)> {
        if !label_ready {
            self.prepare_label().await?;
        }
        let response = self.request(HttpMethod::Post, "issues", Some(payload), ISSUE_RESPONSE_BYTES).await?;
        expect_operation_status(&response, 201, key!("notify.github.issue_creation_failed"))?;
        // Creation has committed. Even a failed repair must not requeue the POST.
        let issue: Value =
            response.body.ok().and_then(|body| serde_json::from_slice(&body).ok()).unwrap_or(Value::Null);
        let Some(number) = issue["number"].as_u64().filter(|n| *n > 0) else {
            return Ok((
                receipt(response.status, None, Some(t!("notify.github.created_unknown", label = ALERT_LABEL))),
                false,
            ));
        };
        let attached = has_alert_label(&issue["labels"]);
        let warning = if attached || self.add_alert_label(number).await {
            None
        } else {
            Some(t!("notify.github.repair_label", number = number.to_string(), label = ALERT_LABEL))
        };
        Ok((receipt(response.status, Some(number), warning), attached))
    }

    async fn add_alert_label(&self, number: u64) -> bool {
        // Add only the correlation label. Other repository and configured issue labels belong to the operator.
        let path = format!("issues/{number}/labels");
        let payload = json!({ "labels": [ALERT_LABEL] });
        let result = self.request(HttpMethod::Post, &path, Some(&payload), ISSUE_RESPONSE_BYTES).await;
        result.is_ok_and(|response| {
            response.status == 200
                && response.body.is_ok_and(|body| {
                    serde_json::from_slice::<Value>(&body).is_ok_and(|labels| has_alert_label(&labels))
                })
        })
    }

    async fn request(
        &self,
        method: HttpMethod,
        path: &str,
        payload: Option<&Value>,
        max_response_bytes: usize,
    ) -> Result<ObservedHttpResponse> {
        let url = if path.is_empty() { self.repository.clone() } else { format!("{}/{path}", self.repository) };
        let body = payload
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|_| Error::internal(t!("notify.delivery.encode_failed")))?;
        self.transport
            .send_http_observed(
                OutboundHttpRequest {
                    method,
                    url: url.into(),
                    headers: vec![
                        ("Authorization", Secret::new(format!("Bearer {}", self.token.expose_secret()))),
                        ("Accept", "application/vnd.github+json".into()),
                        ("X-GitHub-Api-Version", "2022-11-28".into()),
                        ("Content-Type", "application/json".into()),
                    ],
                    body: body.map(Secret::new),
                    max_response_bytes,
                },
                self.cancellation,
            )
            .await
            .map(|response| response.bounded(max_response_bytes))
    }
}

fn list_body_error(failure: ResponseBodyError) -> Error {
    match failure {
        ResponseBodyError::TooLarge => Error::new(
            ErrorCode::QueryFailed,
            t!(
                "notify.github.list_too_large",
                limit = t!("common.bytes.b", n = format::digits(LIST_RESPONSE_BYTES.to_string()))
            ),
        ),
        ResponseBodyError::Interrupted => {
            Error::new(ErrorCode::ConnectionFailed, t!("notify.delivery.transport_failed"))
        }
    }
}

fn active_label_name(response: ObservedHttpResponse) -> Result<String> {
    #[derive(Deserialize)]
    struct RepositoryLabel {
        name: String,
        archived_at: Option<serde::de::IgnoredAny>,
    }
    serde_json::from_slice::<RepositoryLabel>(&response.into_complete()?.body)
        .ok()
        .filter(|label| label.name.eq_ignore_ascii_case(ALERT_LABEL) && label.archived_at.is_none())
        .map(|label| label.name)
        .ok_or_else(|| Error::new(ErrorCode::QueryFailed, t!("notify.github.label_unavailable", label = ALERT_LABEL)))
}

fn is_alert_label(label: &Value) -> bool {
    label.as_str().or_else(|| label["name"].as_str()).is_some_and(|name| name.eq_ignore_ascii_case(ALERT_LABEL))
}

fn has_alert_label(labels: &Value) -> bool {
    labels.as_array().is_some_and(|labels| labels.iter().any(is_alert_label))
}

fn expect_operation_status(response: &ObservedHttpResponse, expected: u16, message: &str) -> Result<()> {
    if response.status == expected {
        return Ok(());
    }
    let status = response.status.to_string();
    let failure = issue_http_failure(response);
    let error = Error::new(
        ErrorCode::QueryFailed,
        i18n::t(message, &[("status", status.into()), ("label", ALERT_LABEL.into())]),
    )
    .with_class(FailureClass::Http(failure));
    Err(forbidden_hint(error, response.status, failure))
}

fn expect_status(response: &ObservedHttpResponse, expected: u16) -> Result<()> {
    if response.status == expected {
        Ok(())
    } else {
        let failure = issue_http_failure(response);
        let error = http_error(response.status).with_class(FailureClass::Http(failure));
        Err(forbidden_hint(error, response.status, failure))
    }
}

fn http_error(status: u16) -> Error {
    Error::new(ErrorCode::QueryFailed, t!("notify.delivery.http_failed", sink = SINK_KIND, status = status.to_string()))
}

fn forbidden_hint(error: Error, status: u16, failure: HttpFailure) -> Error {
    if status != 403 {
        return error;
    }
    error.with_hint(match failure {
        HttpFailure::Throttled { .. } => t!("notify.github.rate_limited_hint"),
        _ => t!("notify.github.forbidden_hint"),
    })
}

fn issue_http_failure(response: &ObservedHttpResponse) -> HttpFailure {
    if response.status != 403 {
        return response.http_failure();
    }
    let retry_delay = response.throttling.retry_after_seconds().or(response.throttling.exhausted_reset_seconds());
    match retry_delay {
        Some(seconds) => {
            HttpFailure::Throttled { retry_after_seconds: Some(seconds.min(HttpFailure::MAX_RETRY_AFTER_SECONDS)) }
        }
        None => HttpFailure::Authentication,
    }
}
