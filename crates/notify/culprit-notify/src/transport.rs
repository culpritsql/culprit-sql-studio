use async_trait::async_trait;
use culprit_core::Secret;
use culprit_core::{Error, Result, error::HttpFailure, t, telemetry::CollectionStop};
use culprit_read::cancellation::CollectionCancellation;
use std::{collections::VecDeque, io::Read, sync::Mutex};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Patch,
}

pub struct OutboundHttpRequest<'a> {
    pub method: HttpMethod,
    pub url: Secret,
    pub headers: Vec<(&'a str, Secret)>,
    pub body: Option<Secret<Vec<u8>>>,
    pub max_response_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundHttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseBodyError {
    TooLarge,
    Interrupted,
}

/// Headers have arrived. A failed body read cannot undo a mutation acknowledged by the status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedHttpResponse {
    pub status: u16,
    pub body: std::result::Result<Vec<u8>, ResponseBodyError>,
    pub failure: Option<HttpFailure>,
}

impl From<OutboundHttpResponse> for ObservedHttpResponse {
    fn from(response: OutboundHttpResponse) -> Self {
        Self { status: response.status, body: Ok(response.body), failure: None }
    }
}

impl ObservedHttpResponse {
    pub fn read(status: u16, reader: impl Read, limit: usize) -> Self {
        let mut bytes = Vec::new();
        let body = reader
            .take((limit as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map(|_| bytes)
            .map_err(|_| ResponseBodyError::Interrupted);
        Self { status, body, failure: None }.bounded(limit)
    }

    /// The status is always known. Only a transport with header access can retain Retry-After.
    pub fn http_failure(&self) -> HttpFailure {
        self.failure.unwrap_or_else(|| HttpFailure::from_status(self.status))
    }

    /// Discard an oversized buffered body while retaining the HTTP status.
    pub fn bounded(mut self, limit: usize) -> Self {
        if self.body.as_ref().is_ok_and(|body| body.len() > limit) {
            self.body = Err(ResponseBodyError::TooLarge);
        }
        self
    }

    /// The original transport contract requires a complete body for every status.
    pub fn into_complete(self) -> Result<OutboundHttpResponse> {
        let body = self.body.map_err(|_| Error::internal(t!("notify.delivery.response_too_large")))?;
        Ok(OutboundHttpResponse { status: self.status, body })
    }
}

#[async_trait]
pub trait NotificationTransport: Send + Sync {
    async fn send_http(
        &self,
        request: OutboundHttpRequest<'_>,
        cancellation: &CollectionCancellation,
    ) -> Result<OutboundHttpResponse>;

    /// Transports that can observe headers separately retain the status on body failures.
    async fn send_http_observed(
        &self,
        request: OutboundHttpRequest<'_>,
        cancellation: &CollectionCancellation,
    ) -> Result<ObservedHttpResponse> {
        self.send_http(request, cancellation).await.map(Into::into)
    }
}

/// Retains the request for delivery assertions. Authorization is recorded by name only; other header values,
/// the URL and the body may carry credentials and require explicit access.
pub struct RecordedCall {
    pub method: HttpMethod,
    pub url: Secret,
    pub header_names: Vec<String>,
    pub non_secret_headers: Vec<(String, Secret)>,
    pub body: Option<Secret<Vec<u8>>>,
}

impl RecordedCall {
    fn copy_with_credentials(&self) -> Self {
        Self {
            method: self.method,
            url: self.url.copy_secret(),
            header_names: self.header_names.clone(),
            non_secret_headers: self
                .non_secret_headers
                .iter()
                .map(|(name, value)| (name.clone(), value.copy_secret()))
                .collect(),
            body: self.body.as_ref().map(Secret::copy_secret),
        }
    }
}

/// Deterministic in-memory transport double for 100% offline sink unit testing.
#[derive(Default)]
pub struct RecordedTransport {
    replies: Mutex<VecDeque<Result<ObservedHttpResponse>>>,
    calls: Mutex<Vec<RecordedCall>>,
}

impl RecordedTransport {
    pub fn with_replies(replies: impl IntoIterator<Item = Result<OutboundHttpResponse>>) -> Self {
        Self::with_observed_replies(replies.into_iter().map(|reply| reply.map(Into::into)))
    }

    pub fn with_observed_replies(replies: impl IntoIterator<Item = Result<ObservedHttpResponse>>) -> Self {
        Self { replies: Mutex::new(replies.into_iter().collect()), calls: Mutex::new(Vec::new()) }
    }

    pub fn ok_json(status: u16, json: &serde_json::Value) -> Self {
        Self::with_replies([Ok(OutboundHttpResponse { status, body: serde_json::to_vec(json).unwrap_or_default() })])
    }

    pub fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).iter().map(RecordedCall::copy_with_credentials).collect()
    }
}

#[async_trait]
impl NotificationTransport for RecordedTransport {
    async fn send_http(
        &self,
        request: OutboundHttpRequest<'_>,
        cancellation: &CollectionCancellation,
    ) -> Result<OutboundHttpResponse> {
        self.send_http_observed(request, cancellation).await?.into_complete()
    }

    async fn send_http_observed(
        &self,
        request: OutboundHttpRequest<'_>,
        cancellation: &CollectionCancellation,
    ) -> Result<ObservedHttpResponse> {
        if cancellation.is_cancelled() {
            return Err(CollectionStop::Cancelled.error());
        }
        let header_names = request.headers.iter().map(|(name, _)| (*name).to_string()).collect();
        let non_secret_headers = request
            .headers
            .into_iter()
            .filter(|(name, _)| !name.eq_ignore_ascii_case("authorization"))
            .map(|(name, value)| (name.to_string(), value))
            .collect();
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).push(RecordedCall {
            method: request.method,
            url: request.url,
            header_names,
            non_secret_headers,
            body: request.body,
        });
        let reply = self
            .replies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
            .unwrap_or_else(|| Ok(ObservedHttpResponse { status: 200, body: Ok(b"{}".to_vec()), failure: None }))?;
        Ok(reply.bounded(request.max_response_bytes))
    }
}
