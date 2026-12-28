//! Decode the selected request against one archive revision. Plan operations instead
//! accept a self-contained document and share the bounded worker and language scope.

use std::sync::Arc;

use culprit_evidence::reader_contract::IncidentTime;
use culprit_model::{
    Roster,
    error::{Error, ErrorCode, Result},
    t,
};
use culprit_plans::{PlanDiff, PlanReadError, PlanSource};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::{
    PublishedResourceSelector, PublishedResourceWindow, WarehouseConnectionRef, invalid_request_field,
};
use serde::{Deserialize, de::DeserializeOwned};
use tokio_util::sync::CancellationToken;

use super::{
    ConnectionEnvelope, DiffPlansBody, HttpResponse, ParsePlanBody, decode_plan_pair, disclosure, json_error,
    parse_request, plan_scope, run_blocking,
};

pub(super) type ApiResult<T> = std::result::Result<T, ApiFailure>;

#[derive(Deserialize)]
struct IncidentEnvelope {
    connection: WarehouseConnectionRef,
    resource: PublishedResourceSelector,
    #[serde(flatten)]
    clock: IncidentClock,
}

/// One incident route, two mutually exclusive ways of selecting the report.
/// Reject mixed clocks and workload controls instead of guessing the caller's intent.
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum IncidentClock {
    Point { around: String },
    Window { window: PublishedResourceWindow, as_of: String },
}

impl IncidentClock {
    pub(super) fn selection(&self, resource: &PublishedResourceSelector) -> Result<IncidentTime<'_>> {
        match self {
            Self::Point { around } => {
                culprit_model::parse_utc_instant(around).map_err(|_| invalid_request_field("around"))?;
                Ok(IncidentTime::Around(around))
            }
            Self::Window { window, as_of } => IncidentTime::for_window(resource, window, as_of),
        }
    }
}

pub(super) struct ApiRequest<'a> {
    expected: &'a WarehouseConnectionRef,
    body: &'a [u8],
    pub(super) language: &'a str,
    pub(super) cancellation: &'a CancellationToken,
}

impl<'a> ApiRequest<'a> {
    pub(super) fn new(
        expected: &'a WarehouseConnectionRef,
        language: Option<&'a str>,
        body: &'a [u8],
        cancellation: &'a CancellationToken,
    ) -> Self {
        let language = language.filter(|code| culprit_model::i18n::language(code).is_some()).unwrap_or("en");
        Self { expected, body, language, cancellation }
    }

    pub(super) fn archive<T: DeserializeOwned>(&self) -> ApiResult<T> {
        let envelope: ConnectionEnvelope<T> = self.decode()?;
        self.verify_ref(&envelope.connection)?;
        Ok(envelope.request)
    }

    pub(super) fn incident(&self) -> ApiResult<(PublishedResourceSelector, IncidentClock)> {
        let envelope: IncidentEnvelope = self.decode()?;
        self.verify_ref(&envelope.connection)?;
        Ok((envelope.resource, envelope.clock))
    }

    fn decode<T: DeserializeOwned>(&self) -> ApiResult<T> {
        parse_request(self.body, self.language).map_err(ApiFailure::BadRequest)
    }

    fn verify_ref(&self, supplied: &WarehouseConnectionRef) -> ApiResult<()> {
        if supplied == self.expected { Ok(()) } else { Err(ApiFailure::ChangedConnection) }
    }

    pub(super) async fn plan<I, O>(&self, roster: &Arc<Roster>, action: fn(I, &Roster) -> Result<O>) -> ApiResult<O>
    where
        I: DeserializeOwned + Send + 'static,
        O: Send + 'static,
    {
        let input = self.decode()?;
        let roster = roster.clone();
        Ok(run_blocking(self.cancellation, move || action(input, &roster)).await?)
    }
}

pub(super) fn parse(request: ParsePlanBody, roster: &Roster) -> Result<Plan> {
    let plan = culprit_plans::read_plan_in(&request.text, PlanSource::Detect, true, plan_scope(roster), |_, _| {})
        .map_err(PlanReadError::into_error)?;
    disclosure::plan(&plan, roster)
}

pub(super) fn compare(request: DiffPlansBody, roster: &Roster) -> Result<PlanDiff> {
    let plans = plan_scope(roster);
    let [a, b] = decode_plan_pair(&plans, &request.a, &request.b)?;
    culprit_plans::compare_in(
        (&a, &request.name_a),
        (&b, &request.name_b),
        culprit_plans::CompareCatalogs::default(),
        plans,
    )
}

pub(super) enum ApiFailure {
    BadRequest(Error),
    ChangedConnection,
    Operation(Error),
}

impl From<Error> for ApiFailure {
    fn from(error: Error) -> Self {
        Self::Operation(error)
    }
}

impl ApiFailure {
    pub(super) fn response(self) -> HttpResponse {
        match self {
            Self::BadRequest(error) => json_error(400, &error),
            Self::ChangedConnection => json_error(409, &Error::invalid(t!("ui.archives.changed"))),
            Self::Operation(error) => {
                let status = match error.code {
                    ErrorCode::InvalidInput => 400,
                    ErrorCode::PermissionDenied | ErrorCode::AuthFailed => 403,
                    ErrorCode::NotFound => 404,
                    ErrorCode::Unsupported => 422,
                    ErrorCode::Timeout => 504,
                    _ => 500,
                };
                json_error(status, &error)
            }
        }
    }
}
