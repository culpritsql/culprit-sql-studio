//! Decode the selected request against one archive revision. Plan operations instead
//! accept a self-contained document and share the bounded worker and language scope.

use std::{collections::BTreeMap, sync::Arc};

use culprit_model::{
    Roster,
    error::{Error, ErrorCode, Result},
    t,
};
use culprit_plans::{PlanDiff, PlanReadError, PlanSource};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::{PublishedResourceSelector, WarehouseConnectionRef};
use serde::de::DeserializeOwned;
use tokio_util::sync::CancellationToken;

use super::{
    ConnectionEnvelope, DiffPlansBody, HttpResponse, IncidentEnvelope, ParsePlanBody, decode_plan_pair, disclosure,
    json_error, parse_plan_json, plan_scope, run_blocking,
};

pub(super) type ApiResult<T> = std::result::Result<T, ApiFailure>;

pub(super) struct ApiRequest<'a> {
    expected: &'a WarehouseConnectionRef,
    body: &'a [u8],
    pub(super) language: &'a str,
    pub(super) cancellation: &'a CancellationToken,
}

impl<'a> ApiRequest<'a> {
    pub(super) fn new(
        expected: &'a WarehouseConnectionRef,
        headers: &'a BTreeMap<String, String>,
        body: &'a [u8],
        cancellation: &'a CancellationToken,
    ) -> Self {
        let language = headers
            .get("x-culprit-lang")
            .map(String::as_str)
            .filter(|code| culprit_model::i18n::language(code).is_some())
            .unwrap_or("en");
        Self { expected, body, language, cancellation }
    }

    pub(super) fn archive<T: DeserializeOwned>(&self) -> ApiResult<T> {
        let envelope: ConnectionEnvelope<T> = self.decode()?;
        self.verify_ref(&envelope.connection)?;
        Ok(envelope.request)
    }

    /// Incident requests use two top-level fields on the published wire.
    pub(super) fn incident(&self) -> ApiResult<(PublishedResourceSelector, String)> {
        let envelope: IncidentEnvelope = self.decode()?;
        self.verify_ref(&envelope.connection)?;
        Ok((envelope.resource, envelope.around))
    }

    fn decode<T: DeserializeOwned>(&self) -> ApiResult<T> {
        serde_json::from_slice(self.body).map_err(|error| ApiFailure::BadRequest(Error::invalid(error.to_string())))
    }

    fn verify_ref(&self, supplied: &WarehouseConnectionRef) -> ApiResult<()> {
        if supplied == self.expected { Ok(()) } else { Err(ApiFailure::ChangedConnection) }
    }

    pub(super) async fn plan<I, O>(&self, roster: &Arc<Roster>, action: fn(I, &Roster) -> Result<O>) -> ApiResult<O>
    where
        I: DeserializeOwned + Send + 'static,
        O: Send + 'static,
    {
        let input = parse_plan_json(self.body, self.language).map_err(ApiFailure::BadRequest)?;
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
    let diff = culprit_plans::compare_in(
        (&a, &request.name_a),
        (&b, &request.name_b),
        culprit_plans::CompareCatalogs::default(),
        plans,
    )?;
    disclosure::diff(diff, &a, roster)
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
