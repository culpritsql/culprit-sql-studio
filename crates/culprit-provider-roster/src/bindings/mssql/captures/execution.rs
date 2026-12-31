//! Reattach the exact admitted activity and source-read receipt to the native execution profile.

use super::capture_binding::CaptureBinding;
use culprit_mssql_portable::capture::MssqlQuestion;

use super::MssqlFact;
use crate::mssql::telemetry::*;
use culprit_core::read_adapter::FrozenObservation;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::request_work::execution_profile::{ExecutionProfileRead, NativeExecutionFocus};

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile);

/// What justified the question, if it's the one that this read answers.
fn admitted_work(focus: &SourceReadFocus) -> Result<&CurrentExecutionPrerequisite> {
    let SourceReadPrerequisite::Mssql(proof) = &focus.prerequisite else { return Err(invalid()) };
    proof.execution().filter(|_| focus.question == QUESTION).ok_or_else(invalid)
}

fn bind_execution_read(read: ExecutionProfileRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let coverage = read.coverage();
    let point = read.point;
    let focus = request.selection.captured_read(&point.context, coverage.hidden_start.as_deref())?;
    let point = admitted_work(focus)?.bind_profile(*point)?;
    let description =
        culprit_core::adapter_capture::read_description(focus, QUESTION, point.context.clone(), coverage)?;
    if let Err(mismatch) = description.matches_request(request) {
        return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
    }
    let record =
        super::operational::native_sample(&description.source, MssqlFact::MssqlCurrentExecutionProfile(point))?;
    Ok(FrozenObservation { description, records: vec![TelemetryRecord::Operational(record)] })
}

impl CaptureBinding for NativeExecutionFocus {
    type Frame = ExecutionProfileRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        let (focus, scope) = request.selection.selected_read(QUESTION)?;
        admitted_work(focus)?.native_focus(scope)
    }

    fn bind(read: ExecutionProfileRead, request: &CollectionRequest) -> Result<FrozenObservation> {
        bind_execution_read(read, request)
    }
}
