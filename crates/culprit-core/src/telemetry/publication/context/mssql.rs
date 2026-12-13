use super::{
    CompilationAdmissionMembership, DeliveryProblem, FocusSourceState, RequestMemoryMembership, Result, Serialize,
    SourceObservation, StateSnapshotDescription, Value, serialize,
};
use crate::facts::MssqlFact;
use culprit_model::identity::NativeIdentity;
use culprit_model::locate_error;
use culprit_model::wait_resources::ObservedWaitResource;
use culprit_mssql::request_work::page_waits::{PageWaitRelation, PageWaitRequestState};
use culprit_protocol::DiagnosticEvidenceRef;

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublicObservation<'a> {
    FocusedRequestMemoryContext {
        snapshot: &'a StateSnapshotDescription,
        focus_key: String,
        source: FocusSourceState,
        membership: RequestMemoryMembership,
    },

    PageWaitWritersContext {
        snapshot: &'a StateSnapshotDescription,
        focus_key: String,
        database_writable: Option<bool>,
    },
    PageTaskHoldersContext {
        snapshot: &'a StateSnapshotDescription,
        focus_key: String,
        database_writable: Option<bool>,
    },
    FocusedCompilationAdmissionContext {
        snapshot: &'a StateSnapshotDescription,
        focus_key: String,
        source: FocusSourceState,
        membership: CompilationAdmissionMembership,
    },
    FocusedPageWaitContext {
        snapshot: &'a StateSnapshotDescription,
        result: Box<FocusResult<'a>>,
    },
}

#[derive(Serialize)]
struct FocusResult<'a> {
    focus: Focus<'a>,
    observed_from: &'a str,
    observed_until: &'a str,
    source: FocusSourceState,
    request: PageWaitRequestState,
    wait: PageWaitRelation,
}
#[derive(Serialize)]
struct Focus<'a> {
    key: String,
    parent: &'a DiagnosticEvidenceRef,
    source: &'a str,
    epoch: &'a str,
    original_observed_at: &'a str,
    statement_identity: &'a NativeIdentity,
    resource: &'a ObservedWaitResource,
}

pub(crate) trait MssqlPublicationContext {
    fn project_observation(&self, value: &SourceObservation) -> Result<Value>;
}

impl MssqlPublicationContext for MssqlFact {
    fn project_observation(&self, value: &SourceObservation) -> Result<Value> {
        let snapshot = match value {
            SourceObservation::SampleHistory { header, .. } => return serialize(self.published_history(header)?),
            SourceObservation::Snapshot { snapshot, header: None, .. } => snapshot,
            _ => return Err(invalid()),
        };
        if let Some(native) = self.published_snapshot(snapshot)? {
            return serialize(native);
        }
        let projected = match self {
            MssqlFact::FocusedRequestMemoryScope { result } => PublicObservation::FocusedRequestMemoryContext {
                snapshot,
                focus_key: result.focus.key()?,
                source: result.source,
                membership: result.membership,
            },

            MssqlFact::PageWaitWritersScope { focus, database_writable } => PublicObservation::PageWaitWritersContext {
                snapshot,
                focus_key: focus.key()?,
                database_writable: *database_writable,
            },
            MssqlFact::PageTaskHoldersScope { focus, database_writable } => PublicObservation::PageTaskHoldersContext {
                snapshot,
                focus_key: focus.key()?,
                database_writable: *database_writable,
            },
            MssqlFact::FocusedCompilationAdmissionScope { result } => {
                PublicObservation::FocusedCompilationAdmissionContext {
                    snapshot,
                    focus_key: result.focus.key()?,
                    source: result.source,
                    membership: result.membership,
                }
            }
            MssqlFact::FocusedPageWaitScope { result } => PublicObservation::FocusedPageWaitContext {
                snapshot,
                result: Box::new(FocusResult {
                    focus: Focus {
                        key: result.focus.key()?,
                        parent: &result.focus.participant().parent,
                        source: &result.focus.participant().source,
                        epoch: &result.focus.participant().epoch,
                        original_observed_at: &result.focus.participant().original_observed_at,
                        statement_identity: &result.focus.participant().statement_identity,
                        resource: &result.focus.resource,
                    },
                    observed_from: &result.observed_from,
                    observed_until: &result.observed_until,
                    source: result.source,
                    request: result.request,
                    wait: result.wait,
                }),
            },
            _ => return Err(invalid()),
        };
        serialize(projected)
    }
}

fn invalid() -> culprit_model::error::Error {
    locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.mssql_fact")
}
