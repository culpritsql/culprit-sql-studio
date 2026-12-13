use super::{
    ActivityCaptureHeader, DeliveryProblem, Result, Serialize, SourceObservation, SourceReadExecutionScope,
    SourceReadQuestion, StateSnapshotDescription, Value, serialize,
};
use crate::facts::MysqlFact;
use culprit_model::identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::locate_error;
use culprit_mysql_knowledge::source_question::MysqlQuestion;
use culprit_mysql_knowledge::{galera::MariadbGaleraMetadata, jobs::MysqlEventsMetadata};
use culprit_protocol::{ActivitySnapshotDescription, SourceReadHeader};

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublicObservation<'a> {
    MetadataLockContext {
        snapshot: &'a ActivitySnapshotDescription,
        focus_key: &'a str,
        execution_key: String,
        binding: FocusedRequestBinding,
        membership: FocusedRequestMembership,
        request_end: BlockingRequestState,
        cohort_rows: u32,
    },
    MysqlEvents {
        snapshot: &'a StateSnapshotDescription,
        metadata: &'a MysqlEventsMetadata,
    },
    GroupReplicationContext {
        snapshot: &'a StateSnapshotDescription,
        plugin_status: Option<&'a str>,
        members_layout: bool,
        statistics_layout: bool,
    },
    GaleraContext {
        snapshot: &'a StateSnapshotDescription,
        metadata: &'a MariadbGaleraMetadata,
    },
}

pub(crate) fn project_mysql_observation(fact: &MysqlFact, value: &SourceObservation) -> Result<Value> {
    let projected = match (value, fact) {
        (
            SourceObservation::Activity {
                snapshot,
                header: Some(ActivityCaptureHeader::SourceRead(SourceReadHeader { focus_key, execution })),
                ..
            },
            MysqlFact::MetadataLockContextScope(result),
        ) => PublicObservation::MetadataLockContext {
            snapshot,
            focus_key,
            execution_key: SourceReadExecutionScope::from_context(
                SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext),
                execution,
            )?
            .key()?,
            binding: result.request.binding,
            membership: result.request.membership,
            request_end: result.request.request_end,
            cohort_rows: result.cohort.len() as u32,
        },
        (SourceObservation::Snapshot { snapshot, header: None, .. }, MysqlFact::MysqlEventsScope { metadata }) => {
            PublicObservation::MysqlEvents { snapshot, metadata }
        }
        (SourceObservation::Snapshot { snapshot, header: None, .. }, MysqlFact::GroupReplicationScope { metadata }) => {
            PublicObservation::GroupReplicationContext {
                snapshot,
                plugin_status: metadata.plugin_status.as_deref(),
                members_layout: metadata.members_layout,
                statistics_layout: metadata.statistics_layout,
            }
        }
        (SourceObservation::Snapshot { snapshot, header: None, .. }, MysqlFact::GaleraScope { metadata }) => {
            PublicObservation::GaleraContext { snapshot, metadata }
        }
        _ => {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.mysql_fact"));
        }
    };
    serialize(projected)
}
