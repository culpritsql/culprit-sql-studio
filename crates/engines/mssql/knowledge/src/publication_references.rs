//! Native reference keys in analytical projections. Capture authority remains with the authenticated source.
use crate::{
    facts::{MssqlFact, snapshot::OwnSource},
    request_work::page_waits::{PageScopeAdmission, PageTargetScope},
    source_read::MssqlQuestion,
};
use culprit_model::{
    NativeIdentity, Result,
    error_detail::{CollectionStop, DeliveryProblem},
    locate_error,
    plan::digest,
    time::ObservationBounds,
};
use culprit_protocol::{
    CollectionTarget, NativeReadContext,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    required_answers::ReplacedPart,
    source_read::SourceReadExecutionScope,
};
use serde::Serialize;
use serde_json::{Value, json};

pub const DATABASE_PERFORMANCE_COUNTER_PROFILE: &str = "sqlserver-database-performance-counters-v1";

pub fn uses_database_performance_identity(profile: Option<&str>) -> bool {
    profile == Some(DATABASE_PERFORMANCE_COUNTER_PROFILE)
}

pub fn prepare_operational(row: &impl culprit_protocol::own_rows::StoredRow, document: &mut Value) -> Result<()> {
    if let Some(culprit_protocol::own_rows::SharedBody::Counters(sample)) = row.shared_body()
        && uses_database_performance_identity(
            sample
                .properties
                .get(crate::resources::performance::PERFORMANCE_COUNTER_PROFILE_PROPERTY)
                .map(String::as_str),
        )
    {
        *document.pointer_mut("/record/data/body/data/identity").ok_or_else(|| {
            locate_error!(DeliveryProblem::Integrity.error(), "evidence.operational_projection.counter_identity")
        })? = database_reference(&sample.identity, culprit_model::time::valid_local_time)?;
    }
    Ok(())
}

pub fn restore_operational(source: &impl OwnSource, kind: &str, details: &mut Value) -> Result<()> {
    if is_page_wait(kind) {
        restore_page_target(details, source)?;
    }
    if kind == "counter-set" {
        restore_database_counter(details, source)?;
    }
    Ok(())
}

impl<Source: OwnSource> culprit_protocol::required_answers::OwnPublication<Source>
    for crate::facts::snapshot::FactIn<Source::Row>
{
    fn prepare_operational(row: &Source::Row, document: &mut Value) -> Result<()> {
        prepare_operational(row, document)
    }

    fn restore_operational(source: &Source, kind: &str, details: &mut Value) -> Result<()> {
        restore_operational(source, kind, details)
    }
}

/// A generic counter projection requests an original database proof only for the selected profile.
pub fn restore_database_counter(details: &mut Value, source: &impl OwnSource) -> Result<()> {
    let profile = details
        .get("properties")
        .and_then(|values| values.get(crate::resources::performance::PERFORMANCE_COUNTER_PROFILE_PROPERTY))
        .and_then(Value::as_str);
    if !uses_database_performance_identity(profile) {
        return Ok(());
    }
    let invalid = || DeliveryProblem::Integrity.error();
    let read = crate::resources::performance::recorded_read(source).map_err(|_| locate_error!(invalid()))?;
    let identity = details.get_mut("identity").ok_or_else(|| locate_error!(invalid()))?;
    if read.coverage().records != 1
        || *identity != database_reference(read.native(), culprit_model::time::valid_local_time)?
    {
        return Err(locate_error!(invalid()));
    }
    *identity = serde_json::to_value(read.native()).map_err(|_| locate_error!(invalid()))?;
    Ok(())
}

pub fn is_page_wait(fact_kind: &str) -> bool {
    fact_kind == "mssql:page-wait"
}

/// The context of a page that many databases share, without the server's own names.
pub fn page_target_context(context: &NativeReadContext) -> Result<Value> {
    let invalid = || DeliveryProblem::Integrity.error();
    if !(PageTargetScope::SharedResource { context: Box::new(context.clone()) }).is_valid() {
        return Err(locate_error!(invalid(), "evidence.page_target_projection.scope"));
    }
    let mut value = serde_json::to_value(context)
        .map_err(|_| locate_error!(invalid(), "evidence.page_target_projection.context_serialize"))?;
    let target = context.target.telemetry_id();
    value["target"] =
        json!({"key": target.map_err(|_| locate_error!(invalid(), "evidence.page_target_projection.target_key"))?});
    value["partition"] = partition_reference(&context.partition)?;
    Ok(value)
}

/// Put a shared page's own names back in place of their keys. They must be the ones of the capture.
pub fn restore_page_target(details: &mut Value, source: &impl OwnSource) -> Result<()> {
    let invalid = || DeliveryProblem::Integrity.error();
    let Some(scope) = details.pointer_mut("/target/scope") else { return Ok(()) };
    match scope.get("kind").and_then(Value::as_str) {
        Some("request-database") => return Ok(()),
        Some("shared-resource") => {}
        _ => return Err(locate_error!(invalid())),
    }
    let projected = scope.get_mut("context").ok_or_else(|| locate_error!(invalid()))?;
    let (target, partition) = source.target_partition();
    if projected.get("target") != Some(&json!({"key":target.telemetry_id().map_err(|_| locate_error!(invalid()))?}))
        || projected.get("partition") != Some(&partition_reference(partition)?)
        || !partition.is_qualified_for(target)
        || !source.partition_is_consistent()
        || !matches!(target, CollectionTarget::Shared(_))
    {
        return Err(locate_error!(invalid()));
    }
    let mut native = projected.clone();
    native["target"] = serde_json::to_value(target).map_err(|_| locate_error!(invalid()))?;
    native["partition"] = serde_json::to_value(partition).map_err(|_| locate_error!(invalid()))?;
    let context: NativeReadContext = serde_json::from_value(native).map_err(|_| locate_error!(invalid()))?;
    let snapshot = source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
    let bounds = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)
        .ok_or_else(|| locate_error!(invalid()))?;
    if !(PageTargetScope::SharedResource { context: Box::new(context.clone()) }).is_valid()
        || !bounds.contains(&context.observed_from)
        || !bounds.contains(&context.observed_until)
        || page_target_context(&context)? != *projected
    {
        return Err(locate_error!(invalid()));
    }
    *projected = serde_json::to_value(context).map_err(|_| locate_error!(invalid()))?;
    Ok(())
}

/// The key of a read that answered one of SQL Server's own questions.
fn answered_read(question: MssqlQuestion, context: &NativeReadContext) -> Result<ReplacedPart> {
    if context.target.engine() != crate::ID {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let authority = crate::source_read::definition(question).policy.authority;
    let read = SourceReadExecutionScope::under(authority, context)?;
    Ok(ReplacedPart::read_context(read.key()?, context))
}

impl<N: RequestSession, L: ActivityLock, Source, Row> MssqlFact<RequestPoint<N, L>, Source, Row> {
    /// What names a server, or repeats a request, has a key instead. The saved original is the only whole copy.
    pub fn replaced_parts(&self) -> Result<Vec<ReplacedPart>>
    where
        ActivityRequestFocus<RequestPoint<N, L>>: Serialize,
    {
        let invalid = || DeliveryProblem::Integrity.error();
        match self {
            Self::ReadableSecondaryRecovery(point) => point.replaced_parts(),
            Self::MssqlCurrentExecutionProfile(point) => {
                if !point.is_valid() {
                    return Err(locate_error!(invalid(), "evidence.mssql_preparation.execution_profile"));
                }
                let read = answered_read(MssqlQuestion::CurrentExecutionProfile, &point.context)?;
                Ok(vec![read, ReplacedPart::request_focus(&point.focus)?])
            }
            Self::MssqlWorkerStarvation(point) => {
                if !point.is_valid() {
                    return Err(locate_error!(invalid(), "evidence.mssql_preparation.worker_point"));
                }
                let read = answered_read(MssqlQuestion::WorkerStarvation, &point.context)?;
                let server = json!({"key": point.worker_scope.telemetry_id()?});
                Ok(vec![read, ReplacedPart { place: "worker_scope", instead: server }])
            }
            Self::PageWait(page) => match page.target.as_ref().map(|target| &target.scope) {
                Some(PageTargetScope::SharedResource { context }) => {
                    Ok(vec![ReplacedPart { place: "target/scope/context", instead: page_target_context(context)? }])
                }
                _ => Ok(vec![]),
            },
            _ => Ok(vec![]),
        }
    }
}

pub fn partition_reference(partition: &impl Serialize) -> Result<Value> {
    serde_json::to_vec(partition).map(|bytes| json!({"key":digest(&bytes)})).map_err(|_| {
        locate_error!(DeliveryProblem::Integrity.error(), "evidence.page_target_projection.partition_serialize")
    })
}

pub fn database_reference(identity: &NativeIdentity, local_time: impl FnOnce(&str) -> bool) -> Result<Value> {
    if !database_identity_is_valid(identity, local_time) {
        return Err(locate_error!(
            DeliveryProblem::Integrity.error(),
            "evidence.database_counter_projection.native_identity"
        ));
    }
    let bytes = serde_json::to_vec(identity).map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
    Ok(json!({"key":digest(&bytes)}))
}

pub fn database_identity_is_valid(identity: &NativeIdentity, local_time: impl FnOnce(&str) -> bool) -> bool {
    identity.is_valid()
        && identity.id.parse::<u32>().is_ok_and(|id| id > 0 && id <= i32::MAX as u32 && id.to_string() == identity.id)
        && identity.qualifiers.get("kind").map(String::as_str) == Some("sql-server-local-database-recovery-epoch")
        && identity.qualifiers.get("database_created_without_offset").is_some_and(|at| at.len() <= 27 && local_time(at))
        && [
            "database_created_without_offset",
            "database_file_guid",
            "database_guid",
            "recovery_fork_guid",
            "instance_epoch",
        ]
        .iter()
        .all(|name| identity.qualifiers.contains_key(*name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, EngineId, SharedResourceIdentity, SharedResourceKind};
    use culprit_protocol::SourcePartition;

    /// A read of the shop's database on a server that is known.
    fn asked(engine: EngineId) -> NativeReadContext {
        let member = SharedResourceIdentity {
            engine: engine.clone(),
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("servers"),
            native: NativeIdentity::new("one"),
        };
        NativeReadContext {
            target: DatabaseIdentity::server(engine, "shop", "db.example.test", 1433, None).into(),
            partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("started".into()) },
            database_writable: Some(true),
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
        }
    }

    #[test]
    fn only_a_read_of_sql_server_answers_its_questions() {
        let question = MssqlQuestion::CurrentExecutionProfile;
        assert!(answered_read(question, &asked(crate::ID)).is_ok());
        assert!(answered_read(question, &asked(EngineId::from_static("another-engine"))).is_err());
    }
}
