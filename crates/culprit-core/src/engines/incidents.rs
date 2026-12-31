//! Qualify original incident rows of an engine's own datasets and supply their explanations.

#[cfg(engine_answers = "lock_guidance")]
use crate::blocking::NativeLockEvidence;
#[cfg(any(engine_answers = "incident_datasets", engine_answers = "lock_guidance"))]
use crate::facts::EngineFact;
#[cfg(engine_answers = "incident_datasets")]
use crate::{EngineReport, EngineReportKind, retained_synthesis::operational_reports};
use crate::{
    Observation,
    blocking::LockWait,
    evidence::NativeProjection,
    retained_synthesis::{RetainedAccess, checks_synthesis::explanations::Explanation},
    telemetry::NativeDataset,
};
#[cfg(engine_answers = "lock_guidance")]
use culprit_check_kit::lock_advice::OwnLockGuidance;
use culprit_model::{ActivityKey, EngineId, Result, error_detail::DeliveryProblem, i18n::Message, locate_error};
#[cfg(engine_answers = "incident_datasets")]
use culprit_protocol::own_datasets::OwnIncidentDatasets;
use std::sync::LazyLock;

type Guidance = fn(&ActivityKey, &str, &LockWait) -> Option<(Message, Message)>;

pub(crate) fn focused_lock_guidance(
    engine: &EngineId,
    head: &ActivityKey,
    wait_type: &str,
    lock: &LockWait,
) -> Option<(Message, Message)> {
    culprit_model::record_native_lookup();
    static ENGINES: LazyLock<Vec<(EngineId, Guidance)>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(lock_guidance, [EngineFact], guidance_of).into());
    ENGINES.iter().find(|(one, _)| one == engine).and_then(|(_, guide)| guide(head, wait_type, lock))
}

#[cfg(engine_answers = "lock_guidance")]
fn guidance_of<Own>(engine: EngineId, _: fn(Own) -> EngineFact) -> (EngineId, Guidance)
where
    Own: OwnLockGuidance<NativeLockEvidence>,
{
    (engine, Own::focused_lock_guidance)
}

/// The row that an incident is told by, and the one that opened it if that was an earlier one.
#[derive(Clone, Copy)]
pub(crate) struct ExplainedRow<'a> {
    pub original: &'a NativeProjection<'a>,
    pub position: usize,
    pub opened: Option<&'a Observation>,
}

struct IncidentDatasets {
    engine: EngineId,
    validate: fn(NativeDataset, Option<&Observation>) -> Result<()>,
    explain: fn(NativeDataset, ExplainedRow<'_>, RetainedAccess<'_>) -> Result<Explanation>,
}

impl IncidentDatasets {
    fn of(engine: &EngineId) -> Option<&'static Self> {
        static ENGINES: LazyLock<Vec<IncidentDatasets>> = LazyLock::new(|| {
            culprit_knowledge_roster::each_engine!(incident_datasets, [EngineFact], datasets_of).into()
        });
        ENGINES.iter().find(|own| own.engine == *engine)
    }
}

#[cfg(engine_answers = "incident_datasets")]
fn datasets_of<Own>(engine: EngineId, _: fn(Own) -> EngineFact) -> IncidentDatasets
where
    Own: OwnIncidentDatasets<Observation>,
    Option<Own::Dataset>: From<NativeDataset>,
    EngineReportKind: From<Own::ReportKind>,
    Option<Own::Report>: From<EngineReport>,
{
    IncidentDatasets {
        engine,
        validate: |dataset, point| {
            let own = Option::<Own::Dataset>::from(dataset).ok_or_else(|| locate_error!(invalid()))?;
            Own::validate_incident_row(own, point)
        },
        explain: |dataset, ExplainedRow { original, position, opened }, access| {
            let own = Option::<Own::Dataset>::from(dataset).ok_or_else(|| locate_error!(invalid()))?;
            let point = original.records().get(position).and_then(|row| row.row().record.operational());
            let receipt = original.reference(position)?;
            Own::explain_incident_row(own, point, opened, &receipt, |kind| {
                let made = operational_reports::explain_original(EngineReportKind::from(kind), original, access)?;
                Option::<Own::Report>::from(made).ok_or_else(|| locate_error!(invalid()))
            })
        },
    }
}

pub(crate) fn validate_dataset(engine: &EngineId, dataset: NativeDataset, point: Option<&Observation>) -> Result<()> {
    culprit_model::record_native_lookup();
    match IncidentDatasets::of(engine) {
        Some(own) => (own.validate)(dataset, point),
        None => Err(locate_error!(invalid())),
    }
}

pub(crate) fn explain_dataset(
    engine: RetainedAccess<'_>,
    dataset: NativeDataset,
    row: ExplainedRow<'_>,
) -> Result<Explanation> {
    culprit_model::record_native_lookup();
    match IncidentDatasets::of(&engine.owner().id()) {
        Some(own) => (own.explain)(dataset, row, engine),
        None => Ok(Explanation::default()),
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::validate_dataset;
    use crate::telemetry::NativeDataset;
    use crate::test_support::captures;
    use culprit_model::EngineId;
    use culprit_model::error_detail::DeliveryProblem;
    use culprit_mssql::dataset::MssqlDataset;
    use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset;
    use culprit_postgres_knowledge::source_question::PostgresDataset;

    #[test]
    fn default_incident_dataset_validation_fails_closed_for_non_owning_and_portable_engines() {
        let task = captures::task_row();
        let memory = captures::memory_row();
        let task = task.operational();
        let memory = memory.operational();

        let datasets = [
            NativeDataset::Mssql(MssqlDataset::TaskSpace),
            NativeDataset::Mssql(MssqlDataset::MemoryFailures),
            NativeDataset::Postgres(PostgresDataset::TransactionMetadata),
            NativeDataset::Mysql(MysqlCaptureDataset::Galera),
        ];
        for id in ["postgres", "yugabyte", "mysql", "sqlite", "clickhouse", "unregistered"] {
            let engine = EngineId::from_static(id);
            for dataset in datasets {
                for point in [None, task, memory] {
                    let err = validate_dataset(&engine, dataset, point)
                        .expect_err("engines without native incident datasets must fail closed");
                    assert_eq!(err.detail, DeliveryProblem::Integrity.error().detail, "{id} / {dataset:?}");
                }
            }
        }

        let mssql = EngineId::from_static("mssql");
        assert!(validate_dataset(&mssql, NativeDataset::Mssql(MssqlDataset::TaskSpace), task).is_ok());
        assert!(validate_dataset(&mssql, NativeDataset::Mssql(MssqlDataset::MemoryFailures), memory).is_ok());
        assert!(validate_dataset(&mssql, NativeDataset::Mssql(MssqlDataset::WaitCounters), None).is_ok());
        assert!(validate_dataset(&mssql, NativeDataset::Mssql(MssqlDataset::TaskSpace), memory).is_err());
        assert!(validate_dataset(&mssql, NativeDataset::Mssql(MssqlDataset::MemoryFailures), task).is_err());
        assert!(validate_dataset(&mssql, NativeDataset::Mssql(MssqlDataset::TaskSpace), None).is_err());
        assert!(validate_dataset(&mssql, NativeDataset::Mssql(MssqlDataset::MemoryFailures), None).is_err());
        assert!(validate_dataset(&mssql, NativeDataset::Postgres(PostgresDataset::TransactionMetadata), None).is_err());
    }
}
