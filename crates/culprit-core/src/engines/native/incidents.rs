//! Qualify the original evidence for a diagnostic episode and supply its explanations.

use crate::retained_synthesis::checks_synthesis::explanations::Explanation;
use culprit_model::Result;

pub trait NativeIncidentReports: Send + Sync {
    /// Validate that a `SnapshotDataset::Native` row at `point` is well-formed for incident synthesis.
    fn validate_dataset(
        &self,
        _dataset: crate::telemetry::NativeDataset,
        _point: Option<&crate::Observation>,
    ) -> culprit_model::Result<()> {
        Err(culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()))
    }

    /// Explain a `SnapshotDataset::Native` incident observation selected at `position`.
    fn explain_dataset(
        &self,
        _dataset: crate::telemetry::NativeDataset,
        _original: &crate::evidence::NativeProjection<'_>,
        _position: usize,
        _engine: crate::retained_synthesis::RetainedAccess<'_>,
    ) -> Result<Explanation> {
        Ok(Explanation::default())
    }

    /// Optional explanation and next step for one qualified, direct blocking edge.
    fn focused_lock_guidance(
        &self,
        _head: &culprit_model::ActivityKey,
        _wait_type: &str,
        _lock: &crate::blocking::LockWait,
    ) -> Option<(culprit_model::i18n::Message, culprit_model::i18n::Message)> {
        None
    }
}

impl NativeIncidentReports for super::Portable {}

#[cfg(test)]
mod tests {
    use crate::telemetry::NativeDataset;
    use crate::test_support::captures;
    use culprit_model::EngineId;
    use culprit_model::error_detail::DeliveryProblem;
    use culprit_mssql_portable::capture::MssqlDataset;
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
            let incidents = super::super::native_spec_for_id(&engine).incidents();
            for dataset in datasets {
                for point in [None, task, memory] {
                    let err = incidents
                        .validate_dataset(dataset, point)
                        .expect_err("engines without native incident datasets must fail closed");
                    assert_eq!(err.detail, DeliveryProblem::Integrity.error().detail, "{id} / {dataset:?}");
                }
            }
        }

        let mssql = super::super::native_spec_for_id(&EngineId::from_static("mssql")).incidents();
        assert!(mssql.validate_dataset(NativeDataset::Mssql(MssqlDataset::TaskSpace), task).is_ok());
        assert!(mssql.validate_dataset(NativeDataset::Mssql(MssqlDataset::MemoryFailures), memory).is_ok());
        assert!(mssql.validate_dataset(NativeDataset::Mssql(MssqlDataset::TaskSpace), memory).is_err());
        assert!(mssql.validate_dataset(NativeDataset::Mssql(MssqlDataset::TaskSpace), None).is_err());
    }
}
