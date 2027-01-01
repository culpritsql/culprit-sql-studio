//! A SQL Server file that answered slowly, and the Query Store of an hour in which one statement read from the storage.
use super::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use crate::capture_fixtures::{
    MssqlFact,
    cleanup::{CleanupCase, cleanup_evidence},
    queries::query_store_evidence,
};
use culprit_core::{Observation, ObservationBody, facts::EngineFact};
use culprit_model::{
    Counter, FileKind, ResetMarker, StateSourceCoverage, UtcInstant,
    plan::{DefinitionPayload, digest},
    resources::{FileIoContext, FileIoCounters, FileScope},
    runtime_measurement::{RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit, StatementReferences},
};
use culprit_protocol::{CollectionTarget, QueryIdGeneration, query_definitions::NativeDefinitionIdentity};

/// What the statement read from the storage in its hour.
pub const PAGES: u64 = 90_000;
pub const STATEMENT: &str = "SELECT line_id, amount FROM dbo.order_lines WHERE shipped_at IS NULL";

/// The data file of a database that took this many milliseconds for each read. The server says since when it runs, and not
/// since when it has counted the file.
pub fn slow_file(average: u64, started_at: Option<&str>) -> (CollectionDescription, Vec<TelemetryRecord>) {
    const READS: u64 = 500_000;
    let id = culprit_model::coverage::sources::FILE_LATENCY;
    let (mut source, _) = cleanup_evidence(CleanupCase::LocalLoggedGenerator);
    let snapshot = source.observation.snapshot().unwrap().clone();
    let started_at = started_at.map(|at| UtcInstant::parse(at).unwrap());
    source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        records: 1,
        sources: vec![StateSourceCoverage::collected(id.into(), 1).with_server_start(started_at)],
        ..snapshot
    });
    let file = FileIoCounters {
        native_database_id: "5".into(),
        database: Some(source.target.database().unwrap().database.clone()),
        file_id: "1".into(),
        native_name: Some("shop_data".into()),
        native_type: Some("0".into()),
        kind: FileKind::Data,
        context: FileIoContext::STORAGE,
        scope: FileScope::Database,
        reset: ResetMarker::Unknown,
        reads: Counter::new(READS),
        read_ms: Some(Counter::new(READS * average)),
        queued_read_ms: None,
        read_bytes: Some(Counter::new(READS * 8192)),
        writes: Counter::new(0),
        write_ms: Some(Counter::new(0)),
        queued_write_ms: None,
        write_bytes: Some(Counter::new(0)),
        logical_size: None,
        maximum_size: None,
        size_on_disk_bytes: None,
        sample_uptime_ms: Some(Counter::new(86_400_000)),
    };
    let key = culprit_mssql::resources::files::file_io_key(&file);
    let fact = EngineFact::Mssql(MssqlFact::FileIo(Box::new(file)));
    (source, vec![TelemetryRecord::Operational(Observation::sample(id, key, ObservationBody::Engine(fact)))])
}

/// The Query Store of the same database, from one full hour to the next.
pub fn who_read(target: &CollectionTarget, hour: u32) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut rows) = query_store_evidence("41");
    source.target = target.clone();
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!("a history") };
    history.query_ids = QueryIdGeneration::Known { id: digest(b"as it is now") };
    history.interval.from = format!("2020-01-01T{hour:02}:00:00Z");
    history.interval.until = format!("2020-01-01T{:02}:00:00Z", hour + 1);
    // The ID of a definition names the database, and that changed.
    let (mut query_id, mut plan_id) = (None, None);
    for row in &mut rows {
        match row {
            TelemetryRecord::QueryDefinition(text) => {
                text.id = text.identity.definition_id(&source).unwrap();
                text.source_text_bytes = Some((STATEMENT.len() * 2).to_string());
                text.sql = DefinitionPayload::from_redacted_text(STATEMENT.into());
                query_id = Some(text.id.clone());
            }
            TelemetryRecord::PlanDefinition(plan) => {
                plan.id = plan.identity.definition_id(&source).unwrap();
                plan.query_definition_id = query_id.clone();
                plan_id = Some(plan.id.clone());
            }
            _ => {}
        }
    }
    let known = |references: &mut StatementReferences| {
        references.query.as_mut().unwrap().definition_id = query_id.clone();
        references.plan.as_mut().unwrap().definition_id = plan_id.clone();
    };
    for row in &mut rows {
        match row {
            // One row for each way in which a run can end.
            TelemetryRecord::QueryRuntime(runs) => {
                known(&mut runs.key.references);
                runs.executions = Counter::new(3_000);
                runs.first_execution_at = Some(format!("2020-01-01T{hour:02}:00:00.123456000Z"));
                runs.last_execution_at = Some(format!("2020-01-01T{hour:02}:59:59.999999000Z"));
                let pages = RuntimeMetricUnit::Pages { bytes_per_page: 8_192 };
                runs.metrics.push(RuntimeMetric::average(RuntimeMetricKey::PhysicalReads, pages, 10.0));
            }
            TelemetryRecord::QueryWaits(waits) => known(&mut waits.key.references),
            _ => {}
        }
    }
    (source, rows)
}
