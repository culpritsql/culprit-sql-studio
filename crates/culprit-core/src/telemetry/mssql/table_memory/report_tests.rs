use crate::telemetry::{CollectionDescription, SourceObservation};
use crate::{EngineReport, EngineReportKind, retained_synthesis::operational_reports::explain_rows};
use culprit_model::{Counter, Result};

use crate::telemetry::{NativeDataset, SnapshotDataset, StateSnapshotDescription};
use culprit_model::{SourceContinuity, SourceState, StateSourceCoverage};
use culprit_model::{
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    t,
};
use culprit_mssql::operations::table_memory::{MSSQL_TABLE_MEMORY_SOURCE, MssqlTableMemory, TableMemoryReport};
use culprit_mssql::own_reports::{MssqlReport, MssqlReportKind};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_mssql_portable::reports::table_memory::MssqlTableMemoryMetadata;
use culprit_protocol::CollectionStop;
use culprit_protocol::SourcePartition;
fn original() -> (CollectionDescription, crate::Observation) {
    let target = MssqlObjectIdentity {
        database_id: 7,
        object_id: 100,
        created_without_offset: "2019-01-01T00:00:00.0000000".into(),
    };
    let metadata = MssqlTableMemoryMetadata {
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        schema: "dbo".into(),
        name: "Hot".into(),
        memory_optimized: Some(true),
        xtp_supported: Some(true),
        dmv_permission: Some(true),
        metadata_visible: Some(true),
        layout_available: true,
    };
    let point = MssqlTableMemory {
        table: target.clone(),
        observed_at: metadata.observed_at.clone(),
        allocated_table_kibibytes: Some(Counter::new(9_007_199_254_740_993)),
        used_table_kibibytes: Some(Counter::new(0)),
        allocated_indexes_kibibytes: None,
        used_indexes_kibibytes: Some(Counter::new(4)),
    };
    let row = crate::Observation::sample(
        MSSQL_TABLE_MEMORY_SOURCE,
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlTableMemory(
            Box::new(point),
        ))),
    );
    let source = CollectionDescription {
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "db",
            "original.invalid",
            1433,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("machine"),
                native: NativeIdentity::new("member"),
            }),
            epoch: Some("original-process-and-database".into()),
        },
        source: MSSQL_TABLE_MEMORY_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Snapshot {
            snapshot: StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory)),
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(MSSQL_TABLE_MEMORY_SOURCE.into(), 1)],
            },
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope {
                target: Box::new(target),
                metadata: Box::new(metadata),
                database_writable: true,
            })),
        },
    };
    (source, row)
}
fn report(source: &CollectionDescription, rows: &[&crate::Observation], complete: bool) -> Result<TableMemoryReport> {
    let report =
        explain_rows(EngineReportKind::Mssql(MssqlReportKind::TableMemory), source, rows.iter().copied(), complete)?;
    let EngineReport::Mssql(MssqlReport::TableMemory(mut reports)) = report else { panic!("another report") };
    Ok(reports.pop().unwrap())
}
#[test]
fn four_independent_exact_native_kibibytes_are_not_rows_pressure_or_an_atomic_total() {
    let (source, row) = original();
    let read = report(&source, &[&row], true).unwrap();
    assert_eq!(read.source.state, SourceState::Collected);
    assert_eq!(read.native_rows, Some(1));
    assert_eq!(read.observed_rows, 1);
    assert_eq!(read.summary, t!("view.table_memory.recorded"));
    assert_eq!(read.metrics.len(), 4);
    assert_eq!(
        read.metrics[0].text.as_deref(),
        Some(culprit_model::format::digits("9007199254740993".into()).as_str())
    );
    assert_eq!(read.metrics[1].text.as_deref(), Some("0"));
    assert_eq!(read.metrics[2].text.as_deref(), Some(t!("view.table_memory.unknown").as_str()));
    assert_eq!(read.metrics[3].text.as_deref(), Some("4"));
    assert_eq!(
        read.limitations,
        vec![
            t!("view.table_memory.limit.point"),
            t!("view.table_memory.limit.historical"),
            t!("view.table_memory.limit.versions"),
            t!("view.table_memory.limit.population"),
            t!("view.table_memory.limit.quantities")
        ]
    );
    assert_eq!(read.original.as_ref().unwrap().context.database_writable, Some(true));
    assert_eq!(read.original.as_ref().unwrap().target.object_id, 100);
}
#[test]
fn each_native_null_is_unknown_while_real_zero_is_still_zero() {
    let (source, mut row) = original();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlTableMemory(
        point,
    ))) = &mut row.body
    else {
        panic!()
    };
    point.allocated_table_kibibytes = None;
    point.used_table_kibibytes = None;
    point.used_indexes_kibibytes = None;
    let read = report(&source, &[&row], true).unwrap();
    assert!(read.metrics.iter().all(|metric| metric.text.as_deref() == Some(t!("view.table_memory.unknown").as_str())));
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlTableMemory(
        point,
    ))) = &mut row.body
    else {
        panic!()
    };
    point.used_table_kibibytes = Some(Counter::new(0));
    assert_eq!(report(&source, &[&row], true).unwrap().metrics[1].text.as_deref(), Some("0"));
}
#[test]
fn unavailable_missing_native_row_disk_table_and_partial_original_are_distinct() {
    let (mut source, _) = original();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope { .. })),
    } = &mut source.observation
    else {
        panic!()
    };
    snapshot.records = 0;
    snapshot.sources[0] = StateSourceCoverage::observed(MSSQL_TABLE_MEMORY_SOURCE.into(), 0, true);
    let missing = report(&source, &[], true).unwrap();
    assert_eq!(missing.source.state, SourceState::Empty);
    assert_eq!(missing.summary, t!("view.table_memory.missing_row"));
    assert!(missing.metrics.is_empty());
    for (code, reason) in [
        (culprit_model::error::ErrorCode::PermissionDenied, t!("view.table_memory.permission")),
        (culprit_model::error::ErrorCode::Unsupported, t!("view.table_memory.unsupported")),
    ] {
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope { metadata, .. })),
        } = &mut source.observation
        else {
            panic!()
        };
        metadata.dmv_permission = Some(false);
        snapshot.sources[0] = StateSourceCoverage::unavailable(MSSQL_TABLE_MEMORY_SOURCE.into(), code, None);
        let unavailable = report(&source, &[], true).unwrap();
        assert_eq!(unavailable.source.state, SourceState::Unavailable);
        assert_eq!(unavailable.source.reason_text(), Some(reason.as_str()));
        assert!(unavailable.metrics.is_empty());
    }
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope { metadata, .. })),
    } = &mut source.observation
    else {
        panic!()
    };
    metadata.memory_optimized = Some(false);
    snapshot.sources[0] = StateSourceCoverage::not_applicable(MSSQL_TABLE_MEMORY_SOURCE.into());
    assert_eq!(report(&source, &[], true).unwrap().summary, t!("view.table_memory.not_applicable"));
    let (source, row) = original();
    assert!(report(&source, &[], true).is_err());
    let incomplete = report(&source, &[], false).unwrap();
    assert_eq!(incomplete.source.state, SourceState::Unavailable);
    assert_eq!(incomplete.summary, t!("view.table_memory.unavailable"));
    let mut partial = source;
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope { .. })),
    } = &mut partial.observation
    else {
        panic!()
    };
    snapshot.sources[0] = StateSourceCoverage::observed(MSSQL_TABLE_MEMORY_SOURCE.into(), 1, false);
    snapshot.sources[0].stopped = Some(CollectionStop::RowLimit);
    let read = report(&partial, &[&row], true).unwrap();
    assert_eq!(read.source.state, SourceState::Partial);
    assert_eq!(read.metrics.len(), 4);
    assert!(read.limitations.contains(&t!("view.table_memory.partial")));
}
#[test]
fn wrong_selected_object_generation_clock_source_family_and_duplicate_rows_never_attach() {
    let (source, row) = original();
    for change in ["object", "creation", "clock", "permission", "family", "scope"] {
        let mut altered = source.clone();
        if change == "scope" {
            altered.partition = SourcePartition::Target;
        } else {
            let SourceObservation::Snapshot {
                snapshot,
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope {
                        target,
                        metadata,
                        ..
                    })),
            } = &mut altered.observation
            else {
                panic!()
            };
            match change {
                "object" => target.object_id += 1,
                "creation" => target.created_without_offset = "2020-01-01T00:00:00.0000000".into(),
                "clock" => snapshot.observed_until = snapshot.observed_from.clone(),
                "permission" => metadata.dmv_permission = Some(false),
                _ => snapshot.dataset = SnapshotDataset::Indexes,
            }
        }
        assert!(report(&altered, &[&row], true).is_err(), "{change}");
    }
    assert!(report(&source, &[&row, &row], true).is_err());
}
