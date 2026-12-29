//! What is said about a memory-optimized table, and what isn't said when its memory couldn't be read.
use super::*;
use crate::{
    operations::table_memory::MssqlTableMemory,
    reads::{Original, Scope},
};
use culprit_model::StateSourceCoverage;
use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_mssql_portable::{plan::MssqlObjectIdentity, reports::table_memory::MssqlTableMemoryMetadata};
use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition};

fn target() -> MssqlObjectIdentity {
    MssqlObjectIdentity { database_id: 7, object_id: 100, created_without_offset: "2019-01-01T00:00:00.0000000".into() }
}

fn point() -> MssqlTableMemory {
    MssqlTableMemory {
        table: target(),
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        allocated_table_kibibytes: Some(Counter::new(9_007_199_254_740_993)),
        used_table_kibibytes: Some(Counter::new(0)),
        allocated_indexes_kibibytes: None,
        used_indexes_kibibytes: Some(Counter::new(4)),
    }
}

/// The question about one table, with the state of its read.
struct Asked {
    context: NativeReadContext,
    metadata: MssqlTableMemoryMetadata,
    coverage: StateSourceCoverage,
}

fn asked() -> Asked {
    Asked {
        context: NativeReadContext {
            target: DatabaseIdentity::server(crate::ID, "owned-db", "original.invalid", 1433, None).into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: crate::ID,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("machine"),
                    native: NativeIdentity::new("member"),
                }),
                epoch: Some("original-process-and-database".into()),
            },
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            database_writable: Some(true),
        },
        metadata: MssqlTableMemoryMetadata {
            observed_at: point().observed_at,
            schema: "dbo".into(),
            name: "Hot".into(),
            memory_optimized: Some(true),
            xtp_supported: Some(true),
            dmv_permission: Some(true),
            metadata_visible: Some(true),
            layout_available: true,
        },
        coverage: StateSourceCoverage::collected(MSSQL_TABLE_MEMORY_SOURCE.into(), 1),
    }
}

fn report(asked: &Asked, point: Option<&MssqlTableMemory>, read_complete: bool) -> Result<TableMemoryReport> {
    let key = point.map(MssqlTableMemory::key).transpose()?;
    saved_under(key.as_deref(), asked, point, read_complete)
}

fn saved_under(
    key: Option<&str>,
    asked: &Asked,
    point: Option<&MssqlTableMemory>,
    read_complete: bool,
) -> Result<TableMemoryReport> {
    let Asked { context, metadata, coverage } = asked;
    let (target, seen) = (target(), Box::new(metadata.clone()));
    let read =
        Original::new(context.clone(), Scope { target: &target, seen: &seen, database_writable: true }, coverage)?;
    explain(Reported::new(read, key.zip(point).into_iter().map(Ok), read_complete)?)
}

#[test]
fn memory_is_shown_only_for_a_table_whose_memory_this_read_could_see() {
    assert_eq!(report(&asked(), Some(&point()), true).unwrap().metrics.len(), 4);
    type Change = fn(&mut Asked);
    let changes: [(&str, Change); 9] = [
        ("no known member", |asked| asked.context.partition = SourcePartition::Target),
        ("another kind of member", |asked| {
            let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut asked.context.partition else {
                panic!()
            };
            member.kind = SharedResourceKind::Pool;
        }),
        ("before the read", |asked| asked.metadata.observed_at = "2019-12-31T23:59:59Z".into()),
        ("another time in the read", |asked| asked.metadata.observed_at = "2020-01-01T00:00:00.4Z".into()),
        ("on disk", |asked| asked.metadata.memory_optimized = Some(false)),
        ("not supported", |asked| asked.metadata.xtp_supported = Some(false)),
        ("not permitted", |asked| asked.metadata.dmv_permission = Some(false)),
        ("not visible", |asked| asked.metadata.metadata_visible = None),
        ("unknown columns", |asked| asked.metadata.layout_available = false),
    ];
    for (name, change) in changes {
        let mut asked = asked();
        change(&mut asked);
        assert!(report(&asked, Some(&point()), true).is_err(), "{name}");
    }
    assert!(saved_under(Some("another key"), &asked(), Some(&point()), true).is_err());
}

#[test]
fn unavailable_missing_native_row_disk_table_and_partial_original_are_distinct() {
    let mut source = asked();
    source.coverage = StateSourceCoverage::observed(MSSQL_TABLE_MEMORY_SOURCE.into(), 0, true);
    let missing = report(&source, None, true).unwrap();
    assert_eq!(missing.source.state, SourceState::Empty);
    assert_eq!(missing.summary, t!("view.table_memory.missing_row"));
    assert!(missing.metrics.is_empty());
    for (code, reason) in [
        (ErrorCode::PermissionDenied, t!("view.table_memory.permission")),
        (ErrorCode::Unsupported, t!("view.table_memory.unsupported")),
    ] {
        source.metadata.dmv_permission = Some(false);
        source.coverage = StateSourceCoverage::unavailable(MSSQL_TABLE_MEMORY_SOURCE.into(), code, None);
        let unavailable = report(&source, None, true).unwrap();
        assert_eq!(unavailable.source.state, SourceState::Unavailable);
        assert_eq!(unavailable.source.reason_text(), Some(reason.as_str()));
        assert!(unavailable.metrics.is_empty());
    }
    source.metadata.memory_optimized = Some(false);
    source.coverage = StateSourceCoverage::not_applicable(MSSQL_TABLE_MEMORY_SOURCE.into());
    assert_eq!(report(&source, None, true).unwrap().summary, t!("view.table_memory.not_applicable"));
    let source = asked();
    assert!(report(&source, None, true).is_err());
    let incomplete = report(&source, None, false).unwrap();
    assert_eq!(incomplete.source.state, SourceState::Unavailable);
    assert_eq!(incomplete.summary, t!("view.table_memory.unavailable"));
    let mut partial = source;
    partial.coverage = StateSourceCoverage::observed(MSSQL_TABLE_MEMORY_SOURCE.into(), 1, false);
    partial.coverage.stopped = Some(CollectionStop::RowLimit);
    let read = report(&partial, Some(&point()), true).unwrap();
    assert_eq!(read.source.state, SourceState::Partial);
    assert_eq!(read.metrics.len(), 4);
    assert!(read.limitations.contains(&t!("view.table_memory.partial")));
}
