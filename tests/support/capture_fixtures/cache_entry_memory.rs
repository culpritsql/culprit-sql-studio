//! Synthetic, exactly selected native cache objects; no live ownership or cost qualification is claimed.
use super::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use crate::capture_fixtures::statement_grants::{StatementGrantCase, statement_grant_evidence};
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_model::ErrorCode;
use culprit_model::{
    coverage::StateSourceCoverage,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::plan_cache::{
    memory::{
        CacheEntryMemoryFocus, CacheEntryStatement, CacheKeyAttribute, MAX_CACHE_ENTRY_STATEMENTS,
        MssqlCacheEntryMemory,
    },
    runtime::CachedStatementContext,
};
use culprit_mssql::read_sources::query_store::CACHE_ENTRY_MEMORY;
use culprit_mssql_portable::reports::statements::Twins;
use culprit_protocol::TelemetryRange;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheEntryMemoryCase {
    Complete,
    Partial,
    UnknownCacheKeys,
    MissingSql,
    Empty,
    UnavailableSource,
    EightStatements,
    SetOptions,
    SameOptionsVariant,
    UnsupportedSetOptions,
    OtherContext,
    MissingPairSql,
    LiteralFragmentation,
}

pub fn cache_entry_memory_evidence_cases() -> Vec<(CacheEntryMemoryCase, CollectionDescription, Vec<TelemetryRecord>)> {
    [
        CacheEntryMemoryCase::Complete,
        CacheEntryMemoryCase::Partial,
        CacheEntryMemoryCase::UnknownCacheKeys,
        CacheEntryMemoryCase::MissingSql,
        CacheEntryMemoryCase::Empty,
        CacheEntryMemoryCase::UnavailableSource,
        CacheEntryMemoryCase::SetOptions,
        CacheEntryMemoryCase::SameOptionsVariant,
        CacheEntryMemoryCase::UnsupportedSetOptions,
        CacheEntryMemoryCase::OtherContext,
        CacheEntryMemoryCase::MissingPairSql,
        CacheEntryMemoryCase::LiteralFragmentation,
    ]
    .into_iter()
    .map(|case| {
        let (source, records) = cache_entry_memory_evidence(case);
        (case, source, records)
    })
    .collect()
}

pub fn cache_entry_memory_evidence(case: CacheEntryMemoryCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, grants) = statement_grant_evidence(StatementGrantCase::Complete);
    let TelemetryRecord::Operational(grant) = &grants[0] else { unreachable!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlStatementGrants(grant),
    )) = &grant.body
    else {
        unreachable!()
    };
    let context = source.snapshot_read_context().unwrap();
    let statements = statements(&grant.context, case);
    let entry = MssqlCacheEntryMemory {
        observed_at: "2020-01-01T06:00:02Z".into(),
        plan_handle: grant.context.identity.plan_handle.clone(),
        sql_handle: grant.context.identity.sql_handle.clone(),
        size_bytes: Counter::new(9_007_199_254_740_993),
        cache_object_type: "Compiled Plan".into(),
        object_type: "Prepared".into(),
        lookup_count: Counter::new(40),
        reference_count: Counter::new(0),
        cache_keys: if case == CacheEntryMemoryCase::UnknownCacheKeys {
            vec![CacheKeyAttribute { name: "set_options".into(), native_type: None, value: None }]
        } else {
            vec![CacheKeyAttribute {
                name: "set_options".into(),
                native_type: Some("int".into()),
                value: Some("1".into()),
            }]
        },
        statements,
    };
    let mut entries = vec![entry];
    if let Some(other) = paired_entry(&entries[0], case) {
        if case == CacheEntryMemoryCase::OtherContext {
            entries[0].cache_keys.push(user_key("1"));
        }
        entries.push(other);
    }
    // Without their handles the two entries look the same, so the reader numbers their statements.
    let mut twins = Twins::default();
    for statement in entries.iter_mut().flat_map(|entry| &mut entry.statements) {
        twins.number(&mut statement.context.identity).unwrap();
    }
    let focus = CacheEntryMemoryFocus {
        context,
        statements: entries
            .iter()
            .flat_map(|entry| entry.statements.iter().map(|statement| statement.context.clone()))
            .collect(),
    };
    assert!(entries.iter().all(|entry| entry.is_valid() && focus.accepts_entry(entry)));
    let records = if matches!(case, CacheEntryMemoryCase::Empty | CacheEntryMemoryCase::UnavailableSource) {
        vec![]
    } else {
        entries
            .into_iter()
            .map(|entry| {
                TelemetryRecord::Operational(culprit_core::Observation::sample(
                    CACHE_ENTRY_MEMORY.id,
                    entry.key().unwrap(),
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::MssqlFact::MssqlCacheEntryMemory(Box::new(entry)),
                    )),
                ))
            })
            .collect()
    };
    let coverage = if case == CacheEntryMemoryCase::UnavailableSource {
        StateSourceCoverage::unavailable(CACHE_ENTRY_MEMORY.id.into(), ErrorCode::PermissionDenied, None)
    } else {
        StateSourceCoverage::observed(
            CACHE_ENTRY_MEMORY.id.into(),
            records.len() as u32,
            case != CacheEntryMemoryCase::Partial,
        )
    };
    source.source = CACHE_ENTRY_MEMORY.id.into();
    source.observation = SourceObservation::engine_snapshot(
        StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CacheEntryMemory)),
            observed_from: "2020-01-01T06:00:02Z".into(),
            observed_until: "2020-01-01T06:00:03Z".into(),
            records: records.len() as u32,
            sources: vec![coverage],
        },
        crate::capture_fixtures::MssqlFact::CacheEntryMemoryScope { focus: Box::new(focus) },
    );
    assert!(source.observation.covers_request() && source.partition_is_consistent());
    (source, records)
}

fn paired_entry(original: &MssqlCacheEntryMemory, case: CacheEntryMemoryCase) -> Option<MssqlCacheEntryMemory> {
    if !matches!(
        case,
        CacheEntryMemoryCase::SetOptions
            | CacheEntryMemoryCase::SameOptionsVariant
            | CacheEntryMemoryCase::UnsupportedSetOptions
            | CacheEntryMemoryCase::OtherContext
            | CacheEntryMemoryCase::MissingPairSql
            | CacheEntryMemoryCase::LiteralFragmentation
    ) {
        return None;
    }
    let mut entry = original.clone();
    entry.plan_handle = "0x0506".into();
    entry.size_bytes = Counter::new(131_072);
    entry.cache_keys[0].value = Some(
        match case {
            CacheEntryMemoryCase::SameOptionsVariant => "1",
            CacheEntryMemoryCase::UnsupportedSetOptions => "4099",
            _ => "4097",
        }
        .into(),
    );
    if case == CacheEntryMemoryCase::OtherContext {
        entry.cache_keys.push(user_key("2"));
    }
    if case == CacheEntryMemoryCase::LiteralFragmentation {
        entry.sql_handle = "0x0708".into();
    }
    for statement in &mut entry.statements {
        statement.context.identity.plan_handle = entry.plan_handle.clone();
        statement.context.identity.sql_handle = entry.sql_handle.clone();
        if case == CacheEntryMemoryCase::MissingPairSql {
            statement.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
        }
    }
    Some(entry)
}

/// Two independently retained selections share one full anchor incarnation. The second context is additionally
/// observed, never asserted to have been created between the UTC points. Native selected-scope coverage stays partial.
pub fn cache_entry_memory_comparison_evidence() -> [(CollectionDescription, Vec<TelemetryRecord>); 2] {
    let (mut source, mut rows) = cache_entry_memory_evidence(CacheEntryMemoryCase::SetOptions);
    let SourceObservation::Snapshot {
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::CacheEntryMemoryScope {
                focus,
                ..
            })),
        ..
    } = &mut source.observation
    else {
        unreachable!()
    };
    focus.context.database_writable = Some(true);
    let mut previous = (source.clone(), vec![rows[0].clone()]);
    let SourceObservation::Snapshot {
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::CacheEntryMemoryScope {
                focus,
                ..
            })),
        ..
    } = &mut previous.0.observation
    else {
        unreachable!()
    };
    let TelemetryRecord::Operational(row) = &previous.1[0] else { unreachable!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlCacheEntryMemory(anchor),
    )) = &row.body
    else {
        unreachable!()
    };
    focus.statements = anchor.statements.iter().map(|statement| statement.context.clone()).collect();
    cache_entry_point(&mut previous.0, &mut previous.1, "2020-01-01T06:00:02Z", 40);
    cache_entry_point(&mut source, &mut rows, "2020-01-01T06:00:04Z", 42);
    [previous, (source, rows)]
}

fn cache_entry_point(source: &mut CollectionDescription, rows: &mut [TelemetryRecord], at: &str, lookups: u64) {
    let SourceObservation::Snapshot {
        snapshot,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::CacheEntryMemoryScope {
                ..
            })),
        ..
    } = &mut source.observation
    else {
        unreachable!()
    };
    snapshot.observed_from = at.into();
    snapshot.observed_until = at.into();
    snapshot.records = rows.len() as u32;
    snapshot.sources = vec![StateSourceCoverage::observed(source.source.clone(), rows.len() as u32, false)];
    for (index, row) in rows.iter_mut().enumerate() {
        let TelemetryRecord::Operational(row) = row else { unreachable!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlCacheEntryMemory(entry),
        )) = &mut row.body
        else {
            unreachable!()
        };
        entry.observed_at = at.into();
        entry.lookup_count = Counter::new(if index == 0 { lookups } else { 1 });
        row.key = entry.key().expect("same valid native-shaped entry at an ordered point");
    }
    assert!(source.partition_is_consistent() && source.observation.covers_request());
}

fn user_key(value: &str) -> CacheKeyAttribute {
    CacheKeyAttribute { name: "user_id".into(), native_type: Some("int".into()), value: Some(value.into()) }
}

fn statements(original: &CachedStatementContext, case: CacheEntryMemoryCase) -> Vec<CacheEntryStatement> {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let count = if case == CacheEntryMemoryCase::EightStatements { MAX_CACHE_ENTRY_STATEMENTS } else { 2 };
    let texts = (0..count)
        .map(|statement| {
            if case == CacheEntryMemoryCase::EightStatements {
                let columns = (0..50).map(|column| format!("[éééééééééé{column}]")).collect::<Vec<_>>().join(",");
                let text = format!("SELECT {columns} FROM dbo.cache_input_{statement} WHERE id=9264");
                assert!(text.encode_utf16().count() <= 1024);
                assert!(text.len() > 1024, "each available statement exceeds the warehouse's UTF-8 preview");
                text
            } else {
                format!("SELECT value FROM dbo.cache_input_{statement} WHERE id=9264")
            }
        })
        .collect::<Vec<_>>();
    let batch_bytes = texts.join("; ").encode_utf16().count() * 2;
    let mut start = 0u32;
    texts
        .into_iter()
        .enumerate()
        .map(|(index, text)| {
            let mut context = original.clone();
            let bytes = (text.encode_utf16().count() * 2) as u32;
            context.identity.statement_start_bytes = start;
            context.identity.statement_end_bytes = if index + 1 == count { -1 } else { (start + bytes) as i32 };
            context.source_text_bytes = Some(Counter::new(batch_bytes as u64));
            start += bytes + 4;
            let statement = if case == CacheEntryMemoryCase::MissingSql {
                DefinitionPayload::Unavailable {
                    reason: if index == 0 { PayloadUnavailable::Restricted } else { PayloadUnavailable::NotCollected },
                }
            } else {
                DefinitionPayload::sql_with_grammar(
                    &text,
                    roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
                )
            };
            CacheEntryStatement { context, statement }
        })
        .collect()
}

pub fn assert_cache_entry_memory_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    crate::capture_fixtures::assert_operational_capture(capture, source, records);
    let SourceObservation::Snapshot {
        snapshot,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::CacheEntryMemoryScope {
                focus,
            })),
        ..
    } = &source.observation
    else {
        panic!()
    };
    assert_eq!(snapshot.dataset, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CacheEntryMemory)));
    assert!(focus.is_valid());
    assert_eq!(source.observation.range().unwrap(), TelemetryRange::Focused { key: focus.key().unwrap() });
    for row in capture.records() {
        let TelemetryRecord::Operational(observation) = &row.row().record else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlCacheEntryMemory(entry),
        )) = &observation.body
        else {
            panic!()
        };
        assert!(focus.accepts_entry(entry));
        let definitions = row.row().record.definition_payloads().collect::<Vec<_>>();
        assert_eq!(definitions.len(), entry.statements.len());
        for (index, definition) in definitions.iter().enumerate() {
            assert_eq!(definition.pointer, format!("/record/data/body/data/fact/data/statements/{index}/statement"));
        }
    }
}
