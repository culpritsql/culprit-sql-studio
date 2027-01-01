use culprit_check_kit::test_support::{ScanFixture, counted_for};
use culprit_model::{
    CaptureIdentity, CaptureRevision, Counter, CounterStart, DatabaseIdentity, FileKind, MeasurementScope,
    NativeIdentity, SharedResourceIdentity, SharedResourceKind, SignalScope, SourceContinuity, StateSourceCoverage,
    UtcInstant,
    catalog::Setting,
    coverage::sources,
    plan::digest,
    posture::{POSTURE_SOURCE, PostureSnapshot},
    resources::{FileScope, Signal, SignalUnit, SpaceUsage, signal_id},
    waits::{WaitClass, WaitStat},
    workload::{PlanVariant, QueryFamily, RecordedTotals, RecordedWaits, StatementOrigin, family::RecordedWork},
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::{
    plan_cache::{
        PlanCacheUse,
        runtime::{
            CachedCounterDistribution, CachedRuntimeMetric, CachedStatementContext, CachedStatementIdentity,
            CachedStatementRuntime,
            read::{CachedRuntimeReadOrigin, cached_statement_read_id},
        },
    },
    plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
    read_sources::query_store::PLAN_CACHE,
    reads::Example,
    snapshot_facts::MssqlSnapshotFacts,
    suspect_pages::{
        PageDamage, READ as SUSPECT_PAGES_READ, SuspectPage, SuspectPageRow, SuspectPagesRead, SuspectPagesScope,
        sample as suspect_page_sample,
    },
    workload_advice::{TuningAdvice, TuningRecommendation, tuning},
};
use culprit_protocol::{CapturedReadFields, CollectionDescriptionFields, ObservationFrame, SourcePartition};
use serde_json::json;

use super::{CheckedRead, draft, fixture, forgotten_transaction, of_the_server, sequence};
use crate::{
    Observation, ObservationBody, SnapshotDraft,
    facts::{EngineFact, MssqlFact},
    source_id,
    telemetry::{
        CachedRuntimeRead, CollectionDescription, NativeDataset, SnapshotDataset, SourceObservation,
        StateSnapshotDescription,
    },
};

fn suspect_pages_read_of(identity: DatabaseIdentity, active: &str, total: &str) -> SuspectPagesRead {
    let point = suspect_page_sample(
        SuspectPageRow {
            database: identity.database.clone(),
            native_database_id: 7,
            database_writable: Some(true),
            active_rows: Counter::parse(active).unwrap(),
            retained_rows: Counter::parse(total).unwrap(),
            table_is_full: false,
            page_verify: None,
            last_good_checkdb_without_offset: None,
            before_database: None,
            last_reported_time_without_offset: None,
            pages: Vec::new(),
        },
        UtcInstant::parse("2020-01-01T00:00:00.5000000Z").unwrap(),
    )
    .unwrap();
    CapturedReadFields {
        description: CollectionDescriptionFields {
            target: identity.into(),
            partition: SourcePartition::Target,
            source: SUSPECT_PAGES_READ.source_id(),
            continuity: SourceContinuity::Unverified,
            scope: SuspectPagesScope::Scan { database_writable: Some(true) },
            observation: ObservationFrame::Snapshot {
                observed_from: UtcInstant::parse("2020-01-01T00:00:00Z").unwrap(),
                observed_until: UtcInstant::parse("2020-01-01T00:00:01Z").unwrap(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(SUSPECT_PAGES_READ.source.name.into(), 1)],
            },
        },
        read_complete: true,
        rows: vec![point],
    }
}

fn spills_runtime_read(identity: DatabaseIdentity, pages: u64) -> CachedRuntimeRead {
    let dist = |value: u64| CachedCounterDistribution {
        total: Counter::new(value),
        last: Counter::new(value),
        minimum: Counter::new(0),
        maximum: Counter::new(value),
    };
    let mut counters = CachedRuntimeMetric::ALL
        .into_iter()
        .filter(|metric| metric.is_required())
        .map(|metric| (metric, dist(17)))
        .collect::<std::collections::BTreeMap<_, _>>();
    counters.insert(CachedRuntimeMetric::SpilledPages, dist(pages));
    let point = CachedStatementRuntime {
        context: CachedStatementContext {
            identity: CachedStatementIdentity {
                twin: 0,
                plan_handle: "0xaabbccdd".into(),
                sql_handle: "0xeeff0011".into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2020-01-01T11:00:00.003".into(),
                plan_generation: "2".into(),
            },
            database_id: 7,
            query_hash: Some("0x0123456789ABCDEF".into()),
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: None,
            source_text_complete: false,
        },
        query_plan_hash: Some("0x0123456789ABCDEF".into()),
        executions: Some(Counter::new(17)),
        counters,
        last_execution_without_offset: Some("1900-01-01T00:00:00.003".into()),
        reset: culprit_model::time::ResetMarker::Unknown,
    };
    let row = crate::Observation::sample(
        PLAN_CACHE.id,
        point.context.identity.row_name().unwrap().into_text(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCachedRuntime(
            Box::new(point),
        ))),
    );
    let capture = CaptureIdentity {
        observation_id: digest(b"1")[..32].into(),
        revision: Some(CaptureRevision { outbox_id: "a".repeat(32), owner_epoch: "1".into(), sequence: "1".into() }),
    };
    CachedRuntimeRead {
        origin: CachedRuntimeReadOrigin::NativeRead { read_id: cached_statement_read_id(&capture).unwrap() },
        description: CollectionDescription {
            target: identity.into(),
            source: "fixture-reader".into(),
            continuity: SourceContinuity::Unverified,
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::MSSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("native-namespace"),
                    native: NativeIdentity::new("native-member"),
                }),
                epoch: Some("native-process".into()),
            },
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)),
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(PLAN_CACHE.id.into(), 1)],
            }),
        },
        observations: vec![row],
        read_complete: true,
        statements: Default::default(),
    }
}

fn space(kind: FileKind, name: &str, used_bytes: f64, reuse_wait: Option<&str>) -> SpaceUsage {
    SpaceUsage {
        origin: None,
        parts: Vec::new(),
        name: name.into(),
        kind,
        scope: FileScope::Database,
        total_bytes: 1_000_000_000.0,
        used_bytes,
        growth_enabled: Some(false),
        limit_bytes: None,
        reuse_wait: reuse_wait.map(str::to_owned),
    }
}

pub(super) fn checked_reads() -> Vec<CheckedRead> {
    let examples = Example::all().into_iter();
    let read = examples.map(|example| {
        let seen = example.rows.into_iter().map(|row| row.observed::<_, _, _, _>().unwrap());
        let rows = seen.map(|row| {
            let fact: MssqlFact = row.fact;
            Observation::new(row.source, row.scope, ObservationBody::Engine(EngineFact::Mssql(fact)))
        });
        (example.source.name, rows.collect())
    });
    read.collect()
}

/// Nobody checks it, backs it up or watches its files.
pub(super) fn unattended() -> SnapshotDraft {
    let read = [
        POSTURE_SOURCE,
        source_id::FILE_CAPACITY,
        source_id::LOG_CAPACITY,
        source_id::TEMP_CAPACITY,
        culprit_mssql::suspect_pages::SOURCE,
        sources::SEQUENCE_CAPACITY,
    ];
    let mut scan = draft(fixture(&culprit_mssql_portable::PROFILE), &read);
    scan.set_posture(Some(Box::new(PostureSnapshot {
        unencrypted_sessions: Some(4),
        auditing_enabled: Some(false),
        last_full_backup_days: Some(20.0),
        last_integrity_check_days: Some(45.0),
        ..Default::default()
    })));
    scan.set_spaces(vec![
        space(FileKind::Data, "PRIMARY", 970_000_000.0, None),
        space(FileKind::Log, "Transaction log", 900_000_000.0, Some("ACTIVE_TRANSACTION")),
    ]);
    scan.set_sequences(vec![sequence("invoice_number", i32::MAX as u32 - 50)]);
    let mut damaged = suspect_pages_read_of(scan.database_identity(), "1", "1");
    damaged.rows[0].row.pages.push(SuspectPage {
        file_id: 1,
        page_id: 4_711,
        damage: PageDamage::BadChecksum,
        last_reported_time_without_offset: "2019-12-30T15:00:00.123".into(),
        minutes_ago: Some(2_340),
    });
    scan.native = Some(MssqlSnapshotFacts { suspect_pages: Some(damaged), ..Default::default() }.into());
    scan
}

/// One statement that Query Store has as two queries, the slower one first, as its reader returns them. Together they did
/// 7% of the work.
pub(super) fn one_statement() -> SnapshotDraft {
    const READ: &str = "SELECT total FROM app.orders WHERE customer_id = @P1";
    let work =
        |calls: f64, elapsed_ms: f64| RecordedWork { calls, elapsed_ms: Some(elapsed_ms), ..RecordedWork::nothing() };
    let fixture = fixture(&culprit_mssql_portable::PROFILE)
        .query("61", READ, |query| (query.total_time_ms, query.mean_time_ms) = (40_000.0, 40.0))
        .query("62", READ, |query| (query.total_time_ms, query.mean_time_ms) = (30_000.0, 30.0))
        .other_work(930_000.0)
        .recorded_statement("0A", &[("61", work(1_000.0, 40_000.0)), ("62", work(1_000.0, 30_000.0))])
        .recorded_elsewhere(&work(10_000.0, 930_000.0));
    draft(fixture, &[])
}

/// What Query Store and the plan cache remember about statements.
pub(super) fn recorded_statements() -> SnapshotDraft {
    const ONE_CUSTOMER: &str = "SELECT id FROM app.orders WHERE customer_id = @P1";
    let plan = |id: &str, executions: f64, mean_time_ms: f64| -> PlanVariant {
        serde_json::from_value(json!({
            "id": id, "executions": executions, "total_time_ms": executions * mean_time_ms,
            "mean_time_ms": mean_time_ms, "first_seen": null, "last_seen": null, "is_forced": false
        }))
        .unwrap()
    };
    let one_literal = |id: u32| format!("SELECT id FROM app.orders WHERE reference = 'A{id}'");
    let fixture = fixture(&culprit_mssql_portable::PROFILE)
        .query("60", "SELECT id, body FROM app.documents", |query| {
            query.total_time_ms = 40_000.0;
            query.mean_time_ms = query.total_time_ms / query.executions;
            query.waits = vec![WaitStat {
                mechanism: None,
                category: Some(WaitClass::Network),
                wait_type: Some("Network IO".into()),
                wait_ms: Some(30_000.0),
                tasks: None,
            }];
        })
        .query("42", ONE_CUSTOMER, |query| {
            query.plans = vec![plan("815", 980.0, 2.0), plan("685", 20.0, 3_400.0)];
            query.total_time_ms = query.plans.iter().map(|plan| plan.total_time_ms).sum();
            query.mean_time_ms = query.total_time_ms / query.executions;
        })
        .query("51", &one_literal(51), |_| {})
        .query("52", &one_literal(52), |_| {})
        .with(|fields| {
            fields.query_families.push(QueryFamily {
                key: "0x0123456789ABCDEF".into(),
                sample: one_literal(51),
                variants: 4_000.0,
                executions: 4_000.0,
                total_time_ms: 4_000.0,
                cached_bytes: Some(200_000_000.0),
                query_ids: vec!["51".into(), "52".into()],
            });
        });
    let mut scan = draft(
        fixture,
        &[tuning::SOURCE, culprit_mssql::read_sources::query_store::PLAN_CACHE_USE.id, CACHED_RUNTIME_READ_SOURCE],
    );
    let advice = TuningRecommendation {
        name: "PR_9".into(),
        kind: "FORCE_LAST_GOOD_PLAN".into(),
        state: Some("Active".into()),
        query_id: Some("9".into()),
        recommended_plan_id: Some("9".into()),
        regressed_plan_id: Some("3".into()),
        estimated_gain: Some(0.75),
        ..Default::default()
    };
    let tuning = TuningAdvice { recommendations: vec![advice], ..Default::default() };
    let plan_cache = PlanCacheUse {
        single_use_plans: 30_000.0,
        single_use_bytes: 900_000_000.0,
        total_plans: 40_000.0,
        total_bytes: 1_500_000_000.0,
    };
    scan.native =
        Some(MssqlSnapshotFacts { tuning: Some(tuning), plan_cache: Some(plan_cache), ..Default::default() }.into());
    crate::analysis::checks::own::mssql_tests::compilation_policy::install(&mut scan);
    crate::analysis::statement_grant_fixture::install(&mut scan);
    // 64 MB in each of the 17 runs.
    let spills = spills_runtime_read(scan.database_identity(), 17 * 8_192);
    culprit_mssql::facts::scan::set_cached_runtime(&mut scan, Some(Box::new(spills))).unwrap();
    scan
}

/// Statements queue for memory, for their compilation, for fresh statistics and for each other's locks, the server
/// compiles far too often, and a session forgot to end its transaction.
pub(super) fn pressed() -> SnapshotDraft {
    const WAIT_MS: f64 = 14_400_000.0;
    let counted = |key: &str, value: f64, unit: SignalUnit| Signal {
        scope: SignalScope::Cumulative,
        counted_from: counted_for(ScanFixture::WINDOW_HOURS, ScanFixture::TAKEN_AT, CounterStart::ServerStart),
        ..of_the_server(key, value, unit)
    };
    let queue = |key: &str, waiting: f64| Signal {
        measurement_scope: Some(MeasurementScope::Database),
        ..Signal::new(key, key, waiting, SignalUnit::Count, SignalScope::Now)
    };
    let signals = vec![
        counted(signal_id::THREADPOOL_WAIT_MS, 0.0, SignalUnit::Milliseconds),
        counted(signal_id::COMPILES_PER_BATCH, 40.0, SignalUnit::Percent),
        counted(signal_id::BATCH_REQUESTS, 50.0, SignalUnit::PerSecond),
        queue(signal_id::MEMORY_GRANTS_PENDING, 5.0),
        queue(signal_id::COMPILATION_WAITING, 2.0),
    ];
    let work = |calls: f64, elapsed_ms: f64, lock_ms: f64| {
        let waits = RecordedWaits { known_ms: [(WaitClass::Lock, lock_ms)].into(), unassigned_ms: 0.0 };
        let totals = RecordedTotals { waits: Some(waits), ..RecordedTotals::nothing() };
        RecordedWork { calls, elapsed_ms: Some(elapsed_ms), cpu_ms: None, totals, ..RecordedWork::nothing() }
    };
    let fixture = fixture(&culprit_mssql_portable::PROFILE)
        .dating_counters(CounterStart::ServerStart)
        .table("orders", |table| {
            table.dead_rows = None;
            (table.is_heap, table.rows, table.forwarded_fetches) = (Some(true), Some(1_000_000.0), Some(1_000_000.0));
        })
        .query("77", "UPDATE app.orders SET state = 1 WHERE id = @P1", |_| {})
        .recorded_statement("0A", &[("77", work(1_014.0, 6_000.0, 4_849.0))])
        .recorded_elsewhere(&work(50_000.0, 1_240_205.0, 106.0))
        .with(|fields| {
            fields.query_families.push(QueryFamily {
                key: "0x0123456789ABCDEF".into(),
                sample: "SELECT total FROM app.orders WHERE id = 7".into(),
                variants: 500.0,
                executions: 500.0,
                total_time_ms: 500.0,
                cached_bytes: None,
                query_ids: Vec::new(),
            });
            fields.waits.push(WaitStat {
                mechanism: None,
                category: None,
                wait_type: Some("WAIT_ON_SYNC_STATISTICS_REFRESH".into()),
                wait_ms: Some(WAIT_MS),
                tasks: None,
            });
            fields.settings.push(Setting {
                name: "is_auto_update_stats_async_on".into(),
                value: "0".into(),
                default_value: None,
                scope: "database".into(),
            });
            let pressure = fields.pressure.get_or_insert_default();
            pressure.signals = signals;
            pressure.oldest_transaction = Some(forgotten_transaction());
        });
    draft(fixture, &[sources::WAITS, sources::RESOURCES, sources::OPEN_TRANSACTIONS])
}
