//! Suggested indexes, index counters and tuning advice say little alone. They are judged beside the saved catalog.
use super::*;
use crate::capture_fixtures::MssqlFact;
use crate::capture_fixtures::compilation_definitions::compilation_definition_evidence_cases;
use culprit_core::{Observation, ObservationBody, facts::EngineFact};
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use culprit_model::{ResetMarker, check_evidence::CheckStatus};
use culprit_mssql::catalog::{
    index_operations::{MssqlIndexCounter as Counted, MssqlIndexIdentity, MssqlIndexOperations},
    missing_indexes::MssqlMissingIndexSnapshot,
    tables::{MssqlTableSizeSource, MssqlTableSnapshot},
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::plan_cache::runtime::CachedRuntimeMetric;
use culprit_mssql::reads::{DeclaredRead, ReadRow};

const RECORDED_AT: &str = "2020-01-01T12:02:00Z";

fn native(dataset: MssqlDataset) -> SnapshotDataset {
    SnapshotDataset::Native(NativeDataset::Mssql(dataset))
}

async fn state(
    anchor: &NativeProjection<'_>,
    dataset: MssqlDataset,
    source_id: &str,
    key: String,
    fact: MssqlFact,
) -> EvidenceCapture {
    let body = ObservationBody::Engine(EngineFact::Mssql(fact));
    let rows = vec![TelemetryRecord::Operational(Observation::sample(source_id, key, body))];
    let at = "2020-01-01T11:00:00Z";
    let source = source(anchor, native(dataset), source_id, at, rows.len(), false);
    capture(source, rows, 40, at, EvidenceFamily::OperationalSamples).await
}

/// The saved catalog that the other captures are judged beside. Its table is large enough for an index to pay.
async fn catalog(anchor: &NativeProjection<'_>) -> (MssqlTableSnapshot, [EvidenceCapture; 4]) {
    let at = "2020-01-01T10:00:00Z";
    let (source, mut rows) = table_rows(anchor, at, false);
    let TelemetryRecord::Operational(Observation {
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlTable(table))),
        ..
    }) = &mut rows[0]
    else {
        panic!("table")
    };
    table.estimated_rows = Some(Counter::new(5_000_000));
    table.size_source = MssqlTableSizeSource::PartitionStatistics;
    table.data_bytes = Some(Counter::new(2_000_000_000));
    let table = table.as_ref().clone();
    let tables = capture(source, rows, 30, at, EvidenceFamily::OperationalSamples).await;
    let indexes = index(anchor, "2020-01-01T10:01:00Z", 31, false, false).await;
    let at = "2020-01-01T10:03:00Z";
    let name = culprit_model::coverage::sources::FOREIGN_KEYS;
    let source = self::source(anchor, SnapshotDataset::ForeignKeys, name, at, 0, false);
    let foreign_keys = capture(source, vec![], 33, at, EvidenceFamily::ObjectDefinitions).await;
    (table, [tables, indexes, columns(anchor, "2020-01-01T10:02:00Z", 32).await, foreign_keys])
}

fn found(diagnosis: &culprit_core::DerivedDiagnosis, check: &str) -> usize {
    diagnosis.findings.iter().filter(|row| row.finding.check == check).count()
}

fn status(diagnosis: &culprit_core::DerivedDiagnosis, check: &str) -> (CheckStatus, bool) {
    let checks = &diagnosis.description.finding_evaluations.checks;
    let state = checks.iter().find(|state| state.check == check).unwrap_or_else(|| panic!("{check}"));
    (state.status, state.reason.is_some())
}

fn suggestion(table: &MssqlTableSnapshot, seeks: u64) -> MssqlMissingIndexSnapshot {
    MssqlMissingIndexSnapshot {
        table: table.identity.clone(),
        schema: table.schema.clone(),
        table_name: table.name.clone(),
        index_handle: 3,
        group_handle: 4,
        equality: vec!["customer_id".into()],
        inequality: vec![],
        include: vec![],
        seeks: Counter::new(seeks),
        scans: Counter::new(0),
        average_query_cost: 120.0,
        estimated_impact_percent: 95.0,
        last_seek_without_offset: Some("2020-01-01T10:59:00".into()),
        last_scan_without_offset: None,
        last_used: Some("2020-01-01T10:59:00Z".into()),
        reset: ResetMarker::Unknown,
        query_hashes: Some(vec![]),
    }
}

#[tokio::test]
async fn a_saved_suggestion_is_advice_beside_its_table_and_says_so_when_the_table_is_missing() {
    let query = query().await;
    let anchor = query.verified_original().unwrap();
    let (table, catalog) = catalog(&anchor).await;
    let catalog = catalog.each_ref();
    let suggested = async |seeks| {
        let row = suggestion(&table, seeks);
        assert!(row.is_valid());
        let source_id = culprit_mssql::read_sources::catalog::MISSING_INDEXES.id;
        let key = row.key().unwrap();
        state(&anchor, MssqlDataset::MissingIndexes, source_id, key, MssqlFact::MssqlMissingIndex(Box::new(row))).await
    };

    let often = suggested(50_000).await;
    let advised = policy().synthesize_captures(&often, &catalog, RECORDED_AT, &display()).unwrap();
    advised.validate().unwrap();
    assert_eq!(found(&advised, "missing-index"), 1);

    // Asked for three times: below the limit of the check.
    let rarely = suggested(3).await;
    let quiet = policy().synthesize_captures(&rarely, &catalog, RECORDED_AT, &display()).unwrap();
    assert_eq!(quiet.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    assert_eq!(found(&quiet, "missing-index"), 0);

    // Without the tables nobody can say what the index would cost, and the check doesn't stay silent about that.
    let alone = policy().synthesize_captures(&often, &[], RECORDED_AT, &display()).unwrap();
    assert_eq!(found(&alone, "missing-index"), 0);
    assert_eq!(status(&alone, "missing-index"), (CheckStatus::Unavailable, true));
}

/// What SQL Server counted on the saved index since its metadata was loaded.
fn counted(table: &MssqlTableSnapshot, waits: &[(Counted, u64)]) -> MssqlIndexOperations {
    use Counted::*;
    let mut counters: std::collections::BTreeMap<_, _> = [
        RowLockWaits,
        RowLockWaitMs,
        PageLockWaits,
        PageLockWaitMs,
        PageLatchWaits,
        PageLatchWaitMs,
        LockEscalations,
        LockEscalationAttempts,
        LeafInserts,
    ]
    .map(|counter| (counter, Some(Counter::new(0))))
    .into();
    counters.extend(waits.iter().map(|&(counter, value)| (counter, Some(Counter::new(value)))));
    MssqlIndexOperations {
        identity: MssqlIndexIdentity {
            database_id: table.identity.database_id,
            object_id: table.identity.object_id,
            index_id: 2,
            partition_number: 1,
            hobt_id: Some("9007199254740993".into()),
        },
        schema: Some(table.schema.clone()),
        object: Some(table.name.clone()),
        index: Some("ix_recorded".into()),
        object_type: Some("U".into()),
        engine_internal: Some(false),
        leading_key_is_identity: Some(false),
        leading_key_default: None,
        optimize_for_sequential_key: Some(false),
        counters,
        reset: ResetMarker::Unknown,
    }
}

#[tokio::test]
async fn saved_index_waits_are_judged_on_the_saved_index() {
    use Counted::*;
    let query = query().await;
    let anchor = query.verified_original().unwrap();
    let (table, catalog) = catalog(&anchor).await;
    let catalog = catalog.each_ref();
    let judged = async |waits: &[(Counted, u64)]| {
        let row = counted(&table, waits);
        assert!(row.is_valid());
        let source_id = DeclaredRead::IndexOperations.source();
        let key = row.identity.key().unwrap();
        let fact = MssqlFact::MssqlIndexOperations(Box::new(row));
        let counters = state(&anchor, MssqlDataset::IndexOperations, source_id, key, fact).await;
        policy().synthesize_captures(&counters, &catalog, RECORDED_AT, &display()).unwrap()
    };

    let waited =
        [(RowLockWaits, 5_000), (RowLockWaitMs, 900_000), (PageLatchWaits, 50_000), (PageLatchWaitMs, 900_000)];
    let busy = judged(&waited).await;
    busy.validate().unwrap();
    assert_eq!(found(&busy, "hot-rows"), 1);
    assert_eq!(found(&busy, "last-page-insert"), 1);

    let quiet = judged(&[]).await;
    assert_eq!(quiet.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    for check in ["hot-rows", "last-page-insert", "lock-escalations"] {
        assert_eq!(found(&quiet, check), 0, "{check}");
    }
}

/// The state of Query Store, as the collector saves it with the other settings.
async fn query_store(anchor: &NativeProjection<'_>) -> EvidenceCapture {
    let at = "2020-01-01T10:02:00Z";
    let (_, mut rows) = settings_rows(anchor, at, Some("READ_WRITE"), false);
    let TelemetryRecord::Setting(setting) = &mut rows[0] else { panic!("setting") };
    setting.source = culprit_mssql::read_sources::query_store::QUERY_STORE_SETTINGS.id.into();
    setting.namespace = "sys.database_query_store_options".into();
    setting.name = "actual_state_desc".into();
    let source = source(
        anchor,
        SnapshotDataset::Settings,
        culprit_mssql::read_sources::query_store::QUERY_STORE_SETTINGS.id,
        at,
        rows.len(),
        false,
    );
    capture(source, rows, 32, at, EvidenceFamily::SettingObservations).await
}

#[tokio::test]
async fn saved_tuning_advice_is_judged_and_a_forced_plan_only_while_query_store_is_known_to_work() {
    let query = query().await;
    let anchor = query.verified_original().unwrap();
    let settings = query_store(&anchor).await;
    let at = "2020-01-01T11:00:00Z";
    let (_, rows) = crate::capture_fixtures::tuning::tuning_scope_evidence();
    // The first two rows are the forced plan and the recommendation of the database's own history.
    let [forced, recommended]: [TelemetryRecord; 2] = rows.into_iter().take(2).collect::<Vec<_>>().try_into().unwrap();
    let saved = async |row: TelemetryRecord, source_id: &str, context: &[&EvidenceCapture]| {
        let source = source(&anchor, native(MssqlDataset::Tuning), source_id, at, 1, false);
        let tuning = capture(source, vec![row], 41, at, EvidenceFamily::TuningObservations).await;
        policy().synthesize_captures(&tuning, context, RECORDED_AT, &display()).unwrap()
    };

    let failing = saved(forced.clone(), culprit_mssql::read_sources::query_store::FORCED_PLANS.id, &[&settings]).await;
    failing.validate().unwrap();
    assert_eq!(found(&failing, "tuning-advice"), 1, "forcing the plan fails");

    let unknown = saved(forced, culprit_mssql::read_sources::query_store::FORCED_PLANS.id, &[]).await;
    assert_eq!(found(&unknown, "tuning-advice"), 0, "a plan forced in a Query Store that is off changes nothing");
    assert!(status(&unknown, "tuning-advice").1, "the check says what it didn't see");

    let waiting =
        saved(recommended.clone(), culprit_mssql::read_sources::query_store::TUNING_RECOMMENDATIONS.id, &[]).await;
    assert_eq!(found(&waiting, "tuning-advice"), 1, "the recommendation still waits");

    let mut applied = recommended;
    let TelemetryRecord::Tuning(culprit_core::telemetry::OwnStateObservation {
        fact: EngineFact::Mssql(MssqlFact::MssqlTuningRecommendation(advice)),
        ..
    }) = &mut applied
    else {
        panic!("recommendation")
    };
    advice.state = Some("Success".into());
    let quiet = saved(applied, culprit_mssql::read_sources::query_store::TUNING_RECOMMENDATIONS.id, &[]).await;
    assert_eq!(quiet.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    assert_eq!(found(&quiet, "tuning-advice"), 0, "SQL Server already applied it");
}

/// What the plan cache counted for the statement that the saved history knows, or for one that it doesn't.
#[tokio::test]
async fn a_saved_statement_that_keeps_spilling_is_named_by_the_text_in_the_saved_history() {
    let known = compilation_definition_evidence_cases().into_iter().find(|case| case.name == "matched").unwrap();
    let (texts_source, texts) = known.definitions.unwrap();
    let TelemetryRecord::QueryDefinition(text) = &texts[0] else { panic!("text") };
    let hash = format!("0x{}", text.identity.qualifiers["query_hash"].trim_start_matches("0x"));
    let target = texts_source.target.clone();
    let texts = Fixture::with_sequence(texts_source, texts, 91).await;
    let texts = texts.read_families(&[EvidenceFamily::QueryDefinitions]).await;

    let judged = async |hash: &str, pages: Option<u64>, beside: &[&EvidenceCapture]| {
        let counted = if pages.is_some() { 2 } else { 0 };
        let (mut source, mut rows) =
            crate::capture_fixtures::cached_runtime::cached_runtime_evidence_cases().remove(counted);
        source.target = target.clone();
        let TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCachedRuntime(runtime))),
            ..
        }) = &mut rows[0]
        else {
            panic!("runtime")
        };
        runtime.context.query_hash = Some(hash.into());
        runtime.executions = Some(Counter::new(5));
        if let (Some(pages), Some(spilled)) = (pages, runtime.counters.get_mut(&CachedRuntimeMetric::SpilledPages)) {
            (spilled.total, spilled.last, spilled.maximum) =
                (Counter::new(pages), Counter::new(0), Counter::new(pages));
        }
        let runtime = Fixture::with_sequence(source, rows, 90).await;
        let runtime = runtime.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let diagnosis = policy().synthesize_captures(&runtime, beside, RECORDED_AT, &display()).unwrap();
        diagnosis.validate().unwrap();
        assert_eq!(diagnosis.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
        diagnosis
    };
    let titles = |diagnosis: &culprit_core::DerivedDiagnosis| {
        let spills = diagnosis.findings.iter().filter(|row| row.finding.check == "query-spills");
        spills.inspect(|row| assert_eq!(row.inputs.len(), 1)).map(|row| row.finding.title.clone()).collect::<Vec<_>>()
    };
    // Five runs with 64 MB each.
    let enough = Some(5 * 8_192);

    let named = judged(&hash, enough, &[&texts]).await;
    assert!(matches!(titles(&named).as_slice(), [title] if title.contains("original_compile_input")), "{named:?}");
    let alone = judged(&hash, enough, &[]).await;
    assert!(matches!(titles(&alone).as_slice(), [title] if title.contains(&hash)), "{:?}", titles(&alone));
    assert_eq!(alone.findings[0].identity, named.findings[0].identity, "the text changes no cause");

    let less = judged(&hash, Some(5 * 8_192 - 1), &[&texts]).await;
    assert!(titles(&less).is_empty());
    let uncounted = judged(&hash, None, &[&texts]).await;
    assert!(titles(&uncounted).is_empty());
    let checks = &uncounted.description.finding_evaluations.checks;
    let reason = checks.iter().find(|state| state.check == "query-spills").unwrap().reason.as_deref();
    assert!(reason.is_some_and(|reason| reason.contains("doesn't count how much")), "{reason:?}");
}

/// Each case is one query whose compile counters were saved, and what a saved query history knows about its statement.
#[tokio::test]
async fn saved_compile_counters_are_judged_by_the_statement_in_the_saved_history_and_never_pass_without_it() {
    for (index, case) in compilation_definition_evidence_cases().into_iter().enumerate() {
        let sequence = 50 + index as u64 * 2;
        let (source, rows) = case.current;
        let counters = &[EvidenceFamily::OperationalSamples];
        let counters = Fixture::with_sequence(source, rows, sequence).await.read_families(counters).await;
        let texts = match case.definitions {
            Some((source, rows)) => {
                let texts = &[EvidenceFamily::QueryDefinitions];
                let saved = Fixture::with_sequence(source, rows, sequence + 1).await;
                // The collector reads its own queue, which has every text in full. A warehouse cuts the long ones.
                Some(saved.read_families_with_recovery(texts, RecoveryPayloadBudget::default()).await)
            }
            None => None,
        };
        let beside: Vec<_> = texts.iter().collect();
        let diagnosis = policy().synthesize_captures(&counters, &beside, RECORDED_AT, &display()).unwrap();
        diagnosis.validate().unwrap();
        assert_eq!(diagnosis.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);

        let found: Vec<_> = diagnosis.findings.iter().filter(|row| row.finding.check == "compilation-policy").collect();
        assert_eq!(found.len(), usize::from(case.expensive_directive), "{}", case.name);
        assert!(found.iter().all(|row| !row.inputs.is_empty()), "{}: the finding names its row", case.name);

        let knows_enough = match case.name {
            "matched" | "endpoint_alias" | "short_unicode_sql" | "ordinary_statement" | "monitoring" | "internal" => {
                true
            }
            // Too cheap to be worth a warning, whatever the statement says.
            "cheap_directive" | "native_zero" | "native_large_count" => true,
            _ => false,
        };
        let checks = &diagnosis.description.finding_evaluations.checks;
        let state = checks.iter().find(|state| state.check == "compilation-policy").unwrap();
        let reason = state.reason.as_deref().unwrap_or_default();
        assert_eq!(reason.contains("no text of their statements"), !knows_enough, "{}: {reason}", case.name);
    }
}
