use super::*;
use crate::{
    facts::snapshot::SnapshotSample,
    plan_cache::runtime::{CachedCounterDistribution, CachedStatementIdentity, read::CachedRuntimeReadOrigin},
    reads::ReadRow as _,
};
use culprit_check_kit::test_support::{assert_reports, findings};
use culprit_model::{Counter, ResetMarker, finding::Finding, workload::StatementOrigin};
use culprit_protocol::ObservedSample;

struct Entry(CachedStatementRuntime);

impl SnapshotSample for Entry {
    type NativeFact = ();

    fn native_fact(&self) -> Option<&()> {
        None
    }

    fn sample_identity(&self) -> ObservedSample<'_> {
        unreachable!("the check takes the entries as they are")
    }

    fn is_valid(&self) -> bool {
        self.0.is_valid()
    }
}

impl RuntimeSample for Entry {
    fn cached_runtime(&self) -> Option<&CachedStatementRuntime> {
        Some(&self.0)
    }
}

const HASH: &str = "0x00000000000000AB";
const SQL: &str = "SELECT total FROM app.orders WHERE customer = 'Ada' ORDER BY total";
const PAGES_IN_64_MB: u64 = 64 * 1024 / 8;

/// One plan of a statement, which wrote this many pages to tempdb in all its runs.
fn plan(handle: &str, runs: u64, pages: Option<u64>) -> CachedStatementRuntime {
    let spilled = |pages| CachedCounterDistribution {
        total: Counter::new(pages),
        last: Counter::new(0),
        minimum: Counter::new(0),
        maximum: Counter::new(pages),
    };
    CachedStatementRuntime {
        context: CachedStatementContext {
            identity: CachedStatementIdentity {
                twin: 0,
                plan_handle: handle.into(),
                sql_handle: "0x02".into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2026-10-01T12:00:00".into(),
                plan_generation: "1".into(),
            },
            database_id: 7,
            query_hash: Some(HASH.into()),
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: None,
            source_text_complete: false,
        },
        query_plan_hash: None,
        executions: Some(Counter::new(runs)),
        counters: pages.map(|pages| (CachedRuntimeMetric::SpilledPages, spilled(pages))).into_iter().collect(),
        last_execution_without_offset: None,
        reset: ResetMarker::Unknown,
    }
}

fn cache(plans: Vec<CachedStatementRuntime>) -> CachedRuntimeRead<(), Entry> {
    CachedRuntimeRead {
        origin: CachedRuntimeReadOrigin::NativeRead { read_id: "read".into() },
        description: (),
        observations: plans.into_iter().map(Entry).collect(),
        read_complete: true,
        statements: BTreeMap::new(),
    }
}

fn found(read: &CachedRuntimeRead<(), Entry>) -> Vec<Finding> {
    let fixture = crate::tests::healthy().admit();
    findings(&fixture, &QuerySpillsDiagnosis(fixture.contributed(worst_first(read))))
}

#[test]
fn a_statement_is_reported_from_five_runs_and_64_megabytes_a_run() {
    let read = |runs, pages| found(&cache(vec![plan("0x01", runs, Some(pages))]));
    assert_reports("query-spills:0x00000000000000AB", Severity::Low, read(5, 5 * PAGES_IN_64_MB));
    assert!(read(4, 5 * PAGES_IN_64_MB).is_empty(), "too few runs to say what it usually does");
    assert!(read(5, 5 * PAGES_IN_64_MB - 1).is_empty(), "less than 64 MB a run");
    assert!(read(5, 0).is_empty());
    assert!(found(&cache(vec![plan("0x01", 5, None)])).is_empty(), "this version doesn't count them");
}

#[test]
fn all_plans_of_a_statement_count_together_and_what_isn_t_the_application_s_doesn_t() {
    let half = |handle: &str| plan(handle, 3, Some(3 * PAGES_IN_64_MB));
    let both = found(&cache(vec![half("0x01"), half("0x03")]));
    assert_eq!(both.len(), 1);
    assert_eq!(both[0].id.as_str(), format!("query-spills:{HASH}"), "the name stays when a plan is compiled again");
    assert!(both[0].summary.contains("384 MB in 6 runs, and at most 192 MB in one"), "{}", both[0].summary);
    assert_eq!(both[0].severity, Severity::Low);

    for origin in [StatementOrigin::Culprit, StatementOrigin::CulpritMonitoring, StatementOrigin::EngineInternal] {
        let mut own = plan("0x01", 9, Some(9 * PAGES_IN_64_MB));
        own.context.origin = origin;
        assert!(found(&cache(vec![own])).is_empty(), "{origin:?}");
    }
}

#[test]
fn a_statement_goes_by_its_text_if_somebody_saved_it_and_by_its_hash_if_not() {
    let mut read = cache(vec![plan("0x01", 5, Some(5 * PAGES_IN_64_MB))]);
    let unnamed = &found(&read)[0];
    assert!(unnamed.title.contains(HASH), "{}", unnamed.title);

    let text = DefinitionPayload::sql_with_grammar(SQL, culprit_mssql_portable::PROFILE.grammar());
    read.statements.insert(HASH.into(), text);
    let named = &found(&read)[0];
    assert!(named.title.contains("orders") && !named.title.contains("Ada"), "{}", named.title);
    assert_eq!(named.id, unnamed.id, "it's the same trouble");
}

#[test]
fn a_read_of_texts_gets_each_reported_statement_once_with_its_worst_plan() {
    let other = |handle: &str, pages| {
        let mut plan = plan(handle, 5, Some(pages));
        plan.context.query_hash = Some("0x00000000000000CD".into());
        plan
    };
    let read = cache(vec![
        plan("0x01", 5, Some(5 * PAGES_IN_64_MB)),
        plan("0x03", 5, Some(6 * PAGES_IN_64_MB)),
        other("0x05", 20 * PAGES_IN_64_MB),
        CachedStatementRuntime {
            context: CachedStatementContext {
                query_hash: Some("0x00000000000000EF".into()),
                ..plan("0x07", 5, None).context
            },
            ..plan("0x07", 5, Some(PAGES_IN_64_MB))
        },
    ]);
    let plans: Vec<_> =
        spilling_statements(&read).iter().map(|one| one.identity.plan_handle.for_the_server().unwrap()).collect();
    assert_eq!(plans, ["0x05", "0x03"], "the one that spills little isn't read");
}

#[test]
fn a_version_that_counts_no_spills_is_told_apart_from_a_cache_without_any() {
    assert!(counts_every_spill(&cache(vec![])));
    assert!(counts_every_spill(&cache(vec![plan("0x01", 1, Some(0))])));
    assert!(!counts_every_spill(&cache(vec![plan("0x01", 1, Some(0)), plan("0x03", 1, None)])));
    let unmeasured = CachedStatementRuntime { executions: None, ..plan("0x00", 1, None) };
    assert!(counts_every_spill(&cache(vec![unmeasured])), "without a plan handle nothing is counted");
}
