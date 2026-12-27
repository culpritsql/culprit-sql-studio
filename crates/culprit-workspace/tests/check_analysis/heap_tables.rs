//! A heap costs the extra reads it causes, not its size: an insert-only log heap costs nothing. Medium needs forwarded
//! reads measured as a rate (at least an hour of counters), at 100K a day.

use culprit_check_kit::test_support::counted_for;
use culprit_core::SnapshotDraft as Snapshot;
use culprit_model::{CounterStart, Severity};

fn snapshot(forwarded: Option<f64>, counter_hours: f64) -> (Snapshot, String) {
    let text = std::fs::read_to_string(format!("{}/../../fixtures/mssql-demo.json", env!("CARGO_MANIFEST_DIR")))
        .expect("fixture");
    let mut s: Snapshot = serde_json::from_str(&text).expect("snapshot");
    let t = s.tables.first_mut().expect("a table");
    t.is_heap = Some(true);
    t.rows = Some(10_000_000.0);
    t.forwarded_fetches = forwarded;
    t.counted_from = counted_for(counter_hours, &s.taken_at, CounterStart::ServerStart);
    let id = format!("heap-table:{}", t.qualified());
    (s, id)
}

fn severity(forwarded: Option<f64>, counter_hours: f64) -> Option<Severity> {
    let (s, id) = snapshot(forwarded, counter_hours);
    {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    }
    .findings
    .into_iter()
    .find(|f| f.id.as_str() == id)
    .map(|f| f.severity)
}

#[test]
fn a_big_heap_without_forwarded_reads_is_low() {
    assert_eq!(severity(None, 240.0), Some(Severity::Low));
}

#[test]
fn measured_forwarded_reads_make_it_medium() {
    // 5M over ten days: 500K a day.
    assert_eq!(severity(Some(5_000_000.0), 240.0), Some(Severity::Medium));
}

#[test]
fn a_total_from_half_an_hour_of_counters_is_no_rate() {
    assert_eq!(severity(Some(5_000_000.0), 0.5), Some(Severity::Low));
}

// What the finding says, word for word, with and without forwarded reads: its messages come from locales/en.json.
#[test]
fn a_heap_says_what_it_costs_in_english() {
    let (s, id) = snapshot(Some(5_000_000.0), 240.0);
    let f = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    }
    .findings
    .into_iter()
    .find(|f| f.id.as_str() == id)
    .expect("a heap finding");
    assert_eq!(f.title, "Reads of customers follow forwarding pointers about 500K times a day");
    assert_eq!(
        f.summary,
        "shop.customers is stored as a heap. Updates that grow a row leave forwarding pointers behind, deleted space \
         isn't reclaimed well, and every nonclustered index lookup has to go through a row identifier. Reads have \
         followed a forwarding pointer to another page 5.0M times in the 10 days since the server last restarted (about \
         500K a day): each one is an extra random read. It does have a primary key, just not a clustered one."
    );
    assert_eq!(f.impact.label, "10.0M rows");
    assert_eq!(
        f.metrics.iter().map(|m| m.label.as_str()).collect::<Vec<_>>(),
        ["Forwarded reads per day", "Rows", "Size"]
    );
    let fix = f.fix.as_ref().expect("a fix");
    assert!(fix.summary.starts_with("Add a clustered index, usually on the primary key"), "{}", fix.summary);
    assert!(fix.cost.as_deref().is_some_and(|c| c.starts_with("Rewrites about ") && c.ends_with(" of data.")));
    assert_eq!(f.caveats, ["Staging tables that are bulk-loaded and truncated can be fine as heaps."]);

    let (s, id) = snapshot(None, 240.0);
    let f = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    }
    .findings
    .into_iter()
    .find(|f| f.id.as_str() == id)
    .expect("a heap finding");
    assert_eq!(f.title, "customers (10.0M rows) has no clustered index");
    assert!(
        f.summary.ends_with("row identifier. It does have a primary key, just not a clustered one."),
        "{}",
        f.summary
    );
}

#[test]
fn heap_diagnosis_keeps_its_typed_role_and_cost_across_replay() {
    use culprit_core::analysis::Pipeline;
    use culprit_core::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
    use culprit_core::synthesis_report::RetainedReportParts;
    use culprit_model::finding::FindingRole;

    for forwarded in [Some(5_000_000.0), Some(0.0), None] {
        let (snapshot, id) = snapshot(forwarded, 240.0);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let contributions = culprit_check_kit::Contributions::default();
        let pipeline = Pipeline::builtin();
        let live = pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &contributions).unwrap();
        let replay = culprit_protocol::assemble_report::<RetainedReportParts, _>(
            ReportInput { snapshot, roster: &roster, owner, contributions: &contributions },
            |input| pipeline.build(input),
        )
        .unwrap();
        let finding = |report: culprit_core::Report| {
            report.findings.into_iter().find(|finding| finding.id.as_str() == id).unwrap()
        };
        let live = finding(live);
        assert_eq!(live.facts.refine_role, Some(FindingRole::HeapTable));
        assert!(live.fix.as_ref().unwrap().sql.is_none());
        assert_eq!(serde_json::to_value(live).unwrap(), serde_json::to_value(finding(replay)).unwrap());
    }
}
