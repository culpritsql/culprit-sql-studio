use culprit_model::plan::MAX_PLAN_DEPTH;
use culprit_portable_roster::BuiltinPlan as Plan;

fn unary_plan(depth: usize) -> Plan {
    let plan = crate::fixture_admission::parse_plan_fixture("-> Sort").unwrap();
    Plan::new(crate::fixture_admission::unary_plan_fields(&plan, depth)).unwrap()
}

#[test]
fn a_plan_embedded_in_a_saved_report_decodes_on_a_worker_stack() {
    let mut report: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.report.json")).unwrap();
    report["snapshot"]["workload"]["queries"][0]["plan"] = serde_json::to_value(unary_plan(MAX_PLAN_DEPTH)).unwrap();
    let bytes = serde_json::to_vec(&report).unwrap();
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            // Snapshot/history readers use the streaming decoder; report storage expands a JSON
            // value before decoding the same model.
            for read in [serde_json::from_slice::<culprit_core::Report>(&bytes), serde_json::from_value(report)] {
                let report = read.unwrap();
                assert_eq!(report.snapshot.queries()[0].plan.as_ref().unwrap().depth(), MAX_PLAN_DEPTH);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn deepest_accepted_plan_can_be_reopened_on_its_own_and_in_a_report() {
    // Unoptimized serde frames for every nested step of a whole report need 1–2 MiB on macOS and more on Windows,
    // past the 2 MiB a test thread gets there; the thread size is the test's, not the property under test.
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            // SQLite adds a statement root above the scan chain. One more row than fits in a saved plan must fail.
            let rows: Vec<_> = (1..=MAX_PLAN_DEPTH as i64).map(|id| (id, id - 1, "SCAN items".into())).collect();
            let parse = |length| {
                culprit_sqlite_portable::plan::plan_from_rows_for_grammar(
                    "SELECT * FROM items",
                    &rows[..length],
                    crate::fixture_admission::fixture_engine(culprit_portable_roster::engine_ids::SQLITE).grammar(),
                )
            };
            assert!(parse(rows.len()).is_err(), "SQLite accepts a chain beyond the saved plan depth limit");
            let plan = (1..rows.len())
                .rev()
                .find_map(|length| parse(length).ok())
                .expect("SQLite should accept at least one scan");
            let plan = Plan::new(plan).unwrap();
            let json = serde_json::to_vec(&plan).unwrap();
            let reopened: Plan = serde_json::from_slice(&json).unwrap();
            assert_eq!(reopened.nodes().len(), plan.nodes().len());

            let mut report: culprit_core::Report =
                serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
            report.snapshot.workload.as_mut().unwrap().queries[0].plan = Some(plan);
            let json = serde_json::to_vec(&report).unwrap();
            let reopened: culprit_core::Report = serde_json::from_slice(&json).unwrap();
            assert!(reopened.snapshot.workload.unwrap().queries[0].plan.is_some());
        })
        .unwrap()
        .join()
        .unwrap();
}
