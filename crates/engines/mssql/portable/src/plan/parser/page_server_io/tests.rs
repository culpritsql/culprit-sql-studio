use crate::plan::test_support::parse_native_statement;
use crate::plan::{OwnerPlan as Plan, page_server_io::*};
use culprit_model::plan::{PlanKind, actual_summary_for};

const HASH: &str = "0x0123456789ABCDEF";

fn thread(id: &str, attributes: &str) -> String {
    format!(r#"<RunTimeCountersPerThread Thread="{id}" ActualRows="10" ActualExecutions="1" {attributes} />"#)
}
fn statement(hash: &str, runtime: &str) -> String {
    format!(
        r#"<StmtSimple QueryHash="{hash}" StatementText="SELECT value FROM dbo.orders"><QueryPlan>
        <RelOp NodeId="7" PhysicalOp="Index Scan" LogicalOp="Index Scan" EstimateRows="10">
        {runtime}<IndexScan><Object Schema="[dbo]" Table="[orders]" Index="[ix_orders]" /></IndexScan>
        </RelOp></QueryPlan></StmtSimple>"#
    )
}
fn xml(statements: &str) -> String {
    format!(
        "<ShowPlanXML><BatchSequence><Batch><Statements>{statements}</Statements></Batch></BatchSequence></ShowPlanXML>"
    )
}
fn population(threads: &str) -> String {
    format!("<RunTimeInformation>{threads}</RunTimeInformation>")
}
fn plan(threads: &str) -> Plan {
    parse_native_statement(&xml(&statement(HASH, &population(threads))), Some(HASH)).unwrap()
}
fn io(plan: &Plan) -> &PlanPageServerIo {
    &plan.native().unwrap().page_server_io[&plan.root.id]
}

#[test]
fn original_native_attributes_remain_exact_independent_pages_on_the_selected_operator() {
    let actual = plan(&format!(
        "{}{}",
        thread(
            "1",
            r#"ActualPageServerReads="9007199254740993" ActualPageServerReadAheads="2" ActualLobPageServerReads="3" ActualLobPageServerReadAheads="0""#
        ),
        thread(
            "2",
            r#"ActualPageServerReads="2" ActualPageServerReadAheads="5" ActualLobPageServerReads="7" ActualLobPageServerReadAheads="0""#
        ),
    ));
    assert_eq!(actual.kind, PlanKind::Actual);
    let native = io(&actual);
    assert!(native.is_valid());
    assert_eq!(native.threads_observed, 2);
    assert_eq!(native.reads.as_deref(), Some("9007199254740995"));
    assert_eq!(native.read_aheads.as_deref(), Some("7"));
    assert_eq!(native.lob_reads.as_deref(), Some("10"));
    assert_eq!(native.lob_read_aheads.as_deref(), Some("0"));
    let runtime = actual.root.runtime.as_ref().unwrap();
    assert_eq!(runtime.thread_rows, [10.0, 10.0]);
    assert_eq!((runtime.logical_reads, runtime.physical_reads), (None, None), "remote pages are independent");
    let summary = actual_summary_for(&actual, Vec::new).unwrap();
    assert_eq!(summary.logical_reads, None);
    assert_eq!(summary.physical_reads, None);
}

#[test]
fn absent_estimated_and_sibling_only_fields_do_not_manufacture_remote_zeroes_or_runtime() {
    let ordinary = plan(&thread("0", ""));
    assert!(ordinary.native().is_none());
    assert!(ordinary.root.runtime.is_none());
    let batch = xml(&format!(
        "{}{}",
        statement(HASH, ""),
        statement("0xFEDCBA9876543210", &population(&thread("0", r#"ActualPageServerReads="91""#))),
    ));
    let selected = parse_native_statement(&batch, Some(HASH)).unwrap();
    assert_eq!(selected.kind, PlanKind::Estimated);
    assert!(selected.root.runtime.is_none());
    assert!(selected.native().is_none());
    assert!(parse_native_statement(&batch, Some("0x1111111111111111")).is_err());
    let duplicate = xml(&format!("{}{}", statement(HASH, ""), statement(HASH, &population(&thread("0", "")))));
    assert!(parse_native_statement(&duplicate, Some(HASH)).is_err());
}

#[test]
fn page_server_counters_round_trip_by_operator_and_require_a_native_node_id() {
    let runtime = population(&thread("0", r#"ActualPageServerReads="2""#));
    let child_runtime = population(&thread("0", r#"ActualPageServerReads="11""#));
    let batch = xml(&statement(HASH, &runtime).replace(
        "</IndexScan>",
        &format!(r#"<RelOp NodeId="10" PhysicalOp="Table Scan">{child_runtime}<TableScan/></RelOp></IndexScan>"#),
    ));
    let plan = parse_native_statement(&batch, Some(HASH)).unwrap();
    let wire = serde_json::to_string(plan.native().unwrap()).unwrap();
    assert!(wire.starts_with(r#"{"page_server_io":{"7":"#));
    assert!(wire.find(r#""7":"#).unwrap() < wire.find(r#""10":"#).unwrap());
    assert!(plan.root.runtime.is_none());
    let restored: crate::plan::MssqlPlanFacts = serde_json::from_str(&wire).unwrap();
    let map = &restored.page_server_io;
    assert_eq!(map.len(), 2);
    assert_eq!(map[&7].reads.as_deref(), Some("2"));
    assert_eq!(map[&10].reads.as_deref(), Some("11"));
    assert!(parse_native_statement(&batch.replace(r#"NodeId="10""#, r#"NodeId="7""#), Some(HASH)).is_err());
    assert!(parse_native_statement(&batch.replace(r#" NodeId="10""#, ""), Some(HASH)).is_err());
}

#[test]
fn partial_and_malformed_thread_fields_preserve_independent_valid_counters() {
    for attributes in [
        r#"ActualPageServerReadAheads="0" ActualLobPageServerReads="2""#,
        r#"ActualPageServerReads="-1" ActualPageServerReadAheads="0" ActualLobPageServerReads="2""#,
    ] {
        let actual = plan(&format!(
            "{}{}",
            thread("1", attributes),
            thread("2", r#"ActualPageServerReads="5" ActualPageServerReadAheads="0" ActualLobPageServerReads="3""#),
        ));
        assert!(io(&actual).is_valid());
        assert_eq!(io(&actual).reads, None);
        assert_eq!(io(&actual).read_aheads.as_deref(), Some("0"));
        assert_eq!(io(&actual).lob_reads.as_deref(), Some("5"));
        assert_eq!(io(&actual).lob_read_aheads, None);
    }
}

#[test]
fn duplicate_thread_ids_and_multiple_runtime_populations_cannot_choose_a_representative() {
    let repeated = plan(&format!(
        "{}{}",
        thread("1", r#"ActualPageServerReads="1""#),
        thread("1", r#"ActualPageServerReads="2""#),
    ));
    assert!(io(&repeated).issues.contains(&PlanPageServerIoIssue::DuplicateThread));
    assert!(PlanPageServerMetric::ALL.into_iter().all(|metric| io(&repeated).value(metric).is_none()));

    let populations = format!(
        "{}{}",
        population(&thread("0", r#"ActualPageServerReads="1""#)),
        population(&thread("1", r#"ActualPageServerReads="2""#)),
    );
    let actual = parse_native_statement(&xml(&statement(HASH, &populations)), Some(HASH)).unwrap();
    assert!(io(&actual).issues.contains(&PlanPageServerIoIssue::MultiplePopulations));
    assert!(PlanPageServerMetric::ALL.into_iter().all(|metric| io(&actual).value(metric).is_none()));
}

#[test]
fn redaction_preserves_valid_exact_pages_and_invalid_native_counters_are_refused() {
    let actual = plan(&thread("0", r#"ActualPageServerReads="9007199254740993" ActualPageServerReadAheads="0""#));
    let mut shared = actual.clone();
    shared.redact_native(&crate::PLAN_POLICY).unwrap();
    assert_eq!(io(&actual), io(&shared));
    let mut verified = actual;
    let mut malformed = verified.native().unwrap().clone();
    malformed.page_server_io.get_mut(&verified.root.id).unwrap().reads = Some("private-saved-counter".into());
    assert!(verified.set_native(Some(malformed)).is_err());
    assert_eq!(io(&verified), io(&shared));
    assert!(!serde_json::to_string(&verified).unwrap().contains("private-saved-counter"));
}
