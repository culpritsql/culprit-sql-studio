use super::*;
use crate::plan::test_support::finish;
use crate::plan::{OwnerPlan as Plan, StatementInput, StatementOrigin, read_selected_statement};
use culprit_model::plan::PlanKind;

const HASH: &str = "0x0123456789ABCDEF";
const OTHER_HASH: &str = "0xFEDCBA9876543210";
const RUNTIME: &str = r#"<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="100" ActualExecutions="1"/></RunTimeInformation>"#;
const DISABLED: &str =
    r#"IsMemoryGrantFeedbackAdjusted="No: Feedback disabled" LastRequestedMemory="9007199254740993""#;

fn statement(hash: &str, metadata: &str, runtime: &str) -> String {
    format!(
        r#"<StmtSimple QueryHash="{hash}" StatementText="SELECT value FROM dbo.items ORDER BY value" StatementSubTreeCost="1">
<QueryPlan>{metadata}<RelOp NodeId="0" PhysicalOp="Sort" LogicalOp="Sort" EstimateRows="100">
{runtime}<Sort/></RelOp></QueryPlan></StmtSimple>"#
    )
}

fn document(statements: &str) -> String {
    format!(
        "<ShowPlanXML><BatchSequence><Batch><Statements>{statements}</Statements></Batch></BatchSequence></ShowPlanXML>"
    )
}

fn plan(attributes: &str, runtime: &str) -> Plan {
    crate::plan::test_support::parse(&document(&statement(HASH, &format!("<MemoryGrantInfo {attributes}/>"), runtime)))
        .unwrap()
}

fn feedback(attributes: &str) -> PlanMemoryGrantFeedback {
    plan(attributes, RUNTIME).facts().memory_grant_feedback.clone().unwrap()
}

fn native(xml: &str, hash: &str) -> culprit_model::Result<Plan> {
    finish(read_selected_statement(
        xml,
        StatementInput {
            query_hash: Some(hash),
            text: Some("SELECT value FROM dbo.orders"),
            table_parameters: None,
            origin: StatementOrigin::Original { namespace: None },
        },
    )?)
}

#[test]
fn retained_feedback_distinguishes_declared_unknown_and_malformed_states_without_disclosing_text() {
    let oversized = "z".repeat(crate::plan::redaction::MAX_FEEDBACK_STATE_BYTES + 1);
    for value in ["Yes: Percentile Adjusting", "private-state-734", "", "  ", oversized.as_str()] {
        let attributes = format!(r#"IsMemoryGrantFeedbackAdjusted="{value}""#);
        let xml = document(&statement(HASH, &format!("<MemoryGrantInfo {attributes}/>"), RUNTIME));
        let retained = crate::plan::showplan::try_redact_showplan(&xml, &crate::GRAMMAR).unwrap();
        assert!(!retained.contains("private-state-734") && !retained.contains("zzzz"));
        let parsed = crate::plan::test_support::parse(&retained).unwrap();
        assert_eq!(parsed.facts().memory_grant_feedback.as_ref(), Some(&feedback(&attributes)));
        assert_eq!(crate::plan::showplan::try_redact_showplan(&retained, &crate::GRAMMAR).unwrap(), retained);
    }
}

#[test]
fn all_native_feedback_states_have_distinct_typed_meaning_without_a_version_guess() {
    for (native, expected) in [
        ("No: First Execution", State::FirstExecution),
        ("No: Accurate Grant", State::AccurateGrant),
        ("No: Feedback disabled", State::DisabledUnstable),
        ("Yes: Adjusting", State::Adjusting),
        ("Yes: Percentile Adjusting", State::PercentileAdjusting),
        ("Yes: Stable", State::Stable),
    ] {
        let parsed = feedback(&format!("IsMemoryGrantFeedbackAdjusted=\"{native}\" LastRequestedMemory=\"2048\""));
        assert!(parsed.is_valid() && parsed.runtime_observed);
        assert_eq!(parsed.state, expected);
        assert_eq!(parsed.previous_grant_kb.as_deref(), Some("2048"));
        assert!(parsed.issues.is_empty());
        assert_eq!(
            feedback_disabled(&plan(&format!("IsMemoryGrantFeedbackAdjusted=\"{native}\""), RUNTIME)).is_some(),
            expected == State::DisabledUnstable
        );
    }
}

#[test]
fn prior_execution_granted_kilobytes_are_exact_and_do_not_become_current_memory() {
    for amount in ["0", "9007199254740993", "18446744073709551615"] {
        let plan = plan(
            &format!("IsMemoryGrantFeedbackAdjusted=\"No: Feedback disabled\" LastRequestedMemory=\"{amount}\""),
            RUNTIME,
        );
        let feedback = plan.facts().memory_grant_feedback.as_ref().unwrap();
        assert_eq!(feedback.previous_grant_kb.as_deref(), Some(amount));
        assert!(feedback.is_valid());
        assert_eq!(plan.facts().memory_requested_kb, None);
        assert_eq!(plan.facts().memory_granted_kb, None);
        assert_eq!(plan.facts().memory_max_used_kb, None);
        assert_eq!(plan.facts().compile_memory_kb, None);
    }
    assert_eq!(feedback(r#"LastRequestedMemory="000000""#).previous_grant_kb.as_deref(), Some("0"));
}

#[test]
fn absent_unknown_and_malformed_attributes_are_not_interchangeable_or_retained_as_arbitrary_text() {
    for metadata in ["", "<MemoryGrantInfo/>"] {
        let plan = crate::plan::test_support::parse(&document(&statement(HASH, metadata, RUNTIME))).unwrap();
        assert!(plan.facts().memory_grant_feedback.is_none());
    }
    let only_count = feedback(r#"LastRequestedMemory="0""#);
    assert_eq!(only_count.state, State::NotRecorded);
    assert_eq!(only_count.previous_grant_kb.as_deref(), Some("0"));
    let unknown = feedback(r#"IsMemoryGrantFeedbackAdjusted="private-future-native-state-canary""#);
    assert_eq!(unknown.state, State::Unrecognized);
    assert!(unknown.issues.is_empty());
    assert!(!serde_json::to_string(&unknown).unwrap().contains("canary"));
    for value in [String::new(), " ".into(), "x".repeat(crate::plan::redaction::MAX_FEEDBACK_STATE_BYTES + 1)] {
        let parsed = feedback(&format!("IsMemoryGrantFeedbackAdjusted=\"{value}\""));
        assert_eq!(parsed.state, State::Unrecognized);
        assert_eq!(parsed.issues, [Issue::InvalidState]);
        assert!(parsed.is_valid());
    }
    for amount in ["", "-1", "+1", "1.5", "1e3", "NaN", "18446744073709551616"] {
        let parsed = feedback(&format!(
            "IsMemoryGrantFeedbackAdjusted=\"No: Feedback disabled\" LastRequestedMemory=\"{amount}\""
        ));
        assert_eq!(parsed.state, State::DisabledUnstable);
        assert_eq!(parsed.previous_grant_kb, None);
        assert_eq!(parsed.issues, [Issue::InvalidPreviousGrant]);
        assert!(parsed.is_valid());
    }
}

#[test]
fn estimated_unexecuted_or_invalid_native_runtime_never_authorizes_a_feedback_mechanism() {
    for runtime in [
        "".into(),
        "<RunTimeInformation/>".into(),
        RUNTIME.replace("ActualExecutions=\"1\"", "ActualExecutions=\"0\""),
        RUNTIME.replace("ActualExecutions=\"1\"", "ActualExecutions=\"0.5\""),
        RUNTIME.replace("ActualExecutions=\"1\"", "ActualExecutions=\"NaN\""),
        RUNTIME.replace("ActualRows=\"100\"", "ActualRows=\"-1\""),
        RUNTIME.replace("ActualRows=\"100\"", "ActualRows=\"NaN\""),
    ] {
        let plan = plan(DISABLED, &runtime);
        let feedback = plan.facts().memory_grant_feedback.as_ref().unwrap();
        assert_eq!(feedback.state, State::DisabledUnstable);
        assert!(!feedback.runtime_observed, "{runtime}");
        assert!(feedback_disabled(&plan).is_none());
    }
    assert_eq!(plan(DISABLED, "").kind, PlanKind::Estimated);
}

#[test]
fn another_statement_or_nested_query_plan_cannot_lend_runtime_or_feedback_state() {
    let xml = document(&format!(
        "{}{}",
        statement(HASH, &format!("<MemoryGrantInfo {DISABLED}/>"), ""),
        statement(OTHER_HASH, r#"<MemoryGrantInfo IsMemoryGrantFeedbackAdjusted="Yes: Stable"/>"#, RUNTIME)
    ));
    let selected = native(&xml, HASH).unwrap();
    assert!(!selected.facts().memory_grant_feedback.as_ref().unwrap().runtime_observed);
    assert!(feedback_disabled(&selected).is_none());
    let healthy = native(&xml, OTHER_HASH).unwrap();
    assert_eq!(healthy.facts().memory_grant_feedback.as_ref().unwrap().state, State::Stable);
    assert!(healthy.facts().memory_grant_feedback.as_ref().unwrap().runtime_observed);
    let nested = format!("<InternalInfo><QueryPlan>{RUNTIME}</QueryPlan></InternalInfo>");
    let selected = plan(DISABLED, &nested);
    assert!(!selected.facts().memory_grant_feedback.as_ref().unwrap().runtime_observed);
    assert!(feedback_disabled(&selected).is_none());
}

#[test]
fn exact_native_statement_selection_refuses_hash_mismatch_and_ambiguous_duplicates() {
    let selected = statement(HASH, &format!("<MemoryGrantInfo {DISABLED}/>"), RUNTIME);
    let xml = document(&selected);
    assert!(feedback_disabled(&native(&xml, HASH).unwrap()).is_some());
    assert!(native(&xml, OTHER_HASH).is_err());
    assert!(native(&document(&format!("{selected}{selected}")), HASH).is_err());
    // The public native DOM seam also refuses to pick one of several independent statement candidates.
    crate::plan::xml::read(&document(&format!("{selected}{selected}")), |doc| {
        assert!(crate::plan::select_native_statement(&doc.unwrap(), None).is_err());
    });
}

#[test]
fn duplicate_grant_elements_withhold_a_representative_but_preserve_the_plan_and_actual_counters() {
    let xml = document(&statement(
        HASH,
        &format!("<MemoryGrantInfo {DISABLED}/><MemoryGrantInfo IsMemoryGrantFeedbackAdjusted=\"Yes: Stable\"/>"),
        RUNTIME,
    ));
    let plan = native(&xml, HASH).unwrap();
    let feedback = plan.facts().memory_grant_feedback.as_ref().unwrap();
    assert_eq!(feedback.state, State::Unrecognized);
    assert_eq!(feedback.issues, [Issue::AmbiguousMetadata]);
    assert!(!feedback.runtime_observed);
    assert_eq!(feedback.previous_grant_kb, None);
    assert_eq!(plan.root.act_rows, Some(100.0));
    assert_eq!(plan.kind, PlanKind::Actual);
    assert!(feedback_disabled(&plan).is_none());
}

#[test]
fn redacted_retained_xml_keeps_the_native_verdict_without_parameter_values_or_current_ownership() {
    let xml = document(&statement(
        HASH,
        &format!(
            "<ParameterList><ColumnReference Column=\"@p\" ParameterCompiledValue=\"'private-value-canary'\"/></ParameterList><MemoryGrantInfo {DISABLED}/>"
        ),
        RUNTIME,
    ));
    let redacted = crate::plan::test_support::redact_native(&xml, crate::PLAN_POLICY);
    let parsed = native(&redacted, HASH).unwrap();
    assert!(feedback_disabled(&parsed).is_some());
    assert_eq!(
        parsed.facts().memory_grant_feedback.as_ref().unwrap().previous_grant_kb.as_deref(),
        Some("9007199254740993")
    );
    assert!(!redacted.contains("private-value-canary"));
    assert!(serde_json::to_value(parsed.facts()).unwrap().get("retained").is_none());
    assert!(parsed.facts().execution_protection.is_none());
}

fn feedback_disabled(plan: &crate::plan::OwnerPlan) -> Option<&PlanMemoryGrantFeedback> {
    PlanMemoryGrantFeedback::disabled_for(plan, || crate::PLAN_POLICY.supports_memory_grant_feedback())
}
