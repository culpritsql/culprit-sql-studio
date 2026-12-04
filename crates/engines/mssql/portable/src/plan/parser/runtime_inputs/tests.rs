use super::super::OwnerPlan as Plan;
use super::*;
use culprit_model::plan_facts::MAX_PLAN_PARAMETERS;

fn compare(a: &Plan, b: &Plan) -> NativeRuntimeInputRelation {
    runtime_input_relation((a.portable(), a.native()), (b.portable(), b.native()))
}

fn native(runtime: &str, cached: bool) -> Plan {
    let xml = format!(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements>
<StmtSimple QueryHash="0xA" StatementText="SELECT value FROM dbo.rows WHERE id=@p" RetrievedFromCache="{cached}">
<QueryPlan><ParameterList><ColumnReference Column="@p" ParameterDataType="int" ParameterCompiledValue="(1)" ParameterRuntimeValue="{runtime}"/></ParameterList>
<RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" Parallel="false" EstimateRows="1000">
<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1000" ActualExecutions="1" ActualLogicalReads="2000"/></RunTimeInformation>
<TableScan><Object Schema="[dbo]" Table="[rows]"/></TableScan></RelOp>
</QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    );
    crate::plan::test_support::parse(&xml).unwrap()
}

fn changed(plan: &Plan, before: &str, after: &str) -> Plan {
    assert!(plan.raw.as_deref().unwrap().contains(before), "the control must change native evidence");
    crate::plan::test_support::parse(&plan.raw.as_deref().unwrap().replacen(before, after, 1)).unwrap()
}

#[test]
fn original_native_runtime_integers_are_compared_without_retaining_their_representations() {
    let a = native("(+001)", true);
    let b = native("(1)", false);
    assert_eq!(compare(&a, &b), Relation::Same);
    let different = native("(2)", false);
    assert_eq!(compare(&a, &different), Relation::Different);
    assert_eq!(compare(&different, &a), Relation::Different);
}

#[test]
fn edited_json_facts_or_missing_original_payload_cannot_lend_native_input_or_counter_proof() {
    let a = native("(1)", true);
    let original = native("(1)", false);
    for change in ["raw", "rows", "reads", "cache", "statement", "engine", "names"] {
        let mut portable = original.portable().clone();
        match change {
            "raw" => portable.raw = None,
            "rows" => portable.root.act_rows = Some(999.0),
            "reads" => portable.root.runtime.as_mut().unwrap().logical_reads = Some(1.0),
            "cache" => portable.facts.parameter_context.as_mut().unwrap().retrieved_from_cache = Some(true),
            "statement" => portable.statement = Some("SELECT value FROM foreign.rows WHERE id=@p".into()),
            "engine" => portable.engine = culprit_model::EngineId::from_static("test-other"),
            "names" => portable.root.names.relation = None,
            _ => unreachable!(),
        }
        let b = Plan::new(portable).unwrap();
        assert_eq!(compare(&a, &b), Relation::Unavailable, "{change}");
    }
}

#[test]
fn edited_page_server_counters_cannot_lend_original_runtime_parameter_evidence() {
    let a = native("(1)", true);
    let original = native("(1)", false);
    let raw = original
        .raw
        .as_deref()
        .unwrap()
        .replace(r#"ActualLogicalReads="2000""#, r#"ActualLogicalReads="2000" ActualPageServerReads="2""#);
    let mut b = crate::plan::test_support::parse(&raw).unwrap();
    assert_eq!(compare(&a, &b), Relation::Same);
    let mut facts = b.native().unwrap().clone();
    facts.page_server_io.get_mut(&b.root.id).unwrap().reads = Some("3".into());
    b.set_native(Some(facts)).unwrap();
    assert_eq!(compare(&a, &b), Relation::Unavailable);
}

#[test]
fn native_variants_and_dispatchers_are_unavailable_independently_of_plain_supported_statement_text() {
    let a = native("(1)", true);
    let b = native("(1)", false);
    for variant in ["2", "3", "malformed"] {
        let tagged = changed(&b, "<StmtSimple ", &format!("<StmtSimple QueryVariantID=\"{variant}\" "));
        assert_eq!(tagged.statement, b.statement);
        assert_eq!(compare(&a, &tagged), Relation::Unavailable);
    }
    for metadata in [" QueryVariantID=\"2\"", " QueryVariantID=\"3\""] {
        let tagged = changed(&b, "<QueryPlan>", &format!("<QueryPlan{metadata}>"));
        assert_eq!(compare(&a, &tagged), Relation::Unavailable);
    }
    for metadata in [
        "<Dispatcher><ParameterSensitivePredicate/></Dispatcher>",
        "<Dispatcher><OptionalParameterPredicate/></Dispatcher>",
    ] {
        let tagged = changed(&b, "<QueryPlan>", &format!("<QueryPlan>{metadata}"));
        assert_eq!(tagged.statement, b.statement);
        assert_eq!(compare(&a, &tagged), Relation::Unavailable);
    }
}

#[test]
fn complete_named_tuples_do_not_compare_by_position_or_by_one_matching_member() {
    let a = native("(1)", true);
    let extra = r#"<ColumnReference Column="@other" ParameterDataType="bigint" ParameterCompiledValue="(2)" ParameterRuntimeValue="(2)"/>"#;
    let a = changed(&a, "</ParameterList>", &format!("{extra}</ParameterList>"));
    let b = changed(&a, "<ParameterList>", &format!("<ParameterList>{extra}"));
    assert_eq!(compare(&a, &b), Relation::Unavailable, "a duplicate is not a complete second tuple");
    let raw = a.raw.as_ref().unwrap();
    let first_start = raw.find("<ColumnReference ").unwrap();
    let first_end = first_start + raw[first_start..].find("/>").unwrap() + 2;
    let first = &raw[first_start..first_end];
    let reordered = raw.replace(&format!("{first}{extra}"), &format!("{extra}{first}"));
    assert_ne!(reordered.as_str(), raw.as_ref());
    let reordered = crate::plan::test_support::parse(&reordered).unwrap();
    assert_eq!(compare(&a, &reordered), Relation::Same);
    let other = changed(&reordered, "ParameterRuntimeValue=\"(2)\"", "ParameterRuntimeValue=\"(3)\"");
    assert_eq!(compare(&a, &other), Relation::Different);
}

#[test]
fn missing_hidden_unsupported_or_ambiguous_parameter_populations_never_compare_equal() {
    let a = native("(1)", true);
    let b = native("(1)", false);
    for (before, after) in [
        (" ParameterRuntimeValue=\"(1)\"", ""),
        ("ParameterRuntimeValue=\"(1)\"", "ParameterRuntimeValue=\"(?)\""),
        ("ParameterRuntimeValue=\"(1)\"", "ParameterRuntimeValue=\"(NULL)\""),
        ("ParameterRuntimeValue=\"(1)\"", "ParameterRuntimeValue=\"(1+0)\""),
        ("ParameterDataType=\"int\"", "ParameterDataType=\"bigint\""),
        ("ParameterDataType=\"int\"", "ParameterDataType=\"dbo.IntegerAlias\""),
        ("ParameterDataType=\"int\"", "ParameterDataType=\"dbo.RowsType\""),
        ("ParameterRuntimeValue=\"(1)\"", "ParameterRuntimeValue=\"(2147483648)\""),
        ("</ParameterList>", "<UnexpectedInput/></ParameterList>"),
        ("Column=\"@p\"", "Column=\"@other\""),
        ("<ParameterList>", "<ParameterList/><ParameterList>"),
    ] {
        let altered = changed(&b, before, after);
        assert_eq!(compare(&a, &altered), Relation::Unavailable, "{before} -> {after}");
    }
    let mut redacted = b.clone();
    redacted
        .edit_portable(|plan| {
            plan.raw = None;
            Ok(())
        })
        .unwrap();
    assert_eq!(compare(&a, &redacted), Relation::Unavailable);
}

#[test]
fn missing_or_hidden_native_branches_and_other_original_statements_do_not_lend_input_scope() {
    let a = native("(1)", true);
    let b = native("(1)", false);
    for (before, after) in [
        ("dbo.rows", "dbo.other_rows"),
        ("FROM dbo.rows", "FROM @rows"),
        ("FROM dbo.rows", "FROM #rows"),
        ("QueryHash=\"0xA\"", "QueryHash=\"0xB\""),
        ("ActualRows=\"1000\"", "ActualRows=\"NaN\""),
        ("ActualExecutions=\"1\"", "ActualExecutions=\"0\""),
        ("ActualLogicalReads=\"2000\"", "ActualLogicalReads=\"2000.00000000000000000001\""),
        (
            "</QueryPlan>",
            "<RelOp NodeId=\"99\" PhysicalOp=\"Table Scan\" LogicalOp=\"Table Scan\" EstimateRows=\"1\"><TableScan><Object Table=\"other\"/></TableScan></RelOp></QueryPlan>",
        ),
    ] {
        let altered = changed(&b, before, after);
        assert_eq!(compare(&a, &altered), Relation::Unavailable, "{before} -> {after}");
    }
    let original = b.raw.as_ref().unwrap();
    let statement_start = original.find("<StmtSimple ").unwrap();
    let statement_end = original.find("</StmtSimple>").unwrap() + "</StmtSimple>".len();
    let two = original.replace("</Statements>", &format!("{}</Statements>", &original[statement_start..statement_end]));
    let two = crate::plan::test_support::parse(&two).unwrap();
    assert_eq!(compare(&a, &two), Relation::Unavailable);
}

#[test]
fn integer_runtime_inputs_keep_native_ranges_and_precision_beyond_binary64() {
    for (data_type, runtime, equivalent) in [
        ("tinyint", "255", "(+0255)"),
        ("smallint", "-32768", "(-032768)"),
        ("int", "-2147483648", "(-02147483648)"),
        ("bigint", "9223372036854775807", "(+9223372036854775807)"),
    ] {
        let a =
            changed(&native(runtime, true), "ParameterDataType=\"int\"", &format!("ParameterDataType=\"{data_type}\""));
        let b = changed(
            &native(equivalent, false),
            "ParameterDataType=\"int\"",
            &format!("ParameterDataType=\"{data_type}\""),
        );
        assert_eq!(compare(&a, &b), Relation::Same, "{data_type}");
    }
    let a = changed(&native("9223372036854775806", true), "ParameterDataType=\"int\"", "ParameterDataType=\"bigint\"");
    let b = changed(&native("9223372036854775807", false), "ParameterDataType=\"int\"", "ParameterDataType=\"bigint\"");
    assert_eq!(compare(&a, &b), Relation::Different);
}

#[test]
fn a_complete_parameter_population_is_bounded_without_accepting_its_prefix_or_unknown_uses() {
    let original = native("(1)", true);
    for count in [MAX_PLAN_PARAMETERS, MAX_PLAN_PARAMETERS + 1] {
        let additions = (1..count)
            .map(|index| {
                format!(r#"<ColumnReference Column="@p{index}" ParameterDataType="int" ParameterRuntimeValue="(1)"/>"#)
            })
            .collect::<String>();
        let a = changed(&original, "</ParameterList>", &format!("{additions}</ParameterList>"));
        let b = changed(&a, "RetrievedFromCache=\"true\"", "RetrievedFromCache=\"false\"");
        assert_eq!(compare(&a, &b), if count == MAX_PLAN_PARAMETERS { Relation::Same } else { Relation::Unavailable });
    }
    let a = crate::plan::test_support::parse(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../providers/culprit-mssql/tests/data/scalar-reuse/lookup.sqlplan"
    )))
    .unwrap();
    let b = crate::plan::test_support::parse(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../providers/culprit-mssql/tests/data/scalar-reuse/scan.sqlplan"
    )))
    .unwrap();
    let unknown = changed(
        &b,
        r#"<ColumnReference Column="@p"/></Identifier>"#,
        r#"<ColumnReference Column="@unknown"/></Identifier>"#,
    );
    assert_eq!(compare(&a, &unknown), Relation::Unavailable);
}
