use culprit_model::plan::DefinitionPayload;
use culprit_plans::redact::redact_native_in;

fn attribute(xml: &str, element: &str, name: &str) -> String {
    culprit_mssql_portable::plan::showplan::test_xml_attribute(xml, element, name).unwrap()
}
fn available(payload: &DefinitionPayload) -> &str {
    let DefinitionPayload::Available { text, .. } = payload else {
        panic!("the canonical redaction must remain valid XML")
    };
    text
}
#[test]
fn showplan_routine_names_stay_whole_and_anything_else_is_withheld() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let policy = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    let oversized = "r".repeat(1025);
    for (element, key, wrong_key) in [("UDF", "FunctionName", "ProcName"), ("StoredProc", "ProcName", "FunctionName")] {
        for (input, expected) in [
            ("Lookup", "Lookup"),
            ("[shop].[part_no]", "[shop].[part_no]"),
            ("[archive].[shop].[part.no]", "[archive].[shop].[part.no]"),
            ("[linked].[archive].[shop].[part_no]", "[linked].[archive].[shop].[part_no]"),
            ("a.b.c.d.e", "…"),
            ("[shop]..[part_no]", "[shop]..[part_no]"),
            ("[shop].[part_no] 'PRIVATE_LITERAL'", "…"),
            ("[shop].[bad&#x202e;name]", "…"),
            (oversized.as_str(), "…"),
        ] {
            let raw = format!(
                r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><{element} {key}="{input}" {wrong_key}="Unlisted"/></ShowPlanXML>"#
            );
            let once = crate::telemetry::plan_in(&raw, policy);
            let xml = available(&once);
            assert_eq!(attribute(xml, element, key), expected, "{element}.{key} {input}");
            assert_eq!(attribute(xml, element, wrong_key), "…");
            assert!(!xml.contains("PRIVATE_"));
            assert_eq!(once, crate::telemetry::plan_in(xml, policy));
        }
    }
}

#[test]
fn showplan_attribute_whitespace_references_preserve_meaning_privacy_and_one_pass_canonical_bytes() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_plan_policy =
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    let raw = r#"<?xml version="1.0"?><ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT&#xD;&#xA;&#x9;[keep&#x9;column], &quot;keep&#xA;&amp;column&quot; FROM dbo.rows WHERE secret=N&apos;PRIVATE_STATEMENT&apos; AND id=987654321 option (PLAN PER VALUE(ObjectID=12345, QueryVariantID=2))" QueryHash="0x0123456789ABCDEF" QueryPlanHash="0x0000000000000001"><QueryPlan QueryVariantID="2"><RelOp NodeId="7" EstimateRows="3.5"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="9007199254740993" ActualExecutions="1"/></RunTimeInformation><ScalarOperator ScalarString="[archive].[dbo].[rows].[id]&#x9;=&#xA;&#xD;(987654321)"/><Object Database="[archive]" Schema="[dbo]" Table="[rows]"/></RelOp><ParameterList><ColumnReference Column="@p" ParameterDataType="int" ParameterCompiledValue="(987654321)" ParameterRuntimeValue="(987654322)"/></ParameterList></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let once = crate::telemetry::plan_in(raw, mssql_plan_policy);
    assert!(once.is_valid());
    let xml = available(&once);
    assert_eq!(
        attribute(xml, "StmtSimple", "StatementText"),
        "SELECT\r\n\t…, \"?\" FROM dbo.rows WHERE secret='?' AND id=? …"
    );
    assert_eq!(attribute(xml, "ScalarOperator", "ScalarString"), "[archive].[dbo].[rows].[id]\t=\n\r(?)");
    assert_eq!(attribute(xml, "QueryPlan", "QueryVariantID"), "2");
    assert_eq!(attribute(xml, "RelOp", "NodeId"), "7");
    assert_eq!(attribute(xml, "RelOp", "EstimateRows"), "3.5");
    assert_eq!(attribute(xml, "RunTimeCountersPerThread", "ActualRows"), "9007199254740993");
    assert_eq!(attribute(xml, "StmtSimple", "QueryHash"), "0x0123456789ABCDEF");
    assert_eq!(attribute(xml, "Object", "Database"), "[archive]");
    for private in ["PRIVATE_STATEMENT", "987654321", "987654322"] {
        assert!(!xml.contains(private));
    }
    assert!(xml.contains("&#xD;&#xA;&#x9;"));
    let twice = crate::telemetry::plan_in(xml, mssql_plan_policy);
    assert_eq!(once, twice, "including payload SHA and redaction version");
    assert_eq!(twice, crate::telemetry::plan_in(available(&twice), mssql_plan_policy));
}
#[test]
fn showplan_character_combinations_and_existing_entities_keep_their_decoded_values() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_plan_policy =
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    for (encoded, decoded) in [
        ("&#x9;", "\t"),
        ("&#xA;", "\n"),
        ("&#xD;", "\r"),
        ("&#xD;&#xA;", "\r\n"),
        ("&#9;&#10;&#13;", "\t\n\r"),
        ("&#xD;&#x9;&#xA;&#xD;", "\r\t\n\r"),
        ("\t", " "),
        ("\n", " "),
        ("\r", " "),
        ("\r\n", " "),
    ] {
        let raw = format!(
            r#"<ShowPlanXML><ScalarOperator ScalarString="keep{encoded}[kept&amp;name] &lt; 987654321 AND value=N&apos;PRIVATE_ENTITY&apos;"/></ShowPlanXML>"#
        );
        let once = crate::telemetry::plan_in(&raw, mssql_plan_policy);
        let xml = available(&once);
        assert_eq!(
            attribute(xml, "ScalarOperator", "ScalarString"),
            format!("keep{decoded}[kept&name] < ? AND value='?'")
        );
        assert!(!xml.contains("PRIVATE_ENTITY") && !xml.contains("987654321"));
        assert_eq!(once, crate::telemetry::plan_in(xml, mssql_plan_policy));
    }
    let raw = r#"<ShowPlanXML><StmtSimple StatementText="SELECT&#xD;&#xA;&#x9;[kept&amp;name] WHERE secret='PRIVATE_TEXT'"/><Detail>SELECT&#xD;&#xA;&#x9;[kept&amp;name] WHERE secret='PRIVATE_TEXT'</Detail></ShowPlanXML>"#;
    let once = crate::telemetry::plan_in(raw, mssql_plan_policy);
    let xml = available(&once);
    assert_eq!(attribute(xml, "StmtSimple", "StatementText"), "SELECT\r\n\t[kept&name] WHERE secret='?'");
    assert_eq!(culprit_mssql_portable::plan::showplan::test_xml_element_text(xml, "Detail").unwrap(), "…");
    assert!(!xml.contains("PRIVATE_TEXT"));
    assert_eq!(once, crate::telemetry::plan_in(xml, mssql_plan_policy));
}
#[test]
fn showplan_masks_element_bodies_and_routes_statement_attributes_through_the_statement_scanner() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let policy = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    let raw = r#"<ShowPlanXML><StmtSimple StatementText="CREATE LOGIN private_login WITH DEFAULT_DATABASE = private_db" ParameterizedText="SELECT &#x27;private_token&#x27; FROM private_db.dbo.orders"/><RelOp>SELECT private_user FROM private_host</RelOp><Detail><![CDATA[SELECT private_secret]]></Detail></ShowPlanXML>"#;
    let once = crate::telemetry::plan_in(raw, policy);
    let public = available(&once);
    assert_eq!(attribute(public, "StmtSimple", "StatementText"), "CREATE LOGIN …");
    assert_eq!(attribute(public, "StmtSimple", "ParameterizedText"), "SELECT '?' FROM private_db.dbo.orders");
    for tag in ["RelOp", "Detail"] {
        assert_eq!(culprit_mssql_portable::plan::showplan::test_xml_element_text(public, tag).unwrap(), "…");
    }
    for private in ["private_login", "private_token", "private_user", "private_host", "private_secret"] {
        assert!(!public.contains(private), "{private}: {public}");
    }
    assert_eq!(once, crate::telemetry::plan_in(public, policy));
}

#[test]
fn showplan_validates_every_fragment_root_and_each_identifier_slot() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let policy = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    for raw in ["<EvilRoot/>", "<StmtSimple/><private_host/>"] {
        assert_eq!(redact_native_in(raw, policy), culprit_mssql_portable::plan::showplan::redaction_failed());
    }
    let raw = r#"<Object Table="private_db.orders" Schema="[d.bo]" Alias="o"/><ColumnReference Column="@p"/><RelOp EstimateRows="1e9999" EstimateIO="1e-3"/>"#;
    let public = redact_native_in(raw, policy);
    assert_eq!(attribute(&public, "Object", "Table"), "…");
    assert_eq!(attribute(&public, "Object", "Schema"), "[d.bo]");
    assert_eq!(attribute(&public, "Object", "Alias"), "o");
    assert_eq!(attribute(&public, "ColumnReference", "Column"), "@p");
    assert_eq!(attribute(&public, "RelOp", "EstimateRows"), "…");
    assert_eq!(attribute(&public, "RelOp", "EstimateIO"), "1e-3");
    assert_eq!(redact_native_in(&public, policy), public);
}

#[test]
fn psp_boundary_values_are_withheld_for_every_native_spelling_while_ids_and_measurements_survive() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_plan_policy =
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    for value in [
        "987654321",
        "-987654321.25",
        "N&apos;PRIVATE_BOUNDARY&apos;",
        "PRIVATE_UNQUOTED_BOUNDARY",
        "&#80;RIVATE_ENTITY_BOUNDARY",
        "&quot;PRIVATE_QUOTED_BOUNDARY&quot;",
    ] {
        let raw = format!(
            r#"<ShowPlanXML><StmtSimple StatementId="1"><Dispatcher><ParameterSensitivePredicate LowBoundary="{value}" HighBoundary="{value}"><StatisticsInfo ModificationCount="7" SamplingPercent="100"/></ParameterSensitivePredicate></Dispatcher><QueryPlan QueryVariantID="2"><RelOp NodeId="8" EstimateRows="4.25"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="9007199254740993" ActualExecutions="1"/></RunTimeInformation></RelOp></QueryPlan></StmtSimple></ShowPlanXML>"#
        );
        let once = crate::telemetry::plan_in(&raw, mssql_plan_policy);
        let xml = available(&once);
        assert_eq!(attribute(xml, "ParameterSensitivePredicate", "LowBoundary"), "?");
        assert_eq!(attribute(xml, "ParameterSensitivePredicate", "HighBoundary"), "?");
        assert!(!xml.contains("PRIVATE_") && !xml.contains("987654321"));
        assert_eq!(attribute(xml, "QueryPlan", "QueryVariantID"), "2");
        assert_eq!(attribute(xml, "RelOp", "NodeId"), "8");
        assert_eq!(attribute(xml, "RelOp", "EstimateRows"), "4.25");
        assert_eq!(attribute(xml, "StatisticsInfo", "ModificationCount"), "7");
        assert_eq!(attribute(xml, "StatisticsInfo", "SamplingPercent"), "100");
        assert_eq!(attribute(xml, "RunTimeCountersPerThread", "ActualRows"), "9007199254740993");
        assert_eq!(once, crate::telemetry::plan_in(xml, mssql_plan_policy));
    }
}

#[test]
fn only_the_declared_xml_owner_can_publish_an_xml_definition() {
    let roster = culprit_portable_roster::builtin_roster();
    let raw = "<ShowPlanXML/>";
    let refused = DefinitionPayload::Unavailable { reason: culprit_model::plan::PayloadUnavailable::RedactionFailed };
    for engine in super::policy::all_engines() {
        let owner = crate::test_support::engine(&roster, &engine);
        let policy = owner.plan_policy();
        if engine == culprit_portable_roster::engine_ids::MSSQL {
            assert_eq!(available(&crate::telemetry::plan_in(raw, policy)), raw);
            let broken = "CANARY_LOG_PREFIX<ShowPlanXML";
            assert_eq!(redact_native_in(broken, policy), culprit_model::XmlPlanRedaction::WITHHELD);
            assert_eq!(crate::telemetry::plan_in(broken, policy), refused);
            assert_eq!(crate::telemetry::plan_in("<ColumnReference/>", policy), refused);
        } else {
            assert_eq!(redact_native_in(raw, policy), culprit_model::XmlPlanRedaction::WITHHELD);
            assert_eq!(crate::telemetry::plan_in(raw, policy), refused);
        }
    }
}

#[test]
fn plan_in_matches_native_showplan_redactor_and_digests_across_document_sizes() {
    const LARGE_DOCUMENT_PADDING: usize = 32 * 1024;
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL);
    for (padding, expected_sha256) in [
        (1, "07654b4ffac86d12efd35ba441ab47540d7d1de1f6797743e82424c0b95949b7"),
        (LARGE_DOCUMENT_PADDING, "3435b3a0a4140d5a7f3c2d7fceb8f1573f85647988769b6cd3ba20bc3d7e4bd6"),
    ] {
        let xml = format!(
            r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT 'statement-sample🦀'"><QueryPlan><ParameterList><ColumnReference Column="@p" ParameterCompiledValue="'compiled-sample🦀'"/></ParameterList></QueryPlan></StmtSimple></Statements></Batch></BatchSequence>{}</ShowPlanXML>"#,
            " ".repeat(padding)
        );
        let archived = crate::telemetry::plan_in(&xml, owner.plan_policy());
        let native = culprit_mssql::request_work::original::redact_showplan_payload_in(&xml, owner.grammar());
        assert_eq!(archived, native);
        let expected = format!(
            r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT &apos;?&apos;"><QueryPlan><ParameterList><ColumnReference Column="@p" ParameterCompiledValue="&apos;?&apos;"/></ParameterList></QueryPlan></StmtSimple></Statements></Batch></BatchSequence>{}</ShowPlanXML>"#,
            " ".repeat(padding),
        );
        let DefinitionPayload::Available { text, sha256, redaction_version, .. } = archived else {
            panic!("expected redacted XML")
        };
        assert_eq!(text, expected);
        assert_eq!(sha256, expected_sha256);
        assert_eq!(redaction_version, culprit_model::plan::REDACTION_VERSION);
        assert!(!text.contains("statement-sample🦀"));
        assert!(!text.contains("compiled-sample🦀"));
    }
}

#[test]
fn showplan_redacts_remote_query_namespaced_and_unknown_attributes_and_both_quote_modes() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_plan_policy =
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();

    let raw = r#"<?xml version="1.0"?><p:ShowPlanXML xmlns:p="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><p:BatchSequence><p:Batch><p:Statements><p:StmtSimple p:StatementText="SELECT * FROM dbo.orders WHERE secret = 'CANARY_NS_STMT' AND note = &quot;CANARY_NS_DQ&quot;" p:StatementSubTreeCost="1.25" StatementType="SELECT" QueryHash="0x0123456789ABCDEF" UnknownSecret="CANARY_UNKNOWN_ATTR" Hint="CANARY_HINT_ATTR"><p:Dispatcher><p:ParameterSensitivePredicate p:LowBoundary="CANARY_NS_BOUND" p:HighBoundary="CANARY_NS_HIGH"/></p:Dispatcher><p:QueryPlan><p:RelOp NodeId="1" PhysicalOp="Remote Query" LogicalOp="Remote Query" EstimateRows="4.5"><p:RemoteQuery RemoteSource="linked_orders" RemoteQuery="SELECT * FROM t WHERE s = 'CANARY_REMOTE_SQL' AND pwd = &quot;CANARY_REMOTE_DQ&quot;"/><p:RemoteScan p:RemoteSource="linked_stock" p:RemoteQuery="SELECT 'CANARY_NS_RSQL'"/><p:Object p:Database="[archive]" p:Server="[db-host-2]" Schema="[dbo]" Table="[orders]"/><p:ScalarOperator ConstValue="&quot;CANARY_DQ_CONST&quot;"/></p:RelOp><p:ParameterList><p:ColumnReference Column="@p" ParameterDataType="nvarchar(100)" p:ParameterCompiledValue="(&quot;CANARY_DQ_COMPILED&quot;)" ParameterRuntimeValue="(&quot;CANARY_DQ_RUNTIME&quot;)"/></p:ParameterList></p:QueryPlan></p:StmtSimple></p:Statements></p:Batch></p:BatchSequence></p:ShowPlanXML>"#;

    let once = crate::telemetry::plan_in(raw, mssql_plan_policy);
    assert!(once.is_valid());
    let xml = available(&once);

    for canary in [
        "CANARY_NS_STMT",
        "CANARY_NS_DQ",
        "CANARY_UNKNOWN_ATTR",
        "CANARY_HINT_ATTR",
        "CANARY_NS_BOUND",
        "CANARY_NS_HIGH",
        "CANARY_REMOTE_SQL",
        "CANARY_REMOTE_DQ",
        "CANARY_NS_RSQL",
        "CANARY_DQ_CONST",
        "CANARY_DQ_COMPILED",
        "CANARY_DQ_RUNTIME",
    ] {
        assert!(!xml.contains(canary), "showplan leaked {canary} in {xml}");
    }

    assert_eq!(attribute(xml, "StmtSimple", "StatementSubTreeCost"), "1.25");
    assert_eq!(attribute(xml, "StmtSimple", "StatementType"), "SELECT");
    assert_eq!(attribute(xml, "StmtSimple", "QueryHash"), "0x0123456789ABCDEF");
    assert_eq!(attribute(xml, "StmtSimple", "UnknownSecret"), "…");
    assert_eq!(attribute(xml, "StmtSimple", "Hint"), "…");
    assert_eq!(attribute(xml, "ParameterSensitivePredicate", "LowBoundary"), "?");
    assert_eq!(attribute(xml, "ParameterSensitivePredicate", "HighBoundary"), "?");
    assert_eq!(attribute(xml, "RemoteQuery", "RemoteSource"), "linked_orders");
    assert_eq!(attribute(xml, "RemoteScan", "RemoteSource"), "linked_stock");
    assert_eq!(attribute(xml, "Object", "Database"), "[archive]");
    assert_eq!(attribute(xml, "Object", "Server"), "[db-host-2]");
    assert_eq!(attribute(xml, "Object", "Schema"), "[dbo]");
    assert_eq!(attribute(xml, "Object", "Table"), "[orders]");
    assert_eq!(attribute(xml, "RelOp", "NodeId"), "1");
    assert_eq!(attribute(xml, "RelOp", "PhysicalOp"), "Remote Query");
    assert_eq!(attribute(xml, "RelOp", "EstimateRows"), "4.5");
    assert_eq!(attribute(xml, "ColumnReference", "Column"), "@p");
    assert_eq!(attribute(xml, "ColumnReference", "ParameterDataType"), "nvarchar(100)");

    let twice = crate::telemetry::plan_in(xml, mssql_plan_policy);
    assert_eq!(once, twice);
}

#[test]
fn showplan_redaction_closes_xml_decl_xmlns_scoped_attrs_split_text_ns_dups_and_caps() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let policy = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    let failed = culprit_mssql_portable::plan::showplan::redaction_failed();

    // 1. XML declaration secrets: malformed/secret decl refused; valid decl emits fixed `<?xml version="1.0"?>`;
    //    misplaced decl refused; absent decl emits none.
    let bad_decl = r#"<?xml version="1.0" encoding="SECRET_CANARY_987654321" standalone="SECRET_2"?><ShowPlanXML/>"#;
    let out = redact_native_in(bad_decl, policy);
    assert_eq!(out, failed);
    assert!(!out.contains("SECRET_CANARY_987654321") && !out.contains("SECRET_2"));

    let valid_decl = r#"<?xml version="1.0" encoding="utf-16" standalone="yes"?><ShowPlanXML/>"#;
    let out = redact_native_in(valid_decl, policy);
    assert_eq!(out, r#"<?xml version="1.0"?><ShowPlanXML/>"#);
    assert_eq!(redact_native_in(&out, policy), out);

    assert_eq!(redact_native_in(r#"  <?xml version="1.0"?><ShowPlanXML/>"#, policy), failed);
    assert_eq!(redact_native_in(r#"<ShowPlanXML><?xml version="1.0"?></ShowPlanXML>"#, policy), failed);
    assert_eq!(redact_native_in("<ShowPlanXML/>", policy), "<ShowPlanXML/>");

    // 2. Non-Showplan xmlns / xmlns:prefix values are refused, never echoed.
    for (bad_ns, canary) in [
        (r#"<ShowPlanXML xmlns:p="http://x.invalid/SECRET_CANARY_987654321"/>"#, "SECRET_CANARY_987654321"),
        (r#"<ShowPlanXML xmlns="http://evil.invalid/SECRET_DEFAULT_NS"/>"#, "SECRET_DEFAULT_NS"),
    ] {
        let out = redact_native_in(bad_ns, policy);
        assert_eq!(out, failed, "must refuse non-Showplan namespace: {bad_ns}");
        assert!(!out.contains(canary), "leaked namespace canary: {out}");
    }

    // 3. Attributes are element-scoped and value-class-validated; unbound prefixes are refused.
    let unbound = r#"<ShowPlanXML><Const x:Name="SECRET_UNBOUND" x:ConvertIssue="SELECT 'SECRET'"/></ShowPlanXML>"#;
    let out = redact_native_in(unbound, policy);
    assert_eq!(out, failed);
    assert!(!out.contains("SECRET_UNBOUND") && !out.contains("SECRET"));

    let scoped = r#"<ShowPlanXML xmlns:x="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><Const x:Name="SECRET_CONST_NAME" x:ConvertIssue="SELECT 'SECRET_CONST_CONV'" x:LastUpdate="987654321"/><PlanAffectingConvert ConvertIssue="SELECT 'SECRET_CONV'"/><StatisticsInfo LastUpdate="987654321"/><RelOp NodeId="SECRET_NODE" EstimateRows="SELECT 'SECRET_ROWS'" PhysicalOp="Custom SECRET_OP"/><StmtSimple QueryHash="SECRET_HASH" StatementType="SECRET_TYPE"/><Object Table="orders WHERE x = 'SECRET_TBL'"/></ShowPlanXML>"#;
    let out = redact_native_in(scoped, policy);
    for canary in [
        "SECRET_CONST_NAME",
        "SECRET_CONST_CONV",
        "987654321",
        "SECRET_CONV",
        "SECRET_NODE",
        "SECRET_ROWS",
        "SECRET_OP",
        "SECRET_HASH",
        "SECRET_TYPE",
        "SECRET_TBL",
    ] {
        assert!(!out.contains(canary), "scoped attr check leaked {canary} in {out}");
    }
    assert_eq!(attribute(&out, "Const", "Name"), "…");
    assert_eq!(attribute(&out, "PlanAffectingConvert", "ConvertIssue"), "…");
    assert_eq!(attribute(&out, "StatisticsInfo", "LastUpdate"), "…");
    assert_eq!(attribute(&out, "RelOp", "PhysicalOp"), "…");
    assert_eq!(attribute(&out, "StmtSimple", "QueryHash"), "…");
    assert_eq!(attribute(&out, "Object", "Table"), "…");
    assert_eq!(redact_native_in(&out, policy), out);

    // 4. Split CDATA coalesces across boundaries; comment-split non-whitespace text fails closed.
    let split_cdata = "<StmtSimple><![CDATA[SELECT 'part1 ]]><![CDATA[CANARY_CDATA_SECRET']]></StmtSimple>";
    let out = redact_native_in(split_cdata, policy);
    assert!(!out.contains("CANARY_CDATA_SECRET"), "split CDATA leaked canary: {out}");
    assert_eq!(redact_native_in(&out, policy), out);

    let mixed_cdata = "<StmtSimple><![CDATA[SELECT 'part1 ]]>CANARY_MIXED_SECRET'</StmtSimple>";
    let out = redact_native_in(mixed_cdata, policy);
    assert!(!out.contains("CANARY_MIXED_SECRET"), "mixed text+CDATA leaked canary: {out}");
    assert_eq!(redact_native_in(&out, policy), out);

    let comment_split = "<StmtSimple>SELECT 'part1 <!-- c -->CANARY_COMMENT_SECRET'</StmtSimple>";
    let out = redact_native_in(comment_split, policy);
    assert_eq!(out, failed, "comment-split text must fail closed: {out}");
    assert!(!out.contains("CANARY_COMMENT_SECRET"), "comment-split leaked canary: {out}");

    // 5. Namespace-duplicate attributes (different prefixes bound to same URI) are refused.
    let dup_bad_ns = r#"<ShowPlanXML xmlns:a="urn:same" xmlns:b="urn:same" a:Name="X" b:Name="Y"/>"#;
    assert_eq!(redact_native_in(dup_bad_ns, policy), failed);
    let dup_showplan_ns = r#"<ShowPlanXML xmlns:a="http://schemas.microsoft.com/sqlserver/2004/07/showplan" xmlns:b="http://schemas.microsoft.com/sqlserver/2004/07/showplan" a:Version="1.0" b:Version="2.0"/>"#;
    assert_eq!(redact_native_in(dup_showplan_ns, policy), failed);

    // 6. DTD/external entities, attribute-count caps, depth caps, and linear size bounds.
    let dtd = r#"<!DOCTYPE ShowPlanXML [<!ENTITY ext SYSTEM "file:///etc/passwd">]><ShowPlanXML><StmtSimple StatementText="&ext;"/></ShowPlanXML>"#;
    assert_eq!(redact_native_in(dtd, policy), failed);

    let mut many_attrs = String::from("<ShowPlanXML");
    for i in 0..300 {
        many_attrs.push_str(&format!(" a{i}=\"1\""));
    }
    many_attrs.push_str("/>");
    assert_eq!(redact_native_in(&many_attrs, policy), failed);

    let repeated = format!("<ShowPlanXML>{}</ShowPlanXML>", "<RelOp NodeId=\"1\"/>".repeat(4_000));
    let out = redact_native_in(&repeated, policy);
    assert_eq!(out, repeated);
}

#[test]
fn round40_critical10_showplan_top_level_text_and_cdata_fail_closed() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let policy = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    let failed = culprit_mssql_portable::plan::showplan::redaction_failed();

    for (raw, canary) in [
        ("<ShowPlanXML/>SELECT 'a <!-- c -->SECRET_CANARY'", "SECRET_CANARY"),
        ("SELECT 'a <!-- c -->SECRET_PREFIX'<ShowPlanXML/>", "SECRET_PREFIX"),
        ("<ShowPlanXML/> trailing SECRET_TAIL", "SECRET_TAIL"),
        ("<ShowPlanXML/><![CDATA[SECRET_TOP_CDATA]]>", "SECRET_TOP_CDATA"),
    ] {
        let out = redact_native_in(raw, policy);
        assert_eq!(out, failed, "top-level text/CDATA must fail closed: {raw:?} -> {out:?}");
        assert!(!out.contains(canary), "leaked {canary} in {out:?}");
        assert_eq!(redact_native_in(&out, policy), out);
    }
}

#[test]
fn a_statistics_date_stays_only_when_it_is_a_real_one() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let policy = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    for (input, expected) in
        [("2026-10-11T07:44:16.82", "2026-10-11T07:44:16.82"), ("2026-13-45T99:99:99", "…"), ("987654321", "…")]
    {
        let raw = format!(r#"<ShowPlanXML><StatisticsInfo LastUpdate="{input}"/></ShowPlanXML>"#);
        assert_eq!(attribute(&redact_native_in(&raw, policy), "StatisticsInfo", "LastUpdate"), expected, "{input}");
    }
}
