use culprit_portable_roster::engine_ids as ids;

use culprit_model::{
    error::{Error, ErrorCode},
    plan::PlanKind,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::plan_io;

fn scope() -> culprit_core::analysis::plan_presentation::PlanScope<'static> {
    plan_io::scope(crate::fixture_admission::fixture_roster())
}

fn parse_deadlocks(text: &str) -> culprit_model::error::Result<Vec<culprit_model::deadlock::Deadlock>> {
    plan_io::deadlocks(text, crate::fixture_admission::fixture_roster())
}

const MARKER: &str = "marker-plan";

fn assert_safe_error(error: Error, code: ErrorCode, message: &str) {
    for surface in [
        error.to_string(),
        format!("{error:?}"),
        serde_json::to_string(&error).unwrap(),
        serde_json::to_string(&error.message_source()).unwrap(),
    ] {
        assert!(!surface.contains(MARKER), "document marker escaped in {surface}");
    }
    assert_eq!(error.code, code);
    assert_eq!(error.message, message);
    assert!(error.detail.is_none());
}

#[test]
fn saved_plan_error_keeps_data_category_and_character_position_without_the_string_value() {
    let json =
        "\n\n  {\"root\":{\"id\":\"é界-marker-plan\"},\"plan_version\":1,\"engine\":\"mysql\",\"total_cost\":1}\n";
    let raw = serde_json::from_str::<Plan>(json).unwrap_err();
    assert!(raw.to_string().contains(MARKER));

    let error = crate::fixture_admission::parse_plan_fixture(json).unwrap_err();
    assert_eq!(error.hint.as_deref(), Some("Open the engine's original plan text (XML, JSON or text)."));
    assert_safe_error(
        error,
        ErrorCode::InvalidInput,
        "This looks like Culprit plan JSON but Culprit couldn't read it: the saved plan does not match the expected shape (invalid data at line 3, column 32)",
    );
}

#[test]
fn json_plan_parsers_give_the_complete_safe_message_at_the_character_position() {
    // These Value readers' syntax errors have static wording. An exact assertion also
    // catches appending that wording after the typed diagnosis.
    let json = "\n\n{\n  \"statement\": \"é界-marker-plan\",}";
    let syntax = "invalid syntax at line 4, column 33";
    let kind = PlanKind::Estimated;
    for (error, code, message) in [
        (
            crate::fixture_admission::parse_native_plan_fixture(json, ids::POSTGRES).unwrap_err(),
            ErrorCode::InvalidInput,
            "The plan is not valid JSON (invalid syntax)".into(),
        ),
        (
            culprit_mysql_portable::plan::parse_json_in(
                json,
                kind,
                None,
                None,
                crate::fixture_admission::fixture_engine(ids::MYSQL).plan_policy(),
            )
            .unwrap_err(),
            ErrorCode::Internal,
            format!("The server returned a plan Culprit cannot read: {syntax}"),
        ),
        (
            crate::fixture_admission::parse_plan_fixture(json).unwrap_err(),
            ErrorCode::InvalidInput,
            format!("The plan is not valid JSON ({syntax})"),
        ),
    ] {
        assert_safe_error(error, code, &message);
    }
    for normalized in [
        serde_json::json!({"QUERY PLAN": json}).to_string(),
        format!("QUERY PLAN\n-----------\n{json}"),
        format!("\u{feff}{json}"),
    ] {
        assert_safe_error(
            crate::fixture_admission::parse_plan_fixture(&normalized).unwrap_err(),
            ErrorCode::InvalidInput,
            "The plan is not valid JSON (invalid syntax)",
        );
    }
    assert_safe_error(
        crate::fixture_admission::parse_plan_fixture("{\n  \"Plan\": {\n").unwrap_err(),
        ErrorCode::InvalidInput,
        "The plan is not valid JSON (unexpected end of input at line 3)",
    );
}

#[test]
fn both_xml_paste_parsers_keep_the_original_character_position_without_names_or_attribute_values() {
    // The parser sees two leading blank lines and Unicode before the mismatched tag.
    let xml = "\n\n<ShowPlanXML>\n<marker-plan value='é界-marker-plan'></wrong></ShowPlanXML>";
    assert_safe_error(
        crate::fixture_admission::parse_plan_fixture(xml).unwrap_err(),
        ErrorCode::InvalidInput,
        "This looks like SQL Server showplan XML but Culprit couldn't read it: Could not read the SQL Server plan XML: mismatched XML tags at line 4, column 37",
    );
    let deadlock = xml.replace("ShowPlanXML", "deadlock");
    assert_safe_error(
        parse_deadlocks(&deadlock).unwrap_err(),
        ErrorCode::InvalidInput,
        "This isn't a deadlock graph Culprit can read: mismatched XML tags at line 4, column 37",
    );
    assert_safe_error(
        parse_deadlocks(&format!("\u{a0}{deadlock}")).unwrap_err(),
        ErrorCode::InvalidInput,
        "This isn't a deadlock graph Culprit can read: mismatched XML tags",
    );
}

#[test]
fn xml_errors_without_trustworthy_positions_never_claim_one() {
    assert_safe_error(
        culprit_mssql_portable::plan::parse("<ShowPlanXML><marker-plan/>").err().expect("malformed showplan"),
        ErrorCode::InvalidInput,
        "Could not read the SQL Server plan XML: unexpected end of input",
    );
    let xml = "<?xml version=\"1.0\" encoding=\"utf-16\"?><ShowPlanXML><marker-plan></wrong></ShowPlanXML>";
    for text in [xml.to_owned(), format!("\n\n{xml}")] {
        assert_safe_error(
            crate::fixture_admission::parse_plan_fixture(&text).unwrap_err(),
            ErrorCode::InvalidInput,
            "This looks like SQL Server showplan XML but Culprit couldn't read it: Could not read the SQL Server plan XML: mismatched XML tags",
        );
    }
}

fn utf16_le(text: &str) -> Vec<u8> {
    [0xff, 0xfe].into_iter().chain(text.encode_utf16().flat_map(u16::to_le_bytes)).collect()
}

#[test]
fn decoded_plan_files_keep_positions_only_without_a_decode_transform() {
    let json = r#"{"x": "encoding='utf-16'",}"#;
    assert_safe_error(
        culprit_plans::decode(json.as_bytes()).unwrap().parse_in(scope()).unwrap_err(),
        ErrorCode::InvalidInput,
        "The plan is not valid JSON (invalid syntax at line 1, column 27)",
    );

    let decoded = culprit_plans::decode(&utf16_le(json)).unwrap();
    assert_eq!(decoded.as_str(), r#"{"x": "encoding='utf-8'",}"#);
    assert_safe_error(
        decoded.parse_in(scope()).unwrap_err(),
        ErrorCode::InvalidInput,
        "The plan is not valid JSON (invalid syntax)",
    );

    for bytes in [utf16_le("{]"), b"\xEF\xBB\xBF{]".to_vec()] {
        assert_safe_error(
            culprit_plans::decode(&bytes).unwrap().parse_in(scope()).unwrap_err(),
            ErrorCode::InvalidInput,
            "The plan is not valid JSON (invalid syntax)",
        );
    }

    let xml = "\n\n<ShowPlanXML>\n<x name='é界-marker-plan'></wrong></ShowPlanXML>";
    for text in [xml.to_owned(), format!("<?xml version=\"1.0\" encoding=\"utf-16\"?>{xml}")] {
        assert_safe_error(
            culprit_plans::decode(&utf16_le(&text)).unwrap().parse_in(scope()).unwrap_err(),
            ErrorCode::InvalidInput,
            "This looks like SQL Server showplan XML but Culprit couldn't read it: Could not read the SQL Server plan XML: mismatched XML tags",
        );
    }
}

#[test]
fn lone_carriage_returns_suppress_xml_positions_for_pasted_and_native_readers() {
    let xml = "\n\n<ShowPlanXML>\n<x name='é界-marker-plan'></wrong></ShowPlanXML>";
    let crlf = xml.replace('\n', "\r\n");
    assert_safe_error(
        culprit_mssql_portable::plan::parse_native_statement(&crlf, None).err().expect("malformed showplan"),
        ErrorCode::InvalidInput,
        "Could not read the SQL Server plan XML: mismatched XML tags at line 4, column 26",
    );

    let bare_cr = xml.replace('\n', "\r");
    assert_safe_error(
        crate::fixture_admission::parse_plan_fixture(&bare_cr).unwrap_err(),
        ErrorCode::InvalidInput,
        "This looks like SQL Server showplan XML but Culprit couldn't read it: Could not read the SQL Server plan XML: mismatched XML tags",
    );
    assert_safe_error(
        culprit_mssql_portable::plan::parse_native_statement(&bare_cr, None).err().expect("malformed showplan"),
        ErrorCode::InvalidInput,
        "Could not read the SQL Server plan XML: mismatched XML tags",
    );
    let deadlock = bare_cr.replace("ShowPlanXML", "deadlock");
    assert_safe_error(
        parse_deadlocks(&deadlock).unwrap_err(),
        ErrorCode::InvalidInput,
        "This isn't a deadlock graph Culprit can read: mismatched XML tags",
    );
}

#[test]
fn sqlite_shell_reports_the_original_line_number_without_the_rejected_line() {
    let text = "\n\nQUERY PLAN\n|--SCAN orders\n\nmarker-plan\n";
    assert_safe_error(
        culprit_sqlite_portable::plan::parse_text_in(
            text,
            culprit_portable_roster::builtin_roster().require(&ids::SQLITE).unwrap().plan_policy(),
        )
        .unwrap_err(),
        ErrorCode::InvalidInput,
        "Line 6 isn't a plan step",
    );
    assert_safe_error(
        crate::fixture_admission::parse_plan_fixture(text).unwrap_err(),
        ErrorCode::InvalidInput,
        "This looks like SQLite EXPLAIN QUERY PLAN but Culprit couldn't read it: Line 6 isn't a plan step",
    );
}
