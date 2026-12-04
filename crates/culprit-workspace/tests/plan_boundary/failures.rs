use culprit_core::engines::ids;

use culprit_core::{Error, ErrorCode, Plan, PlanKind};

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
    let json = "\n\n  {\"root\":{\"id\":\"é界-marker-plan\"},\"engine\":\"mysql\",\"total_cost\":1}\n";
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
            crate::postgres::parse(json, kind, None).unwrap_err(),
            ErrorCode::Internal,
            format!("PostgreSQL returned a plan Culprit cannot read: {syntax}"),
        ),
        (
            crate::mysql::read_mysql_fixture(json, kind, None, None).unwrap_err(),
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
        crate::parse_deadlocks(&deadlock).unwrap_err(),
        ErrorCode::InvalidInput,
        "This isn't a deadlock graph Culprit can read: mismatched XML tags at line 4, column 37",
    );
    assert_safe_error(
        crate::parse_deadlocks(&format!("\u{a0}{deadlock}")).unwrap_err(),
        ErrorCode::InvalidInput,
        "This isn't a deadlock graph Culprit can read: mismatched XML tags",
    );
}

#[test]
fn xml_errors_without_trustworthy_positions_never_claim_one() {
    assert_safe_error(
        crate::mssql::parse("<ShowPlanXML><marker-plan/>").unwrap_err(),
        ErrorCode::Internal,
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
        crate::decode(json.as_bytes()).unwrap().parse_in(&crate::fixture_plan_roster()).unwrap_err(),
        ErrorCode::InvalidInput,
        "The plan is not valid JSON (invalid syntax at line 1, column 27)",
    );

    let decoded = crate::decode(&utf16_le(json)).unwrap();
    assert_eq!(decoded.as_str(), r#"{"x": "encoding='utf-8'",}"#);
    assert_safe_error(
        decoded.parse_in(&crate::fixture_plan_roster()).unwrap_err(),
        ErrorCode::InvalidInput,
        "The plan is not valid JSON (invalid syntax)",
    );

    for bytes in [utf16_le("{]"), b"\xEF\xBB\xBF{]".to_vec()] {
        assert_safe_error(
            crate::decode(&bytes).unwrap().parse_in(&crate::fixture_plan_roster()).unwrap_err(),
            ErrorCode::InvalidInput,
            "The plan is not valid JSON (invalid syntax)",
        );
    }

    let xml = "\n\n<ShowPlanXML>\n<x name='é界-marker-plan'></wrong></ShowPlanXML>";
    for text in [xml.to_owned(), format!("<?xml version=\"1.0\" encoding=\"utf-16\"?>{xml}")] {
        assert_safe_error(
            crate::decode(&utf16_le(&text)).unwrap().parse_in(&crate::fixture_plan_roster()).unwrap_err(),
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
        crate::mssql::parse_native_statement(&crlf, None).unwrap_err(),
        ErrorCode::Internal,
        "Could not read the SQL Server plan XML: mismatched XML tags at line 4, column 26",
    );

    let bare_cr = xml.replace('\n', "\r");
    assert_safe_error(
        crate::fixture_admission::parse_plan_fixture(&bare_cr).unwrap_err(),
        ErrorCode::InvalidInput,
        "This looks like SQL Server showplan XML but Culprit couldn't read it: Could not read the SQL Server plan XML: mismatched XML tags",
    );
    assert_safe_error(
        crate::mssql::parse_native_statement(&bare_cr, None).unwrap_err(),
        ErrorCode::Internal,
        "Could not read the SQL Server plan XML: mismatched XML tags",
    );
    let deadlock = bare_cr.replace("ShowPlanXML", "deadlock");
    assert_safe_error(
        crate::parse_deadlocks(&deadlock).unwrap_err(),
        ErrorCode::InvalidInput,
        "This isn't a deadlock graph Culprit can read: mismatched XML tags",
    );
}

#[test]
fn sqlite_shell_reports_the_original_line_number_without_the_rejected_line() {
    let text = "\n\nQUERY PLAN\n|--SCAN orders\n\nmarker-plan\n";
    assert_safe_error(
        crate::sqlite::parse_text_in(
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
