use super::*;
use crate::plan::test_support::deadlocks::KEY_LOOKUP_XDL;
fn event(name: &str, at: Option<&str>, fields: &str) -> String {
    let at = at.map_or(String::new(), |at| format!(" timestamp=\"{at}\""));
    format!("<event name=\"{name}\" package=\"sqlserver\"{at}>{fields}</event>")
}
fn parse(xml: &str) -> ParsedEventXml {
    parse_xml(xml.as_bytes(), NativeLogLimits::default()).unwrap()
}
#[test]
fn native_attention_and_error_fields_are_exact_and_free_form_messages_never_become_rules_or_output() {
    let attention = event(
        "attention",
        Some("2020-01-01T14:00:00.1234567+02:00"),
        "<data name=\"duration\"><value>9007199254740993</value></data><action name=\"session_id\" package=\"sqlserver\"><value>59</value></action><action name=\"sql_text\" package=\"sqlserver\"><value>SELECT 'private-sql' WHERE id=42</value></action>",
    );
    let error = event(
        "error_reported",
        None,
        "<data name=\"error_number\"><value>50001</value></data><data name=\"severity\"><value>10</value></data><data name=\"state\"><value>1</value></data><data name=\"is_intercepted\"><value>true</value></data><data name=\"message\"><value>private-message says timeout OOM and names a cause</value></data>",
    );
    let batch = parse(&format!("<events>{attention}{error}</events>"));
    assert_eq!(batch.records_examined, 2);
    assert!(batch.issues.is_empty());
    assert_eq!(batch.records[0].timestamp_utc.as_deref(), Some("2020-01-01T12:00:00.123456700Z"));
    assert!(
        matches!(&batch.records[0].kind, MssqlExtendedEventKind::Attention { native_duration: Some(value) } if value == "9007199254740993")
    );
    assert!(matches!(
        batch.records[1].kind,
        MssqlExtendedEventKind::ErrorReported { number: 50001, severity: 10, intercepted: Some(true), .. }
    ));
    assert!(batch.records[1].timestamp_utc.is_none());
    let text = serde_json::to_string(&batch.records).unwrap();
    assert!(!text.contains("private-sql"));
    assert!(!text.contains("private-message"));
}
/// Only the server knows which parts of a batch are values. If it didn't, a value can look like a name.
#[test]
fn a_batch_that_the_server_did_not_understand_is_left_out_and_the_event_says_why() {
    const BROKEN: &str = "SELECT 1 FROM people WHERE name = 'O'Canary'";
    const BARE: &str = "SELECT 1 FROM people WHERE name = Canary";
    let understood = |sql: &str| DefinitionPayload::sql_with_grammar(sql, &crate::GRAMMAR);
    let left_out = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotUnderstood };
    for (number, severity, sql, expected) in [
        (102, 15, BROKEN, left_out.clone()),
        (105, 15, BROKEN, left_out.clone()),
        (128, 15, "INSERT INTO people VALUES (Canary)", left_out.clone()),
        (207, 16, BARE, left_out.clone()),
        (4104, 16, "SELECT 1 FROM people WHERE mail = canary.smith@example.com", left_out.clone()),
        (213, 16, "INSERT INTO people VALUES (7, Canary, Mary)", left_out.clone()),
        (243, 16, "SELECT 1 FROM people WHERE name = canary::Mary", left_out.clone()),
        (4121, 16, "SELECT 1 FROM people WHERE name = J.Canary (2)", left_out.clone()),
        (8101, 16, "INSERT INTO guests VALUES (Canary, Mary)", left_out.clone()),
        (8144, 16, "SELECT dbo.greet(Canary, Mary)", left_out.clone()),
        (10709, 16, "INSERT INTO people (id, name) VALUES (7, Canary, Mary), (8, 'Bob')", left_out.clone()),
        (8180, 16, BROKEN, left_out),
        (208, 16, "SELECT 1 FROM people WHERE name = 'Mary'", understood("SELECT ? FROM people WHERE name = '?'")),
        (2627, 14, "INSERT INTO people VALUES ('Mary')", understood("INSERT INTO people VALUES ('?')")),
        (50_000, 15, "EXEC dbo.check_name 'Mary'", understood("EXEC dbo.check_name '?'")),
    ] {
        let fields = [("error_number", number), ("severity", severity), ("state", 1)]
            .map(|(name, value)| format!("<data name=\"{name}\"><value>{value}</value></data>"));
        let said = [("sql_text", sql), ("username", "shop")].map(|(name, value)| {
            format!("<action name=\"{name}\" package=\"sqlserver\"><value>{value}</value></action>")
        });
        let batch = parse(&event("error_reported", None, &(fields.concat() + &said.concat())));
        assert_eq!(batch.records[0].statement, expected, "{number}: {:?}", batch.issues);
        let user = batch.records[0].client.as_ref().and_then(|client| client.user.as_deref());
        assert_eq!(user, Some("shop"), "the event still says who it was");
        assert!(!serde_json::to_string(&batch.records).unwrap().to_lowercase().contains("canary"));
    }
}
#[test]
fn deadlocks_reuse_the_native_graph_classifier_and_redaction_without_invented_utc_or_current_actors() {
    let xml = event(
        "xml_deadlock_report",
        Some("2026-10-25T03:30:00"),
        &format!("<data name=\"xml_report\"><value>{KEY_LOOKUP_XDL}</value></data>"),
    );
    let batch = parse(&xml);
    assert!(batch.issues.is_empty(), "{:?}", batch.issues);
    let mut expected =
        super::super::deadlocks::parse_deadlock_xml(KEY_LOOKUP_XDL, "supplied-extended-events-xml").unwrap().remove(0);
    crate::plan::deadlocks::redact(&mut expected);
    assert_eq!(batch.deadlocks[0].1, expected);
    assert!(expected.at.is_none());
    assert!(
        expected
            .processes
            .iter()
            .all(|actor| actor.login.is_some() && actor.host.is_some() && actor.application.is_some())
    );
    assert_eq!(batch.records[0].kind, MssqlExtendedEventKind::DeadlockReport { graphs: 1 });
}
#[test]
fn invalid_duplicate_foreign_package_and_unknown_records_keep_later_positive_records_as_partial() {
    let duplicate = event(
        "attention",
        None,
        "<action name=\"session_id\" package=\"sqlserver\"><value>59</value></action><action name=\"session_id\" package=\"sqlserver\"><value>60</value></action>",
    );
    let foreign = event("attention", None, "").replace("package=\"sqlserver\"", "package=\"foreign\"");
    let unknown = event("rpc_completed", None, "");
    let valid = event("attention", None, "");
    let batch = parse(&format!("<events>{duplicate}{foreign}{unknown}{valid}</events>"));
    assert_eq!(batch.records_examined, 4);
    assert_eq!(batch.records[0].position, 3);
    assert_eq!(
        batch.issues.iter().map(|issue| issue.problem.clone()).collect::<Vec<_>>(),
        [NativeLogProblem::DuplicateField, NativeLogProblem::NativeShape, NativeLogProblem::UnsupportedEvent]
    );
    for fields in [
        "<data name=\"duration\"><value>-1</value></data>",
        "<action name=\"sql_text\" package=\"foreign\"><value>SELECT 1</value></action>",
    ] {
        assert_eq!(parse(&event("attention", None, fields)).issues.len(), 1);
    }
}
#[test]
fn input_record_field_limits_and_native_ring_buffer_drops_never_claim_complete_empty_absence() {
    let row = event("attention", None, "");
    let batch = parse_xml(
        format!("<events>{row}{row}</events>").as_bytes(),
        NativeLogLimits { records: 1, ..Default::default() },
    )
    .unwrap();
    assert_eq!(batch.records.len(), 1);
    assert_eq!(batch.stopped, Some(NativeLogProblem::RecordLimit));
    let batch = parse_xml(
        event("attention", None, "<data name=\"message\"><value>abcdefghijklmnopqrstuvwxyz0123456789</value></data>")
            .as_bytes(),
        NativeLogLimits { field_bytes: 32, ..Default::default() },
    )
    .unwrap();
    assert_eq!(batch.issues[0].problem, NativeLogProblem::FieldBytes);
    let batch = parse_xml(
        row.as_bytes(),
        NativeLogLimits { record_bytes: row.len() - 1, field_bytes: 1, ..Default::default() },
    )
    .unwrap();
    assert_eq!(batch.issues[0].problem, NativeLogProblem::RecordBytes);
    let batch = parse(&format!("<RingBufferTarget truncated=\"1\" droppedCount=\"4\">{row}</RingBufferTarget>"));
    assert_eq!(batch.records.len(), 1);
    assert_eq!(batch.stopped, Some(NativeLogProblem::NativeShape));
}
#[test]
fn ssms_utf16_boms_share_the_existing_decoder_and_truncation_dtd_binary_and_malformed_inputs_refuse() {
    let xml = event("attention", None, "");
    for little in [true, false] {
        let mut bytes = if little { vec![0xff, 0xfe] } else { vec![0xfe, 0xff] };
        for unit in xml.encode_utf16() {
            bytes.extend(if little { unit.to_le_bytes() } else { unit.to_be_bytes() });
        }
        assert_eq!(parse_xml(&bytes, Default::default()).unwrap().records.len(), 1);
        bytes.push(0);
        assert!(matches!(parse_xml(&bytes, Default::default()), Err(NativeLogProblem::InvalidEncoding)));
    }
    for bad in [
        b"<event".as_slice(),
        b"<!DOCTYPE event [<!ENTITY x 'private'>]><event name='attention' package='sqlserver'>&x;</event>",
        &[0x1f, 0x8b, 0x08],
        b"XEL binary is not XML",
    ] {
        assert!(parse_xml(bad, Default::default()).is_err());
    }
    let too_deep = format!("{}{}", "<events>".repeat(1025), "</events>".repeat(1025));
    assert!(parse_xml(too_deep.as_bytes(), Default::default()).is_err());
}

#[test]
fn a_key_lookup_deadlock_in_event_xml_names_its_database_in_the_fix() {
    let canary_db = "canary_xe_xml_secret_db";
    let xdl = KEY_LOOKUP_XDL.replace("currentdbname=\"shop\"", &format!("currentdbname=\"{canary_db}\""));
    let xml = event(
        "xml_deadlock_report",
        Some("2026-10-25T03:30:00Z"),
        &format!("<data name=\"xml_report\"><value>{xdl}</value></data>"),
    );
    let batch = parse(&xml);
    assert!(batch.issues.is_empty(), "{:?}", batch.issues);
    assert_eq!(batch.deadlocks.len(), 1);
    let graph = &batch.deadlocks[0].1;
    assert!(graph.processes.iter().all(|p| p.database.as_deref() == Some(canary_db)));
    let rcsi = graph
        .fixes
        .iter()
        .find(|f| f.kind == Some(culprit_model::deadlock::DeadlockFixKind::ReadCommittedSnapshot))
        .expect("key-lookup deadlock produces RCSI fix");
    let sql = rcsi.sql.as_ref().expect("RCSI fix carries AdviceSql");
    let expected_rcsi = format!(
        "{}[{canary_db}]{}",
        crate::advice_fragments::ALTER_DATABASE.as_str(),
        crate::advice_fragments::SET_RCSI_WITH_ROLLBACK.as_str(),
    );
    for disclosure in [culprit_model::AdviceDisclosure::Granted, culprit_model::AdviceDisclosure::Redacted] {
        let rendered = sql.render(disclosure, crate::profile::PLAN.dialect, &crate::GRAMMAR).unwrap();
        assert_eq!(rendered, expected_rcsi);
    }
}
