use super::super::incidents::tests::{Host, body};
use super::*;
use culprit_model::{AdviceDisclosure, plan::NativeLogLimits};
use culprit_workspace::native_logs::{NativeLogAnalysis, prepare_presentation};
use rmcp::ServerHandler;

fn xml(at: &str) -> String {
    format!(
        "<event name=\"attention\" package=\"sqlserver\" timestamp=\"{at}\"><action name=\"client_app_name\" package=\"sqlserver\"><value>&lt;script&gt;data&lt;/script&gt;</value></action><action name=\"sql_text\" package=\"sqlserver\"><value>SELECT 'private-event-literal'</value></action></event>"
    )
}
fn input(xml: String) -> serde_json::Map<String, Value> {
    json!({"xml":xml}).as_object().unwrap().clone()
}
/// Whoever may see the originals gets the digest of the file. This tool has no connection that says so, and withholds it
/// also from somebody who sent the file.
fn assert_told_without_the_digest(value: &Value, analysis: &NativeLogAnalysis, file: &[u8]) {
    let roster = culprit_portable_roster::builtin_roster();
    let for_reader = |disclosure| {
        let (analysis, reader) = prepare_presentation(analysis.clone(), &roster, disclosure).unwrap();
        culprit_model::with_presentation(reader, || json!(analysis))
    };
    let whole = for_reader(AdviceDisclosure::Granted);
    assert_eq!(whole["input"]["sha256"], json!(culprit_model::plan::digest(file)));
    let shared = for_reader(AdviceDisclosure::Redacted);
    assert_eq!(shared["input"]["sha256"], "withheld");
    for part in ["input", "report", "native_events"] {
        assert_eq!(value[part], shared[part], "{part}");
    }
}

#[test]
fn source_free_tool_accepts_only_supplied_xml_and_is_available_in_evidence_only_mode() {
    let host = Host::new();
    let tool = host.server.get_tool(NATIVE_EVENTS_TOOL).unwrap();
    let properties = tool.input_schema["properties"].as_object().unwrap();
    assert_eq!(properties.len(), 1);
    assert!(properties.contains_key("xml"));
    assert_eq!(tool.input_schema["additionalProperties"], false);
    assert_eq!(tool.annotations.as_ref().unwrap().read_only_hint, Some(true));
    assert_eq!(tool.annotations.as_ref().unwrap().open_world_hint, Some(false));
    host.assert_source_free();
}

#[tokio::test]
async fn evidence_only_intake_uses_the_engine_report_artifact_clocks_and_single_audit_without_database_lookup() {
    let host = Host::new();
    let text = format!("<events>{}{}</events>", xml("2020-01-01T12:00:00Z"), xml("2020-01-01T13:00:00"));
    let expected = culprit_workspace::native_logs::analyze_bytes(
        text.as_bytes(),
        NativeLogFormat::named("mssql-extended-events-xml").unwrap(),
        Default::default(),
    )
    .unwrap();
    let result = host.server.handle("xml-test", NATIVE_EVENTS_TOOL, input(text.clone())).await;
    assert_ne!(result.is_error, Some(true));
    assert!(serde_json::to_vec(&result).unwrap().len() <= super::super::response::MAX_OUTPUT_BYTES);
    let value = body(&result);
    assert_told_without_the_digest(&value, &expected, text.as_bytes());
    assert!(value["evidence"]["fact"]["data"]["resource"].is_null());
    assert!(!value.to_string().contains("private-event-literal"));
    let audit = host.server.ws.audit_log(2).unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].tool, NATIVE_EVENTS_TOOL);
    assert!(audit[0].connection.is_none() && audit[0].sql.is_none());
    host.assert_source_free();
}

#[tokio::test]
async fn paths_extra_configuration_oversize_and_excess_result_envelopes_never_publish_a_success() {
    let host = Host::new();
    for args in [
        json!({"path":"/private/not-opened.xml"}),
        json!({"xml":xml("2020-01-01T12:00:00Z"),"connection":"must-not-look-up"}),
        json!({"xml":"x".repeat(NativeLogLimits::default().input_bytes+1)}),
    ] {
        let result = host.server.handle("xml-test", NATIVE_EVENTS_TOOL, args.as_object().unwrap().clone()).await;
        assert_eq!(result.is_error, Some(true));
        assert!(body(&result).get("input").is_none());
    }
    let large = format!("<events>{}</events>", xml("2020-01-01T12:00:00Z").repeat(1024));
    assert!(large.len() < NativeLogLimits::default().input_bytes);
    let result = host.server.handle("xml-test", NATIVE_EVENTS_TOOL, input(large)).await;
    assert_eq!(result.is_error, Some(true));
    assert!(body(&result).get("input").is_none());
    assert!(serde_json::to_vec(&result).unwrap().len() <= super::super::response::MAX_OUTPUT_BYTES);
    host.assert_source_free();
}

#[tokio::test]
async fn oversize_event_payloads_are_refused_by_the_name_of_their_argument() {
    let host = Host::new();
    let mut server = host.server.clone();
    server.completed_result = Some(|| Ok(json!({"admitted":true})));
    let bytes = NativeLogLimits::default().input_bytes;
    for (name, args) in [
        (NATIVE_EVENTS_TOOL, json!({"xml":"x".repeat(bytes+1)})),
        (NATIVE_EVENTS_XEL_TOOL, json!({"xel_base64":"A".repeat(bytes*2)})),
        (NATIVE_EVENTS_XEL_TOOL, json!({"xel_base64":"A".repeat(bytes.div_ceil(3)*4)})),
    ] {
        let reply = server.handle("fixture", name, args.as_object().unwrap().clone()).await;
        let field = if name == NATIVE_EVENTS_TOOL { "xml" } else { "xel_base64" };
        let message = body(&reply)["error"]["message"].as_str().unwrap().to_owned();
        assert!(message.starts_with(&format!("The argument `{field}` can't be used. It can have ")), "{message}");
        let row = server.ws.audit_log(1).unwrap().pop().unwrap();
        assert!(row.connection.is_none() && row.sql.is_none() && row.with_indexes.is_none());
    }
}

#[tokio::test]
async fn cancellation_before_dispatch_settles_the_owned_operation_and_malformed_input_stays_partial() {
    let host = Host::new();
    let result = host
        .server
        .handle_cancellable("xml-test", NATIVE_EVENTS_TOOL, input(xml("2020-01-01T12:00:00Z")), async {})
        .await;
    assert_eq!(result.is_error, Some(true));
    assert!(body(&result).get("input").is_none());
    let result = host.server.handle("xml-test", NATIVE_EVENTS_TOOL, input("<events><event".into())).await;
    assert_ne!(result.is_error, Some(true));
    let value = body(&result);
    assert_eq!(value["source"]["state"], "partial");
    assert!(value["stopped"].is_object());
    assert_eq!(value["evidence"]["fact"]["data"]["observations"], json!([]));
    host.assert_source_free();
}

#[tokio::test]
async fn binary_xel_mcp_tool_decodes_base64_payload_in_evidence_only_mode_without_paths_or_database_lookup() {
    const SAMPLE_XEL: &[u8] =
        include_bytes!("../../../../engines/mssql/portable/src/plan/test_support/mssql-events.sample.xel");
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(SAMPLE_XEL.len().div_ceil(3) * 4);
    for chunk in SAMPLE_XEL.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        encoded.push(ALPHABET[(b0 >> 2) as usize] as char);
        encoded.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        encoded.push(if chunk.len() > 1 { ALPHABET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char } else { '=' });
        encoded.push(if chunk.len() > 2 { ALPHABET[(b2 & 0x3F) as usize] as char } else { '=' });
    }

    let host = Host::new();
    let tool = host.server.get_tool(NATIVE_EVENTS_XEL_TOOL).unwrap();
    assert_eq!(tool.annotations.as_ref().unwrap().read_only_hint, Some(true));
    assert_eq!(tool.annotations.as_ref().unwrap().open_world_hint, Some(false));

    let expected = culprit_workspace::native_logs::analyze_bytes(
        SAMPLE_XEL,
        NativeLogFormat::named("mssql-extended-events-xel").unwrap(),
        Default::default(),
    )
    .unwrap();
    let args = json!({ "xel_base64": encoded }).as_object().unwrap().clone();
    let result = host.server.handle("xel-test", NATIVE_EVENTS_XEL_TOOL, args).await;
    assert_ne!(result.is_error, Some(true));
    let value = body(&result);
    assert_told_without_the_digest(&value, &expected, SAMPLE_XEL);
    assert!(value["evidence"]["fact"]["data"]["resource"].is_null());
    assert!(!value.to_string().contains("private-xel-error-canary"));

    for bad in [json!({ "path": "/private/not-opened.xel" }), json!({ "xel_base64": "not valid base64!!!" })] {
        let rejected = host.server.handle("xel-test", NATIVE_EVENTS_XEL_TOOL, bad.as_object().unwrap().clone()).await;
        assert_eq!(rejected.is_error, Some(true));
    }
    host.assert_source_free();
}

#[tokio::test]
async fn analyze_event_xml_and_xel_refuse_when_owner_engine_is_excluded_from_roster() {
    let dir = std::env::temp_dir().join(format!(
        "culprit-mcp-native-events-roster-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    let pg_only = std::sync::Arc::new(
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap(),
    );
    let ws = std::sync::Arc::new(culprit_workspace::Workspace::open_in(&dir, pg_only));
    let server = CulpritMcp::new(ws, crate::Options::default());

    let xml_args = json!({
        "xml": "<event name=\"attention\" package=\"sqlserver\" timestamp=\"2020-01-01T12:00:00Z\"/>"
    })
    .as_object()
    .unwrap()
    .clone();
    let xml_reply = server.handle("roster-test", NATIVE_EVENTS_TOOL, xml_args).await;
    assert_eq!(
        xml_reply.is_error,
        Some(true),
        "analyze_event_xml must refuse MSSQL format when MSSQL is excluded from roster: {}",
        body(&xml_reply)
    );

    // Valid base64 for b"test" (fails roster admission before decoding).
    let xel_args = json!({ "xel_base64": "dGVzdA==" }).as_object().unwrap().clone();
    let xel_reply = server.handle("roster-test", NATIVE_EVENTS_XEL_TOOL, xel_args).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        xel_reply.is_error,
        Some(true),
        "analyze_event_xel must refuse MSSQL format when MSSQL is excluded from roster: {}",
        body(&xel_reply)
    );
}
