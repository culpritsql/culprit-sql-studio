use super::*;
use crate::value::Val;
use crate::{query_store::payload::Payload, value::Rec};
use culprit_model::plan::PayloadUnavailable;

#[test]
fn native_payload_projection_delimits_reserved_and_embedded_delimiter_aliases() {
    let selected = columns("qp.query_plan", "plan_bytes", "plan", "@P3");
    assert!(selected.contains("CAST(DATALENGTH(qp.query_plan) AS bigint) AS [plan_bytes]"));
    assert!(selected.contains("WHEN DATALENGTH(qp.query_plan)<=@P3 THEN qp.query_plan END AS [plan]"));
    let escaped = columns("payload.body", "bytes]count", "select]body", "@P2");
    assert!(escaped.contains("AS [bytes]]count]"));
    assert!(escaped.contains("END AS [select]]body]"));
}

#[test]
fn delimited_projection_keeps_original_decoder_keys_and_native_utf16_length_limits() {
    let text = "A🧪";
    let native_bytes = text.encode_utf16().count() * 2;
    assert_ne!(native_bytes, text.len());
    let row = Rec::of(&[
        ("plan_bytes", Val::Int(native_bytes as i64)),
        ("plan", Val::Text(text.into())),
        ("encrypted", Val::Int(0)),
    ]);
    let (body, bytes) = read(&row, "plan_bytes", "plan", native_bytes).unwrap();
    assert_eq!(body.text(), Some(text));
    assert_eq!(bytes, Some(native_bytes));
    let oversized =
        Rec::of(&[("plan_bytes", Val::Int(native_bytes as i64)), ("plan", Val::Null), ("encrypted", Val::Int(0))]);
    let (body, bytes) = read(&oversized, "plan_bytes", "plan", native_bytes - 1).unwrap();
    assert!(matches!(body, Payload::Unavailable(PayloadUnavailable::Oversized)));
    assert_eq!(bytes, Some(native_bytes));
}

#[test]
fn cached_payload_with_unknown_encryption_is_unavailable_with_or_without_a_body() {
    for plan in [Val::Null, Val::Text("x".into())] {
        let row = Rec::of(&[("plan_bytes", Val::Int(2)), ("plan", plan), ("encrypted", Val::Null)]);
        let (body, bytes) = read(&row, "plan_bytes", "plan", 2).unwrap();
        assert!(matches!(body, Payload::Unavailable(PayloadUnavailable::SourceUnavailable)));
        assert_eq!(bytes, Some(2));
    }
}
