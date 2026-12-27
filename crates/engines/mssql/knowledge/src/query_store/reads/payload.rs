//! Raw native payloads are private and never serialized. Consumers explicitly choose display or redacted export.
use crate::row::{NativeRow, invalid_data, optional_boolean};
use culprit_model::Result;
use culprit_model::plan::PayloadUnavailable;
use std::borrow::Cow;

/// An unavailable body is a valid observation. A malformed native row fails the read itself.
pub(super) type PayloadText<'row> = std::result::Result<Cow<'row, str>, PayloadUnavailable>;

const ENCRYPTION: (&str, PayloadUnavailable) = ("encrypted", PayloadUnavailable::Encrypted);
const QUERY_STORE_PROTECTION: &[(&str, PayloadUnavailable)] =
    &[ENCRYPTION, ("restricted", PayloadUnavailable::Restricted)];
#[derive(Clone)]
pub enum Payload {
    Text(String),
    Unavailable(PayloadUnavailable),
}
impl Payload {
    pub fn read(row: &NativeRow, bytes: Option<usize>, limit: usize) -> Result<Self> {
        Self::read_text(row, bytes, limit).map(Self::owned)
    }

    pub(super) fn read_text(row: &NativeRow, bytes: Option<usize>, limit: usize) -> Result<PayloadText<'_>> {
        for field in ["payload", "source_bytes", "encrypted", "restricted"] {
            if row.columns().filter(|(name, _)| *name == field).nth(1).is_some() {
                return Err(invalid_data());
            }
        }
        Self::read_column(row, "payload", bytes, limit, Self::query_store_protection(row)?)
    }
    pub(super) fn query_store_protection(row: &NativeRow) -> Result<Option<PayloadUnavailable>> {
        Self::protection_problem(row, QUERY_STORE_PROTECTION)
    }
    pub fn read_cached(row: &NativeRow, column: &str, bytes: Option<usize>, limit: usize) -> Result<Self> {
        Self::read_column(row, column, bytes, limit, Self::cached_protection_problem(row)?).map(Self::owned)
    }
    pub fn cached_protection_problem(row: &NativeRow) -> Result<Option<PayloadUnavailable>> {
        Self::protection_problem(row, &[ENCRYPTION])
    }
    fn protection_problem(
        row: &NativeRow,
        protection: &[(&str, PayloadUnavailable)],
    ) -> Result<Option<PayloadUnavailable>> {
        let mut unknown = false;
        for &(flag, reason) in protection {
            match optional_boolean(row, flag)? {
                Some(true) => return Ok(Some(reason)),
                Some(false) => {}
                None => unknown = true,
            }
        }
        Ok(unknown.then_some(PayloadUnavailable::SourceUnavailable))
    }
    fn read_column<'row>(
        row: &'row NativeRow,
        column: &str,
        bytes: Option<usize>,
        limit: usize,
        protection_problem: Option<PayloadUnavailable>,
    ) -> Result<PayloadText<'row>> {
        if let Some(reason) = protection_problem {
            return Ok(Err(reason));
        }
        if bytes.is_some_and(|bytes| bytes > limit) {
            return Ok(Err(PayloadUnavailable::Oversized));
        }
        let Some(raw) = row.text_view(column).filter(|value| !value.is_empty()) else {
            return Ok(Err(PayloadUnavailable::Missing));
        };
        if bytes != Some(raw.encode_utf16().count() * 2) {
            return Err(invalid_data());
        }
        Ok(Ok(raw))
    }

    fn owned(text: PayloadText<'_>) -> Self {
        match text {
            Ok(raw) => Self::Text(raw.into_owned()),
            Err(reason) => Self::Unavailable(reason),
        }
    }
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Unavailable(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::{NativeRow as Rec, Val};
    use culprit_model::plan::DefinitionPayload;
    #[test]
    fn bounded_plan_text_preserves_unicode_and_exact_redacted_evidence() {
        for (padding, expected_sha256) in [
            (1, "07654b4ffac86d12efd35ba441ab47540d7d1de1f6797743e82424c0b95949b7"),
            (32 * 1024, "3435b3a0a4140d5a7f3c2d7fceb8f1573f85647988769b6cd3ba20bc3d7e4bd6"),
        ] {
            let xml = format!(
                r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT 'statement-sample🦀'"><QueryPlan><ParameterList><ColumnReference Column="@p" ParameterCompiledValue="'compiled-sample🦀'"/></ParameterList></QueryPlan></StmtSimple></Statements></Batch></BatchSequence>{}</ShowPlanXML>"#,
                " ".repeat(padding)
            );
            let n = xml.encode_utf16().count() * 2;
            let row = Rec::of(&[
                ("payload", Val::Text(xml.clone())),
                ("source_bytes", Val::Int(n as i64)),
                ("encrypted", Val::Bool(false)),
                ("restricted", Val::Bool(false)),
            ]);
            assert!(Payload::read(&row, Some(n - 1), n).is_err());
            let Some(Val::Text(stored)) = row.get("payload") else { panic!("native XML") };
            let Ok(Cow::Borrowed(plan)) = Payload::read_text(&row, Some(n), n).unwrap() else { panic!("borrowed XML") };
            assert!(std::ptr::eq(plan, stored.as_str()));
            assert_eq!(Payload::read(&row, Some(n), n).unwrap().text(), Some(plan));
            let archived = crate::request_work::original::redact_showplan_payload_in(
                plan,
                culprit_mssql_portable::PROFILE.grammar(),
            );
            // The historical Showplan redactor masks the two SQL strings and copies the
            // surrounding markup and spaces verbatim. The digests are of those expected UTF-8 bytes.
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
    fn query_store_keeps_the_native_text_and_still_converts_non_text_values() {
        let read =
            |value| Rec::new([("payload", value), ("encrypted", Val::Bool(false)), ("restricted", Val::Bool(false))]);
        let row = read(Val::Text("SELECT '🦀'".into()));
        let Some(Val::Text(original)) = row.get("payload") else { panic!("native SQL") };
        let n = original.encode_utf16().count() * 2;
        let Ok(Cow::Borrowed(text)) = Payload::read_text(&row, Some(n), n).unwrap() else { panic!("borrowed SQL") };
        assert!(std::ptr::eq(text, original.as_str()));
        let numeric = read(Val::Int(123));
        assert_eq!(Payload::read_text(&numeric, Some(6), 6).unwrap().as_deref(), Ok("123"));
        assert_eq!(Payload::read_cached(&numeric, "payload", Some(6), 6).unwrap().text(), Some("123"));
    }

    #[test]
    fn query_store_protection_preserves_null_withholding_and_accepts_explicit_zeroes() {
        use crate::row::replace;
        let clear = Rec::of(&[
            ("source_bytes", Val::Int(2)),
            ("payload", Val::Text("x".into())),
            ("encrypted", Val::Int(0)),
            ("restricted", Val::Int(0)),
        ]);
        assert_eq!(Payload::read(&clear, Some(2), 2).unwrap().text(), Some("x"));
        for flag in ["encrypted", "restricted"] {
            let withheld = replace(&clear, &[(flag, Val::Null), ("payload", Val::Null)]);
            assert!(matches!(
                Payload::read(&withheld, Some(2), 2).unwrap(),
                Payload::Unavailable(PayloadUnavailable::SourceUnavailable)
            ));
            let unknown_body = replace(&clear, &[(flag, Val::Null)]);
            assert!(matches!(
                Payload::read(&unknown_body, Some(2), 2).unwrap(),
                Payload::Unavailable(PayloadUnavailable::SourceUnavailable)
            ));
        }
    }

    #[test]
    fn withheld_payloads_preserve_the_existing_reasons() {
        use PayloadUnavailable::*;
        for (encrypted, restricted, size, limit, expected) in [
            (true, false, 10, 10, Encrypted),
            (false, true, 10, 10, Restricted),
            (false, false, 20, 10, Oversized),
            (false, false, 0, 10, Missing),
        ] {
            let row = Rec::of(&[
                ("payload", Val::Null),
                ("source_bytes", Val::Int(size as i64)),
                ("encrypted", Val::Bool(encrypted)),
                ("restricted", Val::Bool(restricted)),
            ]);
            assert!(
                matches!(Payload::read(&row,Some(size),limit).unwrap(),Payload::Unavailable(reason) if reason==expected)
            );
        }
    }

    #[test]
    fn ambiguous_protection_or_payload_cannot_publish_text() {
        for name in ["payload", "encrypted", "Restricted", "source_bytes"] {
            let row = Rec::of(&[
                ("payload", Val::Text("a".into())),
                ("source_bytes", Val::Int(2)),
                ("encrypted", Val::Bool(false)),
                ("restricted", Val::Bool(false)),
                (name, Val::Null),
            ]);
            assert!(Payload::read(&row, Some(2), 2).is_err());
        }
    }
}
