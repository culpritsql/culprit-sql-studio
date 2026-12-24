//! JSON lines (`.jsonl`, `.ndjson`, `.log`), one statement each, for anything that already logs that way:
//! `{"sql": …, "ms": …, "at": …}` or structured logger envelopes (`fields` in Rust `tracing-subscriber`).

use super::{duration_ms, starts_like_sql};
use crate::{Entry, Format, Moment};
use serde_json::Value;

use culprit_model::profile::{QueryLogDecoder, QueryLogStatus};

pub(super) struct JsonLines {
    pub(super) decode_status: Option<QueryLogDecoder>,
}

impl Format for JsonLines {
    fn name(&self) -> &'static str {
        "JSON lines"
    }

    fn recognizes(&self, line: &str) -> bool {
        self.entry(line).is_some_and(|e| e.ms.is_finite() && e.ms >= 0.0)
    }

    fn line(&mut self, line: &str, out: &mut Vec<Entry>) {
        if let Some(e) = self.entry(line) {
            out.push(e);
        }
    }
}

/// Look up an explicit log field at the top level or under `fields` (`tracing-subscriber`).
fn lookup<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.get(key)
        .filter(|field| !field.is_null())
        .or_else(|| v.get("fields").and_then(|fields| fields.get(key)).filter(|field| !field.is_null()))
}

fn number_value(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| {
        let s = v.as_str()?;
        duration_ms(s).or_else(|| s.trim().parse::<f64>().ok())
    })
}

fn moment_from_value(v: &Value) -> Option<Moment> {
    if let Some(s) = v.as_str() {
        if let Some(at) = Moment::read(s) {
            return Some(at);
        }
        if let Ok(n) = s.trim().parse::<f64>()
            && let Some(m) = moment_from_epoch_number(n)
        {
            return Some(m);
        }
        return None;
    }
    v.as_f64().and_then(moment_from_epoch_number)
}

fn moment_from_epoch_number(n: f64) -> Option<Moment> {
    if !n.is_finite() {
        return None;
    }
    if (1_000_000_000.0..100_000_000_000.0).contains(&n) {
        Some(Moment { epoch: n, zoned: true })
    } else if (1_000_000_000_000.0..100_000_000_000_000.0).contains(&n) {
        Some(Moment { epoch: n / 1_000.0, zoned: true })
    } else if (1_000_000_000_000_000.0..100_000_000_000_000_000.0).contains(&n) {
        Some(Moment { epoch: n / 1_000_000.0, zoned: true })
    } else if n >= 1_000_000_000_000_000_000.0 {
        Some(Moment { epoch: n / 1_000_000_000.0, zoned: true })
    } else {
        None
    }
}

impl JsonLines {
    fn failure(&self, value: &Value) -> Option<&'static str> {
        let code = match value {
            Value::Null | Value::Bool(false) => return None,
            Value::Object(object) if object.is_empty() => return None,
            Value::String(value) => value.trim().to_ascii_uppercase(),
            Value::Number(number) => number.to_string(),
            _ => String::new(),
        };
        if matches!(value, Value::String(_) | Value::Number(_))
            && matches!(
                code.as_str(),
                "" | "0" | "00000" | "OK" | "STATUS_CODE_OK" | "UNSET" | "STATUS_CODE_UNSET" | "NO_ERROR"
            )
        {
            return None;
        }
        match self.decode_status.map(|decode| decode(&code)) {
            Some(QueryLogStatus::Success) => None,
            Some(QueryLogStatus::Failure(name)) => Some(name),
            Some(QueryLogStatus::Unknown) | None => Some("Logged SQL error"),
        }
    }

    fn entry(&self, line: &str) -> Option<Entry> {
        let t = line.trim();
        if !t.starts_with('{') {
            return None;
        }
        let v: Value = serde_json::from_str(t).ok()?;
        let sql = ["sql", "query", "statement"].iter().find_map(|k| lookup(&v, k)?.as_str())?.to_string();
        if !starts_like_sql(&sql) {
            return None;
        }
        let error_code = lookup(&v, "error_code")
            .and_then(|value| self.failure(value))
            .or_else(|| lookup(&v, "error").and_then(|value| self.failure(value.get("code").unwrap_or(value))));
        let timed_ms = ["ms", "duration_ms", "elapsed_ms", "time_ms", "query_time_ms", "durationMs", "elapsedMs"]
            .iter()
            .find_map(|k| number_value(lookup(&v, k)?))
            .or_else(|| {
                ["duration_us", "elapsed_us", "time_us"]
                    .iter()
                    .find_map(|k| number_value(lookup(&v, k)?).map(|us| us / 1_000.0))
            })
            .or_else(|| {
                ["duration_ns", "elapsed_ns", "durationNano"]
                    .iter()
                    .find_map(|k| number_value(lookup(&v, k)?).map(|ns| ns / 1_000_000.0))
            })
            .or_else(|| ["duration", "elapsed"].iter().find_map(|k| duration_ms(lookup(&v, k)?.as_str()?)))
            .filter(|ms| ms.is_finite() && *ms >= 0.0);
        let ms = timed_ms.or_else(|| error_code.map(|_| f64::NAN))?;
        let at = ["at", "ts", "timestamp", "time"].iter().find_map(|k| moment_from_value(lookup(&v, k)?));
        // A distributed trace can contain several requests; only an explicit request identifier groups calls by request.
        let request_id = ["request_id", "requestId", "http.request_id"]
            .iter()
            .find_map(|k| lookup(&v, k)?.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.chars().all(|c| c == '0' || c == '-'))
            .map(str::to_string);
        Some(Entry { sql, ms, at, error_code, request_id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sqlite() -> JsonLines {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
        JsonLines { decode_status: owner.spec().capabilities.query_log_status }
    }

    fn entry(line: &str) -> Option<Entry> {
        sqlite().entry(line)
    }

    #[test]
    fn native_allocation_codes_preserve_symbolic_numeric_and_extended_meaning_without_a_fake_duration() {
        for (code, expected) in [
            (serde_json::json!("SQLITE_NOMEM"), "SQLITE_NOMEM"),
            (serde_json::json!(" sqlite_nomem "), "SQLITE_NOMEM"),
            (serde_json::json!(7), "SQLITE_NOMEM"),
            (serde_json::json!("7"), "SQLITE_NOMEM"),
            (serde_json::json!("SQLITE_IOERR_NOMEM"), "SQLITE_IOERR_NOMEM"),
            (serde_json::json!(3082), "SQLITE_IOERR_NOMEM"),
            (serde_json::json!("3082"), "SQLITE_IOERR_NOMEM"),
            // A future extended result retains the documented primary result code.
            (serde_json::json!(263), "SQLITE_NOMEM"),
        ] {
            let line = serde_json::json!({
                "sql": "SELECT value FROM items WHERE id = ?",
                "error_code": code,
                "at": "2026-11-13T08:00:00Z",
            })
            .to_string();
            let entry = entry(&line).expect("a native failed operation");
            assert_eq!(entry.error_code, Some(expected));
            assert!(entry.ms.is_nan(), "an untimed allocation failure is not an instant execution");
            assert!(entry.at.is_some_and(|time| time.zoned));
        }
    }

    #[test]
    fn nested_success_does_not_turn_into_a_failure_of_the_enclosing_object() {
        for code in [serde_json::json!(0), serde_json::json!("SQLITE_OK"), serde_json::json!("STATUS_CODE_OK")] {
            let line = serde_json::json!({"sql": "SELECT 1", "ms": 1.0, "error": {"code": code}}).to_string();
            assert_eq!(entry(&line).unwrap().error_code, None);
        }
    }

    #[test]
    fn memory_prose_or_lookalike_codes_do_not_establish_native_allocation_failure() {
        for code in [
            "out of memory",
            "OOM killer",
            "memory exhausted",
            "SQLITE_NOMEM_UNKNOWN",
            "SIGKILL",
            "2147483655",
            "18446744073709551367",
        ] {
            let line = serde_json::json!({"sql": "SELECT value FROM items", "error_code": code}).to_string();
            let entry = entry(&line).expect("the unknown failure is retained");
            assert_eq!(entry.error_code, Some("Logged SQL error"));
        }
    }

    #[test]
    fn statements_and_their_keys() {
        let e = entry(r#"{"sql": "SELECT 1", "ms": 8.5, "at": "2026-10-15T12:00:00Z"}"#).unwrap();
        assert_eq!((e.sql.as_str(), e.ms), ("SELECT 1", 8.5));
        assert!(e.at.is_some_and(|m| m.zoned));
        assert!(entry(r#"{"query": "SELECT 1", "duration_ms": 2}"#).is_some());
        assert!(
            entry(r#"{"statement": "/*app='shop'*/ SELECT * FROM orders WHERE id = ?", "duration": "4.2ms", "ts": "2026-10-15T12:00:00Z"}"#)
                .is_some_and(|e| (e.ms - 4.2).abs() < 1e-9 && e.at.is_some_and(|m| m.zoned))
        );
        assert!(entry(r#"{"level": "info", "msg": "started"}"#).is_none());
        // Non-SQL search/event records that happen to use `query` or `statement` keys are rejected.
        assert!(entry(r#"{"query": "red running shoes", "duration_ms": 12.0}"#).is_none());
        assert!(entry(r#"{"query": "select red shoes", "duration_ms": 12.0}"#).is_none());
        assert!(entry(r#"{"statement": "update profile settings", "ms": 5.0}"#).is_none());
        // Recognition requires both a SQL statement and a non-negative duration.
        assert!(sqlite().recognizes(r#"{"sql": "SELECT * FROM orders", "ms": 1.2}"#));
        assert!(!sqlite().recognizes(r#"{"sql": "SELECT * FROM orders"}"#));
        assert!(!sqlite().recognizes(r#"{"sql": "INSERT INTO orders(id) VALUES (1)", "error_code": 5}"#));
    }

    #[test]
    fn a_time_is_dated_only_when_the_log_names_its_zone() {
        for (at, zoned) in
            [("2026-10-15 12:00:00 UTC", true), ("2026-10-15 14:00:00+02", true), ("2026-10-15 12:00:00", false)]
        {
            let line = serde_json::json!({"sql": "SELECT 1", "ms": 2, "ts": at}).to_string();
            let read = entry(&line).unwrap().at.unwrap();
            assert_eq!((read.epoch, read.zoned), (1_792_065_600.0, zoned), "{at}");
        }
    }

    #[test]
    fn trace_identifiers_do_not_establish_a_request_in_any_supported_envelope() {
        for line in [
            r#"{"sql":"SELECT value FROM items","ms":2,"trace_id":"shared-trace"}"#,
            r#"{"sql":"SELECT value FROM items","ms":2,"fields":{"traceId":"shared-trace"}}"#,
        ] {
            let observed = entry(line).unwrap();
            assert_eq!(observed.request_id, None, "{line}");
            assert_eq!((observed.sql.as_str(), observed.ms), ("SELECT value FROM items", 2.0));
        }
    }

    #[test]
    fn explicit_request_aliases_are_preserved_alongside_trace_identifiers() {
        for line in [
            r#"{"sql":"SELECT value FROM items","ms":2,"request_id":" req-17 ","traceId":"shared-trace"}"#,
            r#"{"sql":"SELECT value FROM items","ms":2,"trace_id":"shared-trace","fields":{"requestId":"req-17"}}"#,
            r#"{"sql":"SELECT value FROM items","ms":2,"traceId":"shared-trace","http.request_id":"req-17"}"#,
        ] {
            assert_eq!(entry(line).unwrap().request_id.as_deref(), Some("req-17"), "{line}");
        }
    }

    #[test]
    fn ordinary_structured_logger_fields_are_parsed() {
        // Rust tracing-subscriber JSON format (`fields` envelope + microseconds)
        let tracing_line = r#"{"timestamp":"2026-10-15T12:00:05Z","level":"INFO","fields":{"sql":"UPDATE orders SET status = 'shipped' WHERE id = $1","duration_us":1500,"request_id":"req-99"}}"#;
        let e = entry(tracing_line).unwrap();
        assert_eq!(e.sql, "UPDATE orders SET status = 'shipped' WHERE id = $1");
        assert!((e.ms - 1.5).abs() < 1e-6);
        assert_eq!(e.request_id.as_deref(), Some("req-99"));

        // Node.js pino / Go zerolog numeric epoch millisecond timestamps and nanosecond durations
        let pino_line = r#"{"level":30,"time":1760529600500,"sql":"DELETE FROM sessions WHERE expired_at < ?","duration_ns":850000,"requestId":"req-100"}"#;
        let e = entry(pino_line).unwrap();
        assert!((e.ms - 0.85).abs() < 1e-6);
        assert!(e.at.is_some_and(|m| m.zoned && (m.epoch - 1_760_529_600.5).abs() < 1e-3));
        assert_eq!(e.request_id.as_deref(), Some("req-100"));

        // Null error_code or SQLSTATE "00000" does not shadow a real error or trigger a false error
        let fallback_err =
            r#"{"sql":"INSERT INTO orders (id) VALUES (?)","ms":1.1,"error_code":null,"error":"SQLITE_BUSY"}"#;
        assert_eq!(entry(fallback_err).unwrap().error_code, Some("SQLITE_BUSY"));
        let sqlstate_ok = r#"{"sql":"SELECT 1","ms":0.4,"error_code":"00000"}"#;
        assert_eq!(entry(sqlstate_ok).unwrap().error_code, None);
    }

    #[test]
    fn span_only_records_are_not_recognized_or_converted_to_sql_timings() {
        for line in [
            r#"{"startTimeUnixNano":"1760529600000000000","endTimeUnixNano":"1760529600012500000","attributes":{"db.statement":"SELECT * FROM orders"}}"#,
            r#"{"duration_ms":12.5,"spanAttributes":[{"key":"db.query.text","value":{"stringValue":"SELECT * FROM orders"}}]}"#,
            r#"{"db.statement":"SELECT * FROM orders","duration_ms":12.5}"#,
            r#"{"sql":"SELECT * FROM orders","startTimeUnixNano":"1760529600000000000","endTimeUnixNano":"1760529600012500000"}"#,
            r#"{"sql":"SELECT * FROM orders","start_time":"2026-10-15T12:00:00Z","end_time":"2026-10-15T12:00:01Z"}"#,
            r#"{"sql":"SELECT * FROM orders","status":{"code":"STATUS_CODE_ERROR","message":"database is locked"}}"#,
        ] {
            assert!(!sqlite().recognizes(line), "{line}");
            let mut observed = Vec::new();
            sqlite().line(line, &mut observed);
            assert!(observed.is_empty(), "a recognized ordinary log must not admit a later span: {line}");
        }
    }

    #[test]
    fn span_attributes_do_not_supply_errors_requests_or_clocks_to_an_ordinary_timed_statement() {
        let line = r#"{"sql":"SELECT * FROM orders","ms":2,"startTimeUnixNano":"1760529600000000000","attributes":{"error":"SQLITE_BUSY","request_id":"span-request"},"status":{"code":"STATUS_CODE_ERROR","message":"database is locked"}}"#;
        let observed = entry(line).unwrap();
        assert_eq!((observed.sql.as_str(), observed.ms), ("SELECT * FROM orders", 2.0));
        assert!(observed.at.is_none() && observed.error_code.is_none() && observed.request_id.is_none());
    }
}
