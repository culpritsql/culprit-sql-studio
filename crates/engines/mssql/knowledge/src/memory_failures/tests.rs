//! How the server's reports of failed memory requests are kept.
use crate::memory_failures::{
    MAX_MEMORY_FAILURE_JSON_UTF16, MemoryFailureJsonDocument, MemoryFailureJsonQualification,
    MssqlOutOfMemoryObservation,
};
use crate::memory_failures::{MemoryFailureSnapshot, explain};
use crate::test_support::memory_failures::observation;
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceId, SourceOutcome, SourceState};
use culprit_protocol::{
    DiagnosticInputIneligibility, DiagnosticInputQualification, reports::retained_failure_report::RetainedFailureReport,
};
use serde_json::json;

#[test]
fn signed_native_measurements_nulls_and_unknown_json_members_roundtrip_exactly() {
    let native = observation();
    assert!(native.is_valid());
    let restored: MssqlOutOfMemoryObservation = serde_json::from_value(serde_json::to_value(&native).unwrap()).unwrap();
    assert_eq!(restored, native);
    assert_eq!(restored.available_physical_memory_mb, -1);
    assert_eq!(restored.allocation_potential_memory_mb, i32::MIN);
    assert_eq!(restored.process_memory_usage_mb, i32::MAX);
    assert_eq!(restored.initial_job_object_memory_limit_mb, None);
    assert_eq!(restored.current_job_object_memory_limit_mb, Some(-1));
    assert_eq!(restored.possible_non_sos_leaked_memory_mb, Some(0));
    assert!(restored.top_memory_clerks.unwrap().raw.contains("future_member"));
}

#[test]
fn sql_null_json_null_and_empty_native_document_are_distinct() {
    let null = MemoryFailureJsonDocument::from_raw("null").unwrap();
    let empty = MemoryFailureJsonDocument::from_raw("").unwrap();
    assert_eq!(null.qualification, MemoryFailureJsonQualification::Parsed);
    assert_eq!(empty.qualification, MemoryFailureJsonQualification::Unparsed);
    assert_ne!(
        serde_json::to_value(Some(null)).unwrap(),
        serde_json::to_value(None::<MemoryFailureJsonDocument>).unwrap()
    );
    assert_ne!(serde_json::to_value(Some(empty)).unwrap(), json!(null));
}

#[test]
fn native_document_bounds_use_utf16_units_and_never_truncate() {
    for raw in [format!("\"{}\"", "界".repeat(3998)), format!("\"{}\"", "😀".repeat(1999))] {
        assert_eq!(raw.encode_utf16().count(), MAX_MEMORY_FAILURE_JSON_UTF16);
        let document = MemoryFailureJsonDocument::from_raw(raw.clone()).unwrap();
        assert!(document.is_valid());
        assert_eq!(document.raw, raw);
        assert_eq!(document.qualification, MemoryFailureJsonQualification::Parsed);
    }
    for raw in ["a".repeat(4001), "😀".repeat(2001), "界".repeat(4001)] {
        assert!(MemoryFailureJsonDocument::from_raw(raw.clone()).is_err());
        assert!(!MemoryFailureJsonDocument { raw, qualification: MemoryFailureJsonQualification::Unparsed }.is_valid());
    }
}

#[test]
fn document_qualification_cannot_be_forged_or_skip_trailing_input() {
    for (raw, qualification) in [
        ("{broken", MemoryFailureJsonQualification::Parsed),
        ("{}", MemoryFailureJsonQualification::Unparsed),
        ("{} []", MemoryFailureJsonQualification::Parsed),
    ] {
        assert!(!MemoryFailureJsonDocument { raw: raw.into(), qualification }.is_valid());
    }
}

#[test]
fn native_codes_preserve_unknown_values_and_enforce_sql_widths() {
    let mut native = observation();
    native.oom_cause = u8::MAX;
    native.oom_factor = u8::MAX;
    native.oom_cause_desc = "😀".repeat(15);
    assert!(native.is_valid());
    native.oom_cause_desc.push('x');
    assert!(!native.is_valid());
    for (field, value) in [
        ("oom_cause", json!(-1)),
        ("oom_factor", json!(256)),
        ("process_memory_usage_mb", json!(i64::from(i32::MAX) + 1)),
        ("available_physical_memory_mb", json!(i64::from(i32::MIN) - 1)),
    ] {
        let mut row = serde_json::to_value(observation()).unwrap();
        row[field] = value;
        assert!(serde_json::from_value::<MssqlOutOfMemoryObservation>(row).is_err(), "{field}");
    }
}

fn report(
    kind: SharedResourceKind,
    observations: Vec<MssqlOutOfMemoryObservation>,
    input: DiagnosticInputQualification<()>,
) -> RetainedFailureReport<()> {
    report_of(kind, observations, input, None)
}

fn report_of(
    kind: SharedResourceKind,
    observations: Vec<MssqlOutOfMemoryObservation>,
    input: DiagnosticInputQualification<()>,
    state: Option<SourceState>,
) -> RetainedFailureReport<()> {
    let resource = SharedResourceIdentity {
        engine: crate::ID,
        kind,
        namespace: NativeIdentity::new("fixture-server"),
        native: NativeIdentity::new("fixture-pool"),
    };
    let at = |second: u32| format!("2026-11-13T12:00:0{second}Z");
    let snapshot =
        MemoryFailureSnapshot::from_observations("memory-failures".into(), at(0), at(1), resource, observations);
    let snapshot = snapshot.unwrap();
    let source =
        state.map(|state| SourceOutcome { source: SourceId::parse(&snapshot.source).unwrap(), state, reason: None });
    explain(&snapshot, source.as_ref(), input).unwrap()
}

const QUALIFIED: DiagnosticInputQualification<()> = DiagnosticInputQualification::Qualified { source: () };

#[test]
fn a_memory_event_of_a_pool_names_the_pool_and_blames_no_database() {
    let pool = report(SharedResourceKind::Pool, vec![observation()], QUALIFIED);
    let explanation = pool.entries[0].explanation.to_string();
    assert!(
        explanation.contains(
            "It happened in the elastic pool fixture-pool. SQL Server names neither the database nor the statement."
        ),
        "{explanation}"
    );
    let next_step = pool.entries[0].investigation.to_string();
    for expected in ["RESOURCE_SEMAPHORE", "sys.dm_exec_query_memory_grants", "##MS_ServerStateReader##"] {
        assert!(next_step.contains(expected), "{next_step}");
    }
    let server = report(SharedResourceKind::Instance, vec![observation()], QUALIFIED);
    assert!(!server.entries[0].explanation.to_string().contains("elastic pool"));
    assert!(!server.entries[0].investigation.to_string().contains("RESOURCE_SEMAPHORE"));
}

#[test]
fn the_newest_memory_event_comes_first_and_keeps_its_place_in_the_read() {
    let times =
        ["2026-11-13T10:00:00", "2026-11-13T10:00:00.003", "2026-11-12T23:59:59.997", "2026-11-13T10:00:00.003"];
    let failures = times.into_iter().zip(0..).map(|(time, position)| MssqlOutOfMemoryObservation {
        position,
        event_time_without_offset: time.into(),
        ..observation()
    });
    let report = report(SharedResourceKind::Instance, failures.collect(), QUALIFIED);
    assert_eq!(report.entries.iter().map(|entry| entry.position).collect::<Vec<_>>(), [1, 3, 0, 2]);
}

#[test]
fn a_memory_event_says_when_it_happened_and_only_the_sizes_that_sql_server_gave() {
    let words = |used: i32, target: i32| {
        let mut native = observation();
        (native.process_memory_usage_mb, native.committed_memory_target_mb) = (used, target);
        report(SharedResourceKind::Instance, vec![native], QUALIFIED).entries[0].explanation.to_string()
    };
    let known = words(4100, 4000);
    assert!(
        known.ends_with(
            "SQL Server recorded it at 2026-11-13T10:00:00.003 by its own clock and calls it native reported cause, \
             native diagnostic factor. Its process used 4100 MB then, and its target was 4000 MB."
        ),
        "{known}"
    );
    let mut saved = report(SharedResourceKind::Pool, vec![observation()], QUALIFIED).entries.remove(0).explanation;
    let shown = saved.to_string();
    let mut message = saved.message();
    culprit_model::redact::redact_message_values(&mut message, &|_| "hidden".into());
    saved = message.into();
    assert_eq!(saved, shown, "a saved incident keeps the time, SQL Server's names and the pool");
    for (used, target) in [(0, 4000), (4100, 0), (-1, 4000)] {
        let unknown = words(used, target);
        assert!(unknown.ends_with("native diagnostic factor."), "{unknown}");
    }
}

#[test]
fn a_pool_whose_start_is_hidden_says_why_no_incident_opens_and_which_right_is_missing() {
    let hidden =
        DiagnosticInputQualification::Ineligible { reason: DiagnosticInputIneligibility::NativeEpochUnavailable };
    let foreign =
        DiagnosticInputQualification::Ineligible { reason: DiagnosticInputIneligibility::OriginalSourceUnavailable };
    for (kind, input, said) in [
        (SharedResourceKind::Pool, hidden, true),
        (SharedResourceKind::Pool, QUALIFIED, false),
        (SharedResourceKind::Pool, foreign, false),
        (SharedResourceKind::Instance, hidden, false),
    ] {
        let limits = report(kind, vec![observation()], input).limitations;
        let named = limits.iter().map(ToString::to_string).any(|limit| {
            limit.contains("when the process of this pool started") && limit.contains("##MS_ServerStateReader##")
        });
        assert_eq!(named, said, "{kind:?} {input:?}");
    }
}

#[test]
fn an_empty_view_never_reads_as_enough_memory() {
    let recorded =
        "SQL Server recorded no such event here. It doesn't record every one, so memory can still have run out.";
    let unread = "No retained rows were read. This does not establish that no memory failures occurred.";
    for (state, words) in [
        (Some(SourceState::Empty), recorded),
        (Some(SourceState::Partial), unread),
        (Some(SourceState::Unavailable), unread),
        (None, unread),
    ] {
        let empty = report_of(SharedResourceKind::Instance, Vec::new(), QUALIFIED, state);
        assert!(empty.entries.is_empty());
        assert_eq!(empty.summary.to_string(), words, "{state:?}");
    }
}
