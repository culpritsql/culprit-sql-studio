use super::super::tests::{granted_policy, redacted_policy};
use super::*;
use crate::{
    read_sources::resources::SCHEDULERS,
    resources::{
        instance::report::{
            InstanceResourceField, InstanceResourceGroup, ProcessCpuPopulationReport, ProcessCpuReport, SchedulerEntry,
            SchedulerField, SchedulerFieldAvailability, SchedulerReport, SchedulerUnqualifiedValue,
        },
        processor::MSSQL_CPU_POOLS_SOURCE,
    },
};
use culprit_model::{
    CaptureIdentity, MeasurementScope, SourceState, StateSourceCoverage,
    i18n::ReportText,
    native_counters::{CounterNature, CounterUnit},
    t,
    time::ResetMarker,
};
use culprit_protocol::{DiagnosticCaptureRef, ObservationReadContext};

fn report() -> InstanceResourceReport {
    let field = SchedulerField {
        native_name: "work_queue_count".into(),
        label: "native field".into(),
        value: Some("9007199254740993".into()),
        unqualified: None,
        availability: SchedulerFieldAvailability::Observed,
        explanation: None,
        unit: Some(CounterUnit::Count),
        nature: Some(CounterNature::Gauge),
        reset: Some(ResetMarker::Unknown),
    };
    InstanceResourceReport {
        numa_nodes: None,
        process_cpu: None,
        process_cpu_originals: None,
        process_cpu_interval: None,
        context: None,
        native_source: None,
        source_state: SourceState::Unavailable,
        read_complete: None,
        observed_at: None,
        native_populations_complete: None,
        title: ReportText::display_only("resource title"),
        summary: "resource summary".into(),
        limitations: vec![],
        groups: vec![],
        schedulers: Some(Box::new(SchedulerReport {
            scope: MeasurementScope::Server,
            population: "population".into(),
            context: Some(ObservationReadContext::Collector {
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
            }),
            native_source: Some(StateSourceCoverage::observed(SCHEDULERS.id.into(), 9, false)),
            source_state: SourceState::Partial,
            source_reason: None,
            read_complete: Some(false),
            native_rows: Some(9),
            observed_rows: 7,
            presented_rows: 7,
            entries_limited: false,
            title: "scheduler title".into(),
            summary: "scheduler summary".into(),
            limitations: vec!["qualification".into()],
            entries: (0..7)
                .map(|id| SchedulerEntry {
                    observation_key: id.to_string(),
                    scheduler_id: id.to_string(),
                    title: format!("scheduler {id}"),
                    fields: vec![field.clone()],
                })
                .collect(),
        })),
    }
}

#[test]
fn an_answer_keeps_whole_numbers_and_says_why_a_value_is_missing() {
    let mut report = report();
    let fields = &mut report.schedulers.as_mut().unwrap().entries[0].fields;
    fields.push(SchedulerField {
        native_name: "failed_to_create_worker".into(),
        label: "native flag".into(),
        value: None,
        unqualified: None,
        availability: SchedulerFieldAvailability::NativeNull,
        explanation: None,
        unit: None,
        nature: None,
        reset: None,
    });
    fields.push(SchedulerField {
        native_name: "ideal_workers_limit".into(),
        label: "native limit".into(),
        value: None,
        unqualified: None,
        availability: SchedulerFieldAvailability::ColumnUnavailable,
        explanation: None,
        unit: Some(CounterUnit::Count),
        nature: Some(CounterNature::Gauge),
        reset: Some(ResetMarker::Unknown),
    });
    let value = shown(&report, granted_policy());
    let schedulers = &value["schedulers"];
    assert_eq!(schedulers["scope"], "server");
    assert_eq!(schedulers["source_state"], "partial");
    assert_eq!(schedulers["native_rows"], 9);
    assert_eq!(schedulers["observed_rows"], 7);
    assert_eq!(schedulers["entries_presented"], 5);
    assert_eq!(schedulers["entries_omitted"], 2);
    assert_eq!(schedulers["entries"][0]["fields"][0]["value"], "9007199254740993");
    assert_eq!(schedulers["entries"][0]["fields"][0]["nature"], "gauge");
    assert_eq!(schedulers["entries"][0]["fields"][0]["reset"]["kind"], "unknown");
    assert_eq!(schedulers["entries"][0]["fields"][1]["availability"], "native-null");
    assert_eq!(schedulers["entries"][0]["fields"][2]["availability"], "column-unavailable");
    assert!(schedulers["entries"][0]["fields"][1]["value"].is_null());
    assert_eq!(schedulers["original_read_bounds"]["until"], "2020-01-01T00:00:01Z");
    assert!(schedulers.get("context").is_none());
}

#[test]
fn an_answer_cuts_long_texts_and_long_lists_each_on_its_own() {
    let mut report = report();
    let schedulers = report.schedulers.as_mut().unwrap();
    schedulers.title = "é".repeat(4096);
    let entry = &mut schedulers.entries[0];
    let mut field = entry.fields[0].clone();
    field.value = Some("x".repeat(4096));
    field.label = "y".repeat(4096);
    entry.fields = vec![field; 100];
    let value = shown(&report, granted_policy());
    let schedulers = &value["schedulers"];
    assert_eq!(schedulers["title"].as_str().unwrap().chars().count(), 512);
    let entry = &schedulers["entries"][0];
    assert_eq!(entry["fields_presented"], 29);
    assert_eq!(entry["fields_omitted"], 71);
    assert_eq!(entry["fields"][0]["value"].as_str().unwrap().chars().count(), 512);
    assert_eq!(entry["fields"][0]["label"].as_str().unwrap().chars().count(), 512);
}

#[test]
fn a_counter_that_needs_a_trace_flag_is_shown_but_not_as_a_measurement() {
    let mut report = report();
    let mut field = report.schedulers.as_ref().unwrap().entries[0].fields[0].clone();
    field.native_name = "spinlock_wait_count".into();
    field.value = None;
    field.availability = SchedulerFieldAvailability::InstrumentationUnqualified;
    field.unqualified = Some(SchedulerUnqualifiedValue { native_value: "0".into(), required_global_trace_flag: 8134 });
    report.schedulers.as_mut().unwrap().entries[0].fields.push(field);
    let value = shown(&report, granted_policy());
    let field = &value["schedulers"]["entries"][0]["fields"][1];
    assert!(field["value"].is_null());
    assert_eq!(field["availability"], "instrumentation-unqualified");
    assert_eq!(field["unqualified"]["native_value"], "0");
    assert_eq!(field["unqualified"]["required_global_trace_flag"], 8134);
}

#[test]
fn a_saved_read_of_the_processors_shows_its_first_pools_and_no_secret_of_the_archive() {
    let mut report = report();
    let fields = vec![InstanceResourceField {
        key: "total_cpu_usage_ms".into(),
        label: "native CPU milliseconds".into(),
        value: Some("9007199254740993".into()),
    }];
    let population = ProcessCpuPopulationReport {
        native_source: StateSourceCoverage::collected(MSSQL_CPU_POOLS_SOURCE.into(), 7),
        source_state: SourceState::Collected,
        read_complete: true,
        observed_at: Some("2020-01-01T00:00:00Z".into()),
        native_rows: 7,
        observed_rows: 7,
        title: "native pools".into(),
        summary: "original point".into(),
        limitations: vec!["no query ownership".into()],
        entries: (0..7)
            .map(|id| InstanceResourceGroup {
                key: id.to_string(),
                title: format!("pool {id}"),
                fields: fields.clone(),
            })
            .collect(),
    };
    let cpu = ProcessCpuReport {
        capture: Some(DiagnosticCaptureRef {
            capture: CaptureIdentity { observation_id: "original".into(), revision: None },
            manifest_sha256: "private-manifest".into(),
            source_scope_id: "private-scope".into(),
        }),
        populations: vec![population],
        context: None,
        native_source: None,
        source_state: SourceState::Partial,
        read_complete: Some(false),
        observed_at: None,
        title: "CPU".into(),
        summary: "kept original".into(),
        limitations: vec![],
        fields,
    };
    report.process_cpu_originals = Some(vec![cpu; 7]);
    let value = shown(&report, granted_policy());
    let originals = value["process_cpu_originals"].as_array().unwrap();
    assert_eq!(originals.len(), 5);
    assert_eq!(value["process_cpu_originals_available"], 7);
    assert_eq!(originals[0]["populations"][0]["entries"].as_array().unwrap().len(), 5);
    assert_eq!(originals[0]["populations"][0]["native_rows"], 7);
    assert_eq!(originals[0]["fields"][0]["value"], "9007199254740993");
    let text = value.to_string();
    assert!(!text.contains("private-manifest") && !text.contains("private-scope"));
}

#[test]
fn a_reader_without_the_grant_gets_ids_and_numbers_but_no_text_of_the_server() {
    let mut report = report();
    let schedulers = report.schedulers.as_mut().unwrap();
    schedulers.source_reason = Some(ReportText::display_only("CANARY_SCHED_REASON"));
    schedulers.entries[0].observation_key = "canary-sched-obs-key".into();
    schedulers.entries[0].fields[0].explanation = Some(ReportText::display_only("CANARY_FIELD_EXPLANATION"));
    schedulers.entries[1].fields[0].explanation = Some(message!("view.schedulers.counter.queued_io").into());
    let value = shown(&report, redacted_policy());
    let schedulers = &value["schedulers"];
    assert!(schedulers["source_reason"].is_null());
    assert_eq!(schedulers["entries"][0]["fields"][0]["value"], "9007199254740993");
    assert!(schedulers["entries"][0]["fields"][0]["explanation"].is_null());
    assert_eq!(schedulers["entries"][1]["fields"][0]["explanation"], t!("view.schedulers.counter.queued_io"));
    let encoded = value.to_string();
    assert!(encoded.contains("canary-sched-obs-key"));
    for secret in ["CANARY_SCHED_REASON", "CANARY_FIELD_EXPLANATION"] {
        assert!(!encoded.contains(secret), "redacted instance_resources leaked `{secret}`");
    }
}
