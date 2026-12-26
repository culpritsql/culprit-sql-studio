//! Job records explain native scheduler state without assigning a worker, SQL execution or incident cause.
use culprit_model::{Metric, coverage::SourceOutcome, i18n::ReportText};
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use ts_rs::TS;
mod executions;
pub use executions::{
    EngineRunDiagnostics, EngineRunTime, JobExecution, JobExecutionDiagnostics, JobExecutionEvent,
    JobExecutionIdentity, JobExecutionProjection, JobExecutionReference, JobExecutionTime,
};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum JobEntryKind {
    State,
    RetainedRun,
    RetainedStep,
    AgentContext,
    ContinuousAggregate,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct JobEntry {
    pub kind: JobEntryKind,
    pub row: culprit_model::JobEntryRow,
}

impl JobEntry {
    pub(crate) fn from_observation(
        observation: &crate::Observation,
        kind: JobEntryKind,
        job_id: Option<String>,
        entry: culprit_model::SectionEntry,
        metrics: Vec<Metric>,
    ) -> culprit_model::Result<Self> {
        Ok(Self {
            kind,
            row: culprit_model::JobEntryRow::from_observation(
                observation.source.as_str(),
                &observation.key,
                job_id,
                entry,
                metrics,
            )?,
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct JobsReport {
    pub context: NativeReadContext,
    pub sources: Vec<SourceOutcome>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub entries_limited: bool,
    pub title: ReportText,
    pub summary: ReportText,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<JobEntry>,
    pub executions: JobExecutionProjection,
}

#[cfg(test)]
mod job_execution_tests {
    use culprit_model::events::{around_then, link};

    use crate::ChangeEvent;
    use crate::{JobExecutionEvent, JobExecutionIdentity, JobExecutionReference};
    use culprit_model::changes::{ChangeStatus, QueryChange};
    use culprit_model::events::{EventKind, EventSource, EventTable};
    use culprit_model::plan::digest;
    use culprit_model::t;
    use culprit_model::{JobExecutionStatus, reports::jobs::JobAcquisitionReference};
    use culprit_model::{LocalizedText, events::in_range};
    fn event(status: JobExecutionStatus, observed_until: &str) -> ChangeEvent {
        let reference = JobExecutionReference {
            acquisition: JobAcquisitionReference {
                target_id: digest(b"target"),
                member_id: Some(digest(b"member")),
                process_generation: Some(digest(b"process")),
                namespace: digest(b"view"),
                observed_from: "2026-10-11T14:00:00Z".into(),
                observed_until: observed_until.into(),
            },
            source: "timescale-job-runs".into(),
            observation_key: digest(b"original row"),
            native: JobExecutionIdentity::Postgres(
                culprit_postgres_knowledge::timescale::jobs::recorded::TimescaleRunIdentity::History(
                    culprit_postgres_knowledge::timescale::jobs::recorded::TimescaleHistoryIdentity {
                        job_id: "1001".into(),
                        run_id: "123".into(),
                        started_at: "2026-10-11T12:00:00Z".into(),
                    },
                ),
            ),
        };
        let mut event = ChangeEvent::new(
            EventKind::JobExecution,
            EventSource::Database,
            &reference.key().unwrap(),
            "2026-10-11T12:00:00Z",
            "retained job record",
        );
        event.until = Some("2026-10-11T12:01:00Z".into());
        event.job_execution = Some(JobExecutionEvent { reference, status });
        assert!(event.job_execution_is_valid());
        event
    }
    #[test]
    fn the_original_job_clock_survives_an_equivalent_offset_but_no_change_of_instant_or_precision() {
        let mut event = event(JobExecutionStatus::Succeeded, "2026-10-11T14:00:01Z");
        let key = event.job_execution.as_ref().unwrap().reference.key().unwrap();
        event.id = format!("job-execution:{key}:2026-10-11T12:00:00.000000000Z");
        event.at = "2026-10-11T14:00:00+02:00".into();
        assert!(event.job_execution_is_valid());
        event.at = "2026-10-11T14:00:00.000000001+02:00".into();
        assert!(!event.job_execution_is_valid());
        event.at = "2026-10-11T14:00:00.0000000001+02:00".into();
        assert!(!event.job_execution_is_valid());
    }

    #[test]
    fn native_run_tags_and_reference_bytes_survive_the_owner_binding() {
        let reference = event(JobExecutionStatus::Succeeded, "2026-10-11T14:00:01Z").job_execution.unwrap().reference;
        let original =
            r#"{"kind":"timescale-history","job_id":"1001","run_id":"123","started_at":"2026-10-11T12:00:00Z"}"#;
        let decoded: JobExecutionIdentity = serde_json::from_str(original).unwrap();
        assert_eq!(decoded, reference.native);
        assert_eq!(serde_json::to_string(&decoded).unwrap(), original);
        let mut value = serde_json::to_value(&decoded).unwrap();
        value["position"] = serde_json::json!(42);
        assert!(serde_json::from_value::<JobExecutionIdentity>(value).is_err());
    }

    /// The engines' parts have no tag of their own here, so only their types can refuse a field. Whoever reads the archive
    /// sees the same as for any other damaged row: serde's own words, which can quote the row, never leave the reader.
    #[test]
    fn a_damaged_run_of_every_engine_is_refused_where_it_is_stored() {
        use crate::{JobExecutionDiagnostics, JobExecutionTime};
        use culprit_protocol::{EXPORT_FORMAT_VERSION, ExportedRecord, REPRESENTATION_VERSION};
        use serde_json::{Value, from_value, json, to_value};

        fn stored<T: serde::de::DeserializeOwned + serde::Serialize>(saved: &Value) -> bool {
            from_value::<T>(saved.clone()).is_ok_and(|read| to_value(read).unwrap() == *saved)
        }
        type Reads = fn(&Value) -> bool;
        let (run, clock, said): (Reads, Reads, Reads) =
            (stored::<JobExecutionIdentity>, stored::<JobExecutionTime>, stored::<JobExecutionDiagnostics>);
        let at = "2026-10-11T12:00:00Z";
        let runs = [
            json!({ "kind": "mssql-agent-history", "job_id": "a", "history_id": "1", "step_id": "1",
                "run_date": "20261011", "run_time": "120000" }),
            json!({ "kind": "mssql-agent-active", "job_id": "a", "agent_session_id": "7",
                "started_without_offset": "2026-10-11T12:00:00.000" }),
            json!({ "kind": "timescale-history", "job_id": "1001", "run_id": "123", "started_at": at }),
            json!({ "kind": "timescale-error", "job_id": "1001", "position": 1, "started_at": at }),
            json!({ "kind": "mysql-last-start", "schema": "shop", "name": "purge", "created_without_offset": null,
                "altered_without_offset": null, "started_without_offset": "2026-10-11 12:00:00" }),
        ];
        let clocks = [
            json!({ "kind": "utc", "started_at": at, "reported_until": null }),
            json!({ "kind": "mssql-agent-active", "observed_from": null, "observed_at": at, "observed_until": null,
                "started_without_offset": "2026-10-11T12:00:00.000", "last_executed_step_id": null,
                "last_executed_step_without_offset": null }),
            json!({ "kind": "mssql-local", "run_date": "20261011", "run_time": "120000", "run_duration": "5",
                "started_without_offset": null, "duration_seconds": "5", "history_written_time": false }),
            json!({ "kind": "event-local", "started_without_offset": "2026-10-11 12:00:00", "event_time_zone": null,
                "catalog_time_zone": null }),
        ];
        let words = [
            json!({ "kind": "mssql", "sql_message_id": "0", "sql_severity": "0", "retries_attempted": "0",
                "native_status": 1 }),
            json!({ "kind": "postgres", "sql_state": null }),
        ];
        for (reads, saved) in [(run, &runs[..]), (clock, &clocks), (said, &words)] {
            for saved in saved {
                assert!(reads(saved), "{saved}");
                let mut damaged = vec![saved.clone(); 2];
                damaged[0]["unknown"] = json!(1);
                damaged[1]["kind"] = json!("another");
                let fields = saved.as_object().unwrap().keys();
                damaged.extend(fields.filter(|field| *field != "kind").map(|field| {
                    let mut wrong = saved.clone();
                    wrong[field] = json!([]);
                    wrong
                }));
                for damaged in damaged {
                    assert!(!reads(&damaged), "{damaged}");
                }
            }
        }

        let read = |row: &Value| ExportedRecord::<ChangeEvent>::decode_current(&serde_json::to_vec(row).unwrap());
        let damaged = |place: &str, value: Value| {
            let mut row = json!({
                "format_version": EXPORT_FORMAT_VERSION,
                "representation_version": REPRESENTATION_VERSION,
                "capture": { "observation_id": digest(b"observation"), "revision": null },
                "batch_id": digest(b"batch"),
                "record_id": null,
                "record": event(JobExecutionStatus::Failed, "2026-10-11T14:00:01Z"),
            });
            assert!(read(&row).is_ok());
            let mut at = &mut row;
            for part in place.split('.') {
                at = &mut at[part];
            }
            *at = value;
            let error = read(&row).unwrap_err();
            (error.message.clone(), error.diagnostic().unwrap().locator().map(str::to_owned))
        };
        let in_shared = damaged("record.at", json!([]));
        assert_eq!(in_shared.1.as_deref(), Some("evidence.export.row_json"));
        for field in ["position", "run_id", "kind"] {
            let place = format!("record.job_execution.reference.native.{field}");
            assert_eq!(damaged(&place, json!([])), in_shared, "{field}");
        }
    }

    #[test]
    fn reobserving_a_native_slot_selects_only_a_later_recorded_verdict_and_withholds_equal_clock_conflicts() {
        let first = event(JobExecutionStatus::Unknown, "2026-10-11T14:00:01Z");
        let later = event(JobExecutionStatus::Failed, "2026-10-11T14:00:02Z");
        for records in [vec![first.clone(), later.clone()], vec![later.clone(), first.clone()]] {
            assert_eq!(in_range(records, 0.0, f64::MAX), vec![later.clone()]);
        }
        let conflict = event(JobExecutionStatus::Succeeded, "2026-10-11T14:00:02Z");
        for records in [vec![later.clone(), conflict.clone()], vec![conflict, later.clone()]] {
            assert!(in_range(records, 0.0, f64::MAX).is_empty());
        }
        let mut different_epoch = later.clone();
        let job = different_epoch.job_execution.as_mut().unwrap();
        job.reference.acquisition.process_generation = Some(digest(b"another process"));
        different_epoch.id = format!("job-execution:{}:{}", job.reference.key().unwrap(), different_epoch.at);
        assert_eq!(
            in_range(vec![later, different_epoch], 0.0, f64::MAX).len(),
            2,
            "reader epochs are not deduplicated into a lifetime run identity"
        );
    }
    #[test]
    fn a_later_original_observation_supersedes_an_older_conflict_independently_of_read_order() {
        let records = [
            event(JobExecutionStatus::Failed, "2026-10-11T14:00:01Z"),
            event(JobExecutionStatus::Succeeded, "2026-10-11T14:00:01Z"),
            event(JobExecutionStatus::Succeeded, "2026-10-11T14:00:02Z"),
        ];
        for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
            let selected = in_range(order.map(|index| records[index].clone()).to_vec(), 0.0, f64::MAX);
            assert_eq!(selected, vec![records[2].clone()], "{order:?}");
        }
    }

    #[test]
    fn local_history_cannot_impersonate_a_utc_event_or_acquire_current_table_authority() {
        let original = event(JobExecutionStatus::Failed, "2026-10-11T14:00:01Z");
        let mut local = original.clone();
        local.job_execution.as_mut().unwrap().reference.native =
            JobExecutionIdentity::Mssql(culprit_mssql::agent_jobs::recorded::AgentRunIdentity::History(
                culprit_mssql::agent_jobs::recorded::AgentHistoryIdentity {
                    job_id: "a".into(),
                    history_id: "1".into(),
                    step_id: "1".into(),
                    run_date: "20261025".into(),
                    run_time: "33000".into(),
                },
            ));
        assert!(!local.job_execution_is_valid());
        assert!(in_range(vec![local], 0.0, f64::MAX).is_empty());
        let mut named = original.clone();
        named.table = Some(EventTable::new("public", "orders"));
        assert!(!named.job_execution_is_valid());
        let mut no_metadata = original.clone();
        no_metadata.job_execution = None;
        assert!(!no_metadata.job_execution_is_valid());
        let mut active = original;
        active.at = "2026-10-11T14:00:00Z".into();
        active.until = Some("2026-10-11T14:00:01Z".into());
        active.job_execution.as_mut().unwrap().status = JobExecutionStatus::InProgress;
        active.job_execution.as_mut().unwrap().reference.source = "mssql-agent-jobs".into();
        active.job_execution.as_mut().unwrap().reference.native =
            JobExecutionIdentity::Mssql(culprit_mssql::agent_jobs::recorded::AgentRunIdentity::Active(
                culprit_mssql::agent_jobs::recorded::AgentActiveIdentity {
                    job_id: "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb".into(),
                    agent_session_id: "2147483647".into(),
                    started_without_offset: "2026-10-11T16:59:00.000".into(),
                },
            ));
        active.id =
            format!("job-execution:{}:{}", active.job_execution.as_ref().unwrap().reference.key().unwrap(), active.at);
        assert!(active.job_execution_is_valid());
        let mut missing_until = active.clone();
        missing_until.until = None;
        assert!(!missing_until.job_execution_is_valid());
        let mut fake_utc_start = active;
        fake_utc_start.job_execution.as_mut().unwrap().reference.native =
            JobExecutionIdentity::Mssql(culprit_mssql::agent_jobs::recorded::AgentRunIdentity::Active(
                culprit_mssql::agent_jobs::recorded::AgentActiveIdentity {
                    job_id: "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb".into(),
                    agent_session_id: "2147483647".into(),
                    started_without_offset: "2026-10-11T16:59:00.000Z".into(),
                },
            ));
        assert!(!fake_utc_start.job_execution_is_valid());
    }
    #[test]
    fn overlap_is_a_weak_context_link_even_for_a_matching_current_procedure() {
        let event = event(JobExecutionStatus::Failed, "2026-10-11T14:00:01Z");
        let query = QueryChange {
            query_id: "q".into(),
            text: "SELECT * FROM public.orders".into(),
            object_name: Some("public.job1001".into()),
            status: ChangeStatus::Regressed,
            baseline: None,
            recent: None,
            ratio: None,
            impact_ms: 0.0,
            recent_share: 0.0,
            plan_switch: None,
            same_plan: false,
            headline: culprit_model::i18n::ReportText::display_only("unchanged headline"),
            reason: None,
            context: vec![],
        };
        let (score, relation) =
            link(&event, &query, &[EventTable::new("public", "orders")], None, (event.start(), event.end())).unwrap();
        assert_eq!(score, 0.2);
        assert!(!relation.strong);
        assert_eq!(relation.why, t!("core.events.why.job_execution"));
        assert!(around_then(&[event]).is_some());
    }

    #[test]
    fn saved_catalog_wording_can_change_locale_without_changing_native_slot_status_or_clock() {
        let mut event = event(JobExecutionStatus::Failed, "2026-10-11T14:00:01Z");
        event.title = LocalizedText::new(culprit_model::message!(
            "view.jobs.execution.event.title",
            job = "1001",
            status = "failed"
        ));
        event.detail = Some(LocalizedText::new(culprit_model::message!("view.jobs.execution.event.detail")));
        let native = event.job_execution.clone();
        let id = event.id.clone();
        let encoded = serde_json::to_vec(&event).unwrap();
        let mut saved: ChangeEvent = serde_json::from_slice(&encoded).unwrap();
        let english = culprit_model::i18n::scope("en", || {
            saved.refresh_language();
            saved.title.text().to_string()
        });
        let french = culprit_model::i18n::scope("fr", || {
            saved.refresh_language();
            saved.title.text().to_string()
        });
        assert_ne!(english, french);
        assert_eq!(saved.job_execution, native);
        assert_eq!(saved.id, id);
        assert!(saved.job_execution_is_valid());
    }
}
