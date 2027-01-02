use super::{LiveState, PlanHistory, QueryStat, SNAPSHOT_FORMAT, SnapshotDraft, Workload};
use culprit_model::format::span_when;
use culprit_model::span::span_words;
use culprit_model::workload::{Cadence, PlanHistoryKind, QueryTrend, Timeline, TimelineSource};
use culprit_model::{Ability, Capability, MissingCapability, WorkloadKind, session_number, wire_name};

#[test]
fn blocking_completeness_uses_the_native_wait_fact() {
    let mut live: LiveState = serde_json::from_value(serde_json::json!({
        "taken_at": "2026-10-11T12:00:00Z", "notes": [], "waits": [], "session_actions": [],
        "session_actions_note": null, "blocking": null,
        "sessions": [{"id": "7", "state": "active", "wait": "verrou de transaction", "waiting_on_lock": true}]
    }))
    .unwrap();
    assert!(live.blocking_incomplete());
    live.sessions[0].waiting_on_lock = Some(false);
    live.sessions[0].wait = Some("clock synchronization".into());
    assert!(!live.blocking_incomplete(), "a description containing lock does not establish a lock wait");
    live.sessions[0].waiting_on_lock = Some(true);
    live.sessions[0].blocked_by = Some("8".into());
    assert!(!live.blocking_incomplete());
    live.sessions[0].blocked_by = Some("7".into());
    assert!(live.blocking_incomplete(), "a session that waits for itself has no chain");
    live.sessions[0].blocked_by = None;
    live.sessions[0].waiting_on_lock = Some(false);
    live.sessions[0].blocking_status = Some(culprit_protocol::ActivityBlockingStatus::OnlyCandidate);
    assert!(!live.blocking_incomplete());
    live.sessions[0].blocking_status = Some(culprit_protocol::ActivityBlockingStatus::Unknown);
    assert!(live.blocking_incomplete(), "it waits for somebody whom the read doesn't name");
}

/// No engine's other limits change that. It comes first, because everything else in the answer depends on it.
#[test]
fn a_login_that_cannot_see_others_never_gets_a_complete_answer_about_who_waits() {
    let mut live: LiveState = serde_json::from_value(serde_json::json!({
        "taken_at": "2026-10-11T12:00:00Z", "notes": ["One node was skipped"], "waits": [], "session_actions": [],
        "session_actions_note": null, "blocking": {"chains": [], "waiting": 0, "note": "The locks ran out of time"},
        "sessions": []
    }))
    .unwrap();
    live.finished = super::FinishedRead::notes_beside_blocking();
    assert!(!live.blocking_incomplete());
    live.finished.unseen_sessions = Some("The login reader can't see others".into());
    assert!(live.blocking_incomplete());
    let notes: Vec<_> = live.all_notes().map(|note| note.as_str()).collect();
    assert_eq!(notes, ["The login reader can't see others", "The locks ran out of time", "One node was skipped"]);
}

#[test]
fn a_finished_live_read_publishes_whether_someone_who_waits_may_be_missing() {
    let profile = culprit_portable_roster::builtin_roster()
        .require(&culprit_portable_roster::engine_ids::POSTGRES)
        .unwrap()
        .spec();
    let mut live: LiveState = serde_json::from_value(serde_json::json!({
        "taken_at": "2026-10-11T12:00:00Z", "notes": ["Locks weren't read"], "waits": [], "session_actions": [],
        "session_actions_note": null, "blocking": null, "sessions": []
    }))
    .unwrap();
    let published = |live: &mut LiveState| {
        live.finish_read(profile);
        serde_json::to_value(live).unwrap()["blocking_incomplete"].clone()
    };
    assert_eq!(published(&mut live), true);
    // SQL Server says that some statement texts are missing.
    live.finished = super::FinishedRead::notes_beside_blocking();
    assert_eq!(published(&mut live), false, "the note is about something else");
    let session = serde_json::json!({"id": "7", "state": "active", "waiting_on_lock": true});
    live.sessions = vec![serde_json::from_value(session).unwrap()];
    assert_eq!(published(&mut live), true, "nobody is named for this wait");
}

/// The server names nobody for such a wait, so no chain is about it. The rows of the read show who has the memory.
#[test]
fn a_finished_live_read_names_who_has_the_memory_that_others_wait_for() {
    use super::live_fixture::{HAS_MEMORY, waits_for_query_memory};
    let roster = culprit_portable_roster::builtin_roster();
    let profile = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().spec();
    let finished = |census: crate::telemetry::ActivityCensusRead| {
        let mut live: LiveState = serde_json::from_value(serde_json::json!({
            "taken_at": "2020-01-01T12:00:00Z", "notes": [], "waits": [], "session_actions": [],
            "session_actions_note": null, "blocking": null, "sessions": [], "activity_census": census
        }))
        .unwrap();
        live.finish_read(profile);
        live
    };
    let read = waits_for_query_memory("SELECT 1");
    let live = finished(read.clone());
    let [shortage] = &live.finished.shortages[..] else { panic!("{:?} {:?}", live.finished.shortages, live.notes) };
    assert_eq!((shortage.waited_for, shortage.waiters), (culprit_protocol::ActivityWaitClass::ExecutionGrant, 1));
    assert!(shortage.case.headline.as_ref().unwrap().text().contains(HAS_MEMORY), "{:?}", shortage.case.headline);
    assert!(live.notes.is_empty(), "nothing went wrong: {:?}", live.notes);

    let mut served = read.clone();
    served.observations[1].wait = None;
    assert!(finished(served).finished.shortages.is_empty(), "nobody waits");

    // Rows that don't belong together answer nothing, and the view says so.
    let mut damaged = read;
    damaged.observations[1].key = damaged.observations[0].key.clone();
    let damaged = finished(damaged);
    assert_eq!((damaged.finished.shortages.len(), damaged.notes.len()), (0, 1));
}

#[test]
fn a_scan_without_query_history_says_why() {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    assert_eq!(snapshot.no_workload_reason(), None);
    snapshot.workload = None;
    snapshot.server.missing.retain(|m| m.capability != Capability::IntervalHistory);
    assert_eq!(snapshot.no_workload_reason().as_deref(), Some("This scan has no query history."));
    snapshot.server.missing.push(MissingCapability {
        action: None,
        capability: Capability::IntervalHistory,
        reason: culprit_model::LocalizedText::engine("Query Store is OFF on this database."),
        fix: None,
    });
    assert_eq!(snapshot.no_workload_reason().as_deref(), Some("Query Store is OFF on this database."));
}

/// The app reads each engine's facts (abilities, session actions, the reasons it refuses) from the engine files
/// themselves. The roster writes this file and Core checks the frozen wire order.
#[test]
fn ordered_roster_facts_match_the_parent_wire_file() {
    let roster = culprit_portable_roster::builtin_roster();
    let table: std::collections::BTreeMap<String, culprit_model::EngineFacts> =
        roster.engines().map(|engine| (wire_name(&engine.id()), engine.facts())).collect();
    assert_eq!(table.len(), roster.engines().len());
    // Every ability an engine lacks has its own reason.
    for e in roster.engines() {
        for a in Ability::ALL {
            if !e.spec().abilities().has(a) {
                assert!(!e.spec().refusal(a).message.is_empty(), "{e} {a:?}");
            }
        }
    }
    // In the engines' own order (the built-in roster), which the app keeps wherever it lists them.
    struct InOrder<'a>(&'a culprit_model::Roster);
    impl serde::Serialize for InOrder<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeMap;
            let mut map = serializer.serialize_map(Some(self.0.engines().len()))?;
            for e in self.0.engines() {
                map.serialize_entry(&wire_name(&e.id()), &e.facts())?;
            }
            map.end()
        }
    }
    let text = serde_json::to_string_pretty(&InOrder(&roster)).expect("facts") + "\n";
    assert_eq!(text, include_str!("tests/engine_facts_parent.json"));
}

#[test]
fn export_source_catalog() {
    let Some(directory) = std::env::var_os("TS_RS_EXPORT_DIR") else { return };
    let source_ids = serde_json::to_string_pretty(&crate::source_id::exported_catalog()).expect("source-ids") + "\n";
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(std::path::Path::new(&directory).join("source-ids.json"), source_ids).unwrap();
}

// The protocol exports the generic signatures. The desktop uses the concrete native evidence composition.
#[ts_rs::writer]
#[test]
fn export_composed_reply_types() {
    use ts_rs::{Config, TS};

    let config = Config::from_env();
    macro_rules! export {
        ($($name:literal: $reply:ty,)+) => {$({
            #[derive(TS)]
            #[allow(dead_code, reason = "Only its TypeScript declaration is used")]
            #[ts(rename = $name)]
            struct Reply($reply);
            Reply::export(&config).unwrap();
        })+};
    }
    export! {
        "PublishedDatabaseResource": crate::published_resources::PublishedDatabaseResource,
        "PublishedResources": crate::published_resources::PublishedResources,
        "WarehouseArtifactReport": crate::WarehouseArtifactReport,
        "WarehouseWindowReport": crate::WarehouseWindowReport,
        "FleetInventory": crate::telemetry::FleetInventory,
        "FleetTarget": crate::telemetry::FleetTarget,
        "FleetSchedule": crate::telemetry::FleetSchedule,
        "ScheduledCollection": crate::telemetry::ScheduledCollection,
        "WarehouseIncidentView": crate::WarehouseIncidentView,
        "RecipeQualificationSummary": crate::RecipeQualificationSummary,
        "CollectionResource": crate::telemetry::CollectionResource,
        "OutboxEntry": crate::telemetry::OutboxEntry,
        "OutboxStatus": crate::telemetry::OutboxStatus,
    }
}

#[test]
fn statement_and_sampling_semantics_cover_every_engine_and_round_trip() {
    use culprit_model::i18n::t;
    use culprit_model::{EngineFacts, WaitSampling};
    let cases = [
        (
            culprit_portable_roster::engine_ids::MSSQL,
            "Compiling",
            Some("Rows per run"),
            "log",
            Some(WaitSampling::Counters),
        ),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            "Planning",
            Some("Rows changed per run"),
            "WAL",
            Some(WaitSampling::Sessions),
        ),
        (
            culprit_portable_roster::engine_ids::YUGABYTE,
            "Planning",
            Some("Rows changed per run"),
            "log",
            Some(WaitSampling::Sessions),
        ),
        (culprit_portable_roster::engine_ids::MYSQL, "Planning", None, "log", Some(WaitSampling::Counters)),
        (culprit_portable_roster::engine_ids::SQLITE, "Planning", Some("Rows returned per run"), "log", None),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "Planning", None, "log volume", None),
    ];
    let roster = culprit_portable_roster::builtin_roster();
    assert!(
        roster.engines().map(|owner| owner.id()).eq(cases.each_ref().map(|case| case.0.clone())),
        "Declare the semantics of each new engine explicitly"
    );
    for (engine, planning, rows, log, sampling) in cases {
        let facts = roster.require(&engine).unwrap().facts();
        assert_eq!(t(&facts.statement_metrics.planning_label, &[]), planning);
        assert_eq!(facts.statement_metrics.write_rows_label.as_deref(), rows);
        assert_eq!(t(&facts.statement_metrics.log_name, &[]), log);
        assert_eq!(facts.wait_sampling, sampling);
        assert_eq!(facts.wait_sampling.is_some(), facts.abilities.wait_sample);
        // What the app reads round-trips; the write rows' label is said for the checks, not written for the app.
        let loaded: EngineFacts = serde_json::from_value(serde_json::to_value(&facts).unwrap()).unwrap();
        let said = culprit_model::StatementMetrics { write_rows_label: None, ..facts.statement_metrics };
        assert_eq!(loaded.statement_metrics, said);
    }
}

#[test]
fn how_often_never_extrapolates_a_short_window() {
    let w = |hours: Option<f64>, windowed: bool| Workload {
        population: None,
        population_catalog: None,
        source_label: None,
        counter_set: None,
        eviction_rounds: None,
        history_inputs: Vec::new(),
        source: "Query Store".into(),
        kind: Some(WorkloadKind::IntervalHistory),
        windowed,
        window_start: None,
        window_end: None,
        window_hours: hours,
        total_time_ms: 0.0,
        total_cpu_ms: None,
        recorded_totals: None,
        contributors: None,
        total_executions: 0.0,
        query_count: 0.0,
        queries: vec![],
        timeline: None,
        untracked_time_ms: None,
        hourly_time_ms: None,
        min_logged_ms: None,
        log: None,
    };
    // What belongs to a window is said by a phrase of its own, word for word what English made of the window's phrase
    // ("the last 10 hours'", "the last 1 hour's"), never by looking at how that phrase ends.
    let mut logged = w(Some(5.0), false);
    logged.log = Some("Rails".into());
    let mut unknown_log = logged.clone();
    unknown_log.window_hours = None;
    for w in [
        w(Some(10.0), true),
        w(Some(1.0), true),
        w(Some(0.25), true),
        w(Some(72.0), true),
        w(Some(0.0), true),
        w(None, true),
        w(Some(5.0), false),
        w(None, false),
    ]
    .into_iter()
    .chain([logged, unknown_log])
    {
        let phrase = w.window_phrase();
        let english = format!("{phrase}{}", if phrase.ends_with('s') { "'" } else { "'s" });
        assert_eq!(w.window_possessive(), english);
    }
    // 4 runs in 10 hours is not "~9.6 runs a day".
    assert_eq!(w(Some(10.0), true).how_often(4.0), "4 runs over the last 10 hours");
    assert_eq!(w(Some(10.0), true).per_day_measured(4.0), None);
    assert_eq!(w(Some(0.5), false).how_often(1.0), "1 run over the 30 minutes since statistics were reset");
    assert_eq!(w(Some(48.0), true).how_often(4200.0), "about 2.1K runs a day");
    assert!(!w(Some(0.0), false).window_unknown());
    assert_eq!(w(Some(0.0), false).rate_per_day(3.0), None);
    // A cumulative source that can't say when it started counting has no window to put a rate on.
    let mut unknown = w(None, false);
    assert!(unknown.window_unknown());
    assert_eq!(unknown.how_often(3.0), "3 runs over the time since statistics were last reset");
    assert_eq!(unknown.rate_per_day(3.0), None);
    // Once it says when it started, and so for how long, it has one.
    (unknown.window_start, unknown.window_hours) = (Some("2026-10-01T00:00:00Z".into()), Some(240.0));
    assert!(!unknown.window_unknown());
    // An application's log covers its own period, which needn't end at the scan; one without timestamps, a period
    // nobody can say.
    let mut log = w(Some(0.8), true);
    log.log = Some("Rails".into());
    assert_eq!(log.how_often(3.0), "3 runs over the 48 minutes the Rails log covers");
    log.window_hours = None;
    assert!(log.window_unknown());
    assert_eq!(log.how_often(3.0), "3 runs over the period the Rails log covers");
    // Fewer runs than days: what they are, not "0.2 runs a day".
    assert_eq!(w(Some(146.0), true).how_often(1.0), "1 run in the last 6 days");
}

fn statement(runs: f64, first: Option<&str>, last: Option<&str>) -> QueryStat {
    let mut q: QueryStat = serde_json::from_value(serde_json::json!({
        "id": "244", "query_hash": null, "text": "SELECT AVG(value) FROM ctx.readings WHERE sensor = @s",
        "parameters": null, "object_name": null, "executions": runs, "total_time_ms": runs * 5.0,
        "mean_time_ms": 5.0, "max_time_ms": null, "stddev_time_ms": null, "cpu_time_ms": null, "rows": null,
        "logical_reads": null, "physical_reads": null, "temporary_work": null, "first_seen": first,
        "last_seen": last, "plans": [], "plan": null, "waits": []
    }))
    .unwrap();
    q.trend = None;
    q
}

/// Six days of Query Store, Oct 11 06:00 to Oct 17 06:00.
fn six_days() -> Workload {
    serde_json::from_value(serde_json::json!({
        "source": "Query Store", "kind": "query-store", "windowed": true,
        "window_start": "2026-10-11T06:00:00Z", "window_end": "2026-10-17T06:00:00Z", "window_hours": 144.0,
        "total_time_ms": 100000.0, "total_cpu_ms": null, "total_executions": 10000.0, "query_count": 1.0,
        "queries": []
    }))
    .unwrap()
}

// The fresh SQL Server demo: 750 runs in three minutes, then never again, read as "about 123 runs a day"; a single
// run as "0.2 runs a day".
#[test]
fn a_burst_and_a_few_runs_are_said_as_they_came() {
    let w = six_days();
    let burst = statement(750.0, Some("2026-10-11T15:51:56Z"), Some("2026-10-11T15:55:15Z"));
    assert_eq!(w.how_often_of(&burst), "750 runs on Oct 11, 15:51–15:55 UTC");
    assert_eq!(w.runs_per_day_of(&burst), None);
    let once = statement(1.0, Some("2026-10-11T13:58:49Z"), Some("2026-10-11T13:58:49Z"));
    assert_eq!(w.how_often_of(&once), "1 run, on Oct 11 at 13:58 UTC");
    // One run known only to the trend buckets that hold it is a point between their bounds, not a 47-minute run.
    let bucketed = statement(1.0, Some("2026-10-11T08:41:00Z"), Some("2026-10-11T09:28:00Z"));
    assert_eq!(w.how_often_of(&bucketed), "1 run, sometime between 08:41 and 09:28 UTC on Oct 11");
    let night = statement(40.0, Some("2026-10-11T22:10:00Z"), Some("2026-10-12T03:10:00Z"));
    assert_eq!(w.how_often_of(&night), "40 runs between Oct 11, 22:10 and Oct 12, 03:10 UTC");
    // Three runs over the window, dates unknown: a count.
    assert_eq!(w.how_often_of(&statement(3.0, None, None)), "3 runs in the last 6 days");
    // Runs for two of the six days, then none: a rate over those two days.
    let stopped = statement(2000.0, Some("2026-10-11T08:00:00Z"), Some("2026-10-13T08:00:00Z"));
    assert_eq!(w.how_often_of(&stopped), "about 1.0K runs a day from Oct 11 to Oct 13");
    // Since two days ago, still running.
    let recent = statement(2000.0, Some("2026-10-15T06:00:00Z"), Some("2026-10-17T05:59:00Z"));
    assert_eq!(w.how_often_of(&recent), "about 1.0K runs a day since Oct 15");
    // Steady over the window.
    let steady = statement(6000.0, Some("2026-10-11T06:01:00Z"), Some("2026-10-17T05:59:00Z"));
    assert_eq!(w.how_often_of(&steady), "about 1.0K runs a day");
    assert_eq!(w.runs_per_day_of(&steady), Some(1000.0));
}

/// The fresh MySQL demo: performance_schema reset 1.66 hours before the scan, every statement run in the first
/// minute (a temp-table spill of 35.8 s, 30K lookups in six seconds) and none since.
fn two_hours_of_counters() -> Workload {
    serde_json::from_value(serde_json::json!({
        "source": "performance_schema", "kind": "performance-schema", "windowed": false,
        "window_start": "2026-10-17T10:17:02Z", "window_end": "2026-10-17T11:56:43Z", "window_hours": 1.66,
        "total_time_ms": 45784.0, "total_cpu_ms": null, "total_executions": 40080.0, "query_count": 6.0,
        "queries": []
    }))
    .unwrap()
}

// MY-1: a 40-second burst in a window under a day was read as runs a day ("433K a day" from 30K in six seconds)
// and graded High on 623 s "a day" of spill.
#[test]
fn a_burst_in_a_window_under_a_day_is_when_it_ran_and_its_total() {
    let w = two_hours_of_counters();
    let burst = statement(30_000.0, Some("2026-10-17T10:17:02Z"), Some("2026-10-17T10:17:08Z"));
    assert_eq!(w.how_often_of(&burst), "30K runs on Oct 17 at 10:17 UTC");
    assert!(w.cadence(&burst).is_burst());
    // Graded on its total, whatever the window around it.
    assert_eq!(w.rate_per_day_of(&burst, 30_000.0), Some(30_000.0));
    assert_eq!(w.rate_per_day_of(&burst, 35_824.0), Some(35_824.0));
    // Runs from the window's start to its end are the window's: a rate over it.
    let steady = statement(30_000.0, Some("2026-10-17T10:17:02Z"), Some("2026-10-17T11:56:00Z"));
    assert!(!w.cadence(&steady).is_burst());
    assert_eq!(w.rate_per_day_of(&steady, 1.66), Some(24.0));
    // Under an hour of window there is no rate to judge: the total is all there is.
    let mut minutes = w.clone();
    minutes.window_hours = Some(0.03);
    assert_eq!(minutes.cadence(&burst), Cadence::Counted(30_000.0));
    assert_eq!(minutes.rate_per_day_of(&burst, 30_000.0), None);
}

/// Six days of Query Store in 2-hour buckets, Oct 11 06:00 to Oct 17 06:00.
fn six_days_in_buckets() -> Workload {
    let mut w = six_days();
    let start = culprit_model::format::epoch_seconds("2026-10-11T06:00:00Z").unwrap();
    let starts: Vec<String> =
        (0..72).map(|i| culprit_model::format::iso_from_epoch(start + i as f64 * 7200.0)).collect();
    w.timeline = Some(Timeline {
        source: TimelineSource::IntervalHistory,
        time_ms: vec![Some(1000.0); starts.len()],
        executions: vec![Some(1000.0); starts.len()],
        starts,
        end: "2026-10-17T06:00:00Z".into(),
        unknown: None,
    });
    w
}

/// A statement whose runs fell in the buckets `ran` (index, runs) of [`six_days_in_buckets`].
fn in_buckets(ran: &[(usize, f64)], first: &str, last: &str) -> QueryStat {
    let runs: f64 = ran.iter().map(|(_, r)| r).sum();
    let mut q = statement(runs, Some(first), Some(last));
    let mut executions = vec![Some(0.0); 72];
    for &(i, r) in ran {
        executions[i] = Some(r);
    }
    q.trend = Some(QueryTrend { time_ms: executions.clone(), executions, ..Default::default() });
    q
}

// MS-2 and MS-3: the planted N+1 ran 120K times in four 2-hour bursts on two of six days, from a first run on day
// one to a last on day six: read as "about 19.4K runs a day", under chatty's bar, and its neighbours as "about 388
// runs a day".
#[test]
fn runs_on_a_few_days_are_those_days_from_the_timelines_buckets() {
    let w = six_days_in_buckets();
    // Oct 11 06–08, 12–14, 14–16 and Oct 16 10–12.
    let n1 = in_buckets(
        &[(0, 30_000.0), (3, 30_000.0), (4, 30_000.0), (62, 30_000.0)],
        "2026-10-11T07:44:28Z",
        "2026-10-16T10:18:42Z",
    );
    assert_eq!(w.how_often_of(&n1), "120K runs on Oct 11 and Oct 16");
    assert_eq!(w.runs_per_day_of(&n1), None);
    // Busy at the pace it ran: 60K a day on the two days it ran, never 20K a day over six.
    assert_eq!(w.rate_per_day_of(&n1, 120_000.0), Some(60_000.0));
    // A few more days: named while they are three, counted past that.
    let three = in_buckets(&[(0, 10.0), (24, 10.0), (60, 10.0)], "2026-10-11T06:10:00Z", "2026-10-16T07:00:00Z");
    assert_eq!(w.how_often_of(&three), "30 runs on Oct 11, Oct 13 and Oct 16");
    // Every day of the window: a daily job, a rate a day.
    let nightly: Vec<(usize, f64)> = (0..6).map(|d| (d * 12, 100.0)).collect();
    let daily = in_buckets(&nightly, "2026-10-11T06:10:00Z", "2026-10-16T06:50:00Z");
    assert!(!w.cadence(&daily).is_burst(), "{:?}", w.cadence(&daily));
    // Buckets that don't hold all its runs (a timeline that began after it did) say nothing of when it ran.
    let mut partial = n1.clone();
    partial.executions = 200_000.0;
    assert!(!w.cadence(&partial).is_burst());
}

// MS-12c: "5.2 s per run" for one run of 10.5 s and one of 0.23 ms.
#[test]
fn one_run_or_two_far_apart_are_what_they_took() {
    let mut q = statement(2.0, None, None);
    q.total_time_ms = 10_490.35;
    q.max_time_ms = Some(10_490.125);
    assert_eq!(q.few_runs_took().as_deref(), Some("10.5 s and 0.23 ms"));
    q.max_time_ms = Some(5_300.0);
    assert_eq!(q.few_runs(), None, "two alike: the average says it");
    q.max_time_ms = None;
    assert_eq!(q.few_runs(), None, "no longest run kept: nothing to say apart");
    let mut once = statement(1.0, None, None);
    once.total_time_ms = 24_288.7;
    assert_eq!(once.few_runs_took().as_deref(), Some("24.3 s"));
    assert_eq!(statement(3.0, None, None).few_runs(), None);
}

/// pg_stat_statements counting since Jan 1, with 36 hours of Culprit's scans in three steps: the database ran
/// 30 s in them, and the statement `runs` and `time_ms` in each.
fn running_totals(runs: f64, time_ms: f64) -> (Workload, QueryStat) {
    let mut w: Workload = serde_json::from_value(serde_json::json!({
        "source": "pg_stat_statements", "kind": "statement-stats", "windowed": false,
        "window_start": "2026-01-01T00:00:00Z", "window_end": "2026-10-11T12:00:00Z", "window_hours": 6804.0,
        "total_time_ms": 1000000.0, "total_cpu_ms": null, "total_executions": 1000000.0, "query_count": 1.0,
        "queries": [],
        "timeline": {
            "source": "scans", "starts": ["2026-10-10T00:00:00Z", "2026-10-10T12:00:00Z", "2026-10-11T00:00:00Z"],
            "end": "2026-10-11T12:00:00Z", "time_ms": [10000.0, 10000.0, 10000.0],
            "executions": [10000.0, 10000.0, 10000.0]
        }
    }))
    .unwrap();
    w.window_hours = Some(
        (culprit_model::format::epoch_seconds("2026-10-11T12:00:00Z").unwrap()
            - culprit_model::format::epoch_seconds("2026-01-01T00:00:00Z").unwrap())
            / 3600.0,
    );
    // 283.5 days at 388 runs a day, a third of all the time.
    let mut q = statement(110_000.0, None, None);
    q.total_time_ms = 333_333.0;
    q.trend =
        Some(QueryTrend { time_ms: vec![Some(time_ms); 3], executions: vec![Some(runs); 3], ..Default::default() });
    (w, q)
}

// The aptabase readings: "about 388 times a day" averaged over three and a half years, where Culprit's own scans
// measured 1,670 a day. Within twice the average, the scans' rate is the one said; past it, both.
#[test]
fn a_rate_on_running_totals_is_what_culprits_scans_measured() {
    let (w, q) = running_totals(800.0, 3000.0);
    let s = w.over_scans(&q).expect("36 hours of scans");
    assert_eq!((s.hours, s.runs, s.time_ms, s.workload_time_ms), (36.0, 2400.0, 9000.0, 30000.0));
    assert_eq!(s.length(), "36 hours");
    assert_eq!(
        w.how_often_of(&q),
        "about 1.6K runs a day over 36 hours of Culprit's scans (about 388 a day over the 284 days since statistics were reset)"
    );
    // About the same pace and share as since the reset: the scans' rate alone.
    let (w, q) = running_totals(200.0, 4000.0);
    assert_eq!(w.how_often_of(&q), "about 400 runs a day over 36 hours of Culprit's scans");
    // A step whose totals are unknown, or where the statement outran the database (a misread counter), is left
    // out; under a day of steps, nothing is said of them.
    let (mut w, q) = running_totals(800.0, 3000.0);
    w.timeline.as_mut().unwrap().unknown = Some(vec![false, true, false]);
    assert_eq!(w.over_scans(&q).map(|s| s.hours), Some(24.0));
    w.timeline.as_mut().unwrap().time_ms[0] = Some(100.0);
    assert_eq!(w.over_scans(&q), None);
    // A windowed source's own timeline is no scans of Culprit's.
    let (mut w, q) = running_totals(800.0, 3000.0);
    w.windowed = true;
    assert_eq!(w.over_scans(&q), None);
}

// The aptabase readings again: a read titled "19% of database time" and ranked below DISCARD ALL took 33% over
// Culprit's scans, and a read titled 6% took 3.1%. Over a day of scans, share, runs, average and time a day are the
// scans', in both directions; the totals since the reset are said beside them where they differ twofold.
#[test]
fn a_statement_on_running_totals_is_read_by_culprits_scans_both_ways() {
    // 9 s of the database's 30 s in the scans (30%) at 3.75 ms a run, about the totals' third at 5 ms, but four
    // times as many runs a day.
    let (w, q) = running_totals(800.0, 3000.0);
    assert!((w.statement_share(&q) - 0.3).abs() < 1e-9);
    assert_eq!(w.statement_mean_ms(&q), 3.75);
    assert_eq!(w.statement_time_per_day(&q), Some(6000.0));
    let cost = w.cost_of(&q);
    assert_eq!(cost.runs, "about 1.6K runs a day over 36 hours of Culprit's scans");
    // The share (30% against 33%) is within twice: only the runs a day differ.
    assert_eq!(cost.totals.as_deref(), Some("about 388 runs a day over the 284 days since statistics were reset"));
    // Lower now: 2.4 s of 30 s (8%), against a third of the totals.
    let (w, q) = running_totals(200.0, 800.0);
    assert!((w.statement_share(&q) - 0.08).abs() < 1e-9);
    assert_eq!(
        w.cost_of(&q).totals.as_deref(),
        Some("33% of database time over the 284 days since statistics were reset")
    );
    // A statement that didn't run in the scans is read by its totals: what it took until it stopped.
    let (w, q) = running_totals(0.0, 0.0);
    assert_eq!(w.scans_of(&q), None);
    assert!((w.statement_share(&q) - w.share_of(q.total_time_ms, &q)).abs() < 1e-9);
    assert_eq!(w.statement_mean_ms(&q), q.mean_time_ms);
    // A recent entry: most of its runs came in the scans, so its totals say nothing beside them.
    let (w, mut q) = running_totals(800.0, 3000.0);
    q.executions = 3000.0;
    assert!(w.scans_of(&q).unwrap().is_recent(&q));
    assert_eq!(w.cost_of(&q).totals, None);
    assert_eq!(w.how_often_of(&q), "about 1.6K runs a day over 36 hours of Culprit's scans");
}

#[test]
fn evictions_keep_recent_observed_calls_separate_from_complete_shares() {
    let (mut w, mut q) = running_totals(800.0, 3000.0);
    w.timeline.as_mut().unwrap().unknown = Some(vec![false, false, true]);
    let cost = w.cost_of(&q);
    assert!(cost.over.as_ref().unwrap().contains("between"));
    assert!(cost.over.as_ref().unwrap().contains("Oct"));
    assert_eq!(cost.activity.as_ref().unwrap().runs, 800.0);
    assert!(cost.activity.as_ref().unwrap().incomplete);
    assert_eq!(cost.runs_per_day, None);
    assert!(cost.runs.starts_with("at least 800 runs observed"));
    assert!((cost.share - 0.3).abs() < 1e-9);
    // A newly tracked entry has no complete interval, but its latest calls must not be diluted over years.
    q.trend.as_mut().unwrap().executions = vec![None, None, Some(825.0)];
    q.trend.as_mut().unwrap().time_ms = vec![None, None, Some(700.0)];
    let cost = w.cost_of(&q);
    assert_eq!(cost.counted, 825.0);
    assert_eq!(w.runs_per_day_of(&q), None);
    assert_eq!(cost.runs_per_day, None);
    assert!(w.how_often_of(&q).contains("825 runs observed"));
    // A missing or invalid query difference is not an observed zero.
    q.trend.as_mut().unwrap().time_ms[2] = None;
    assert!(w.observed_activity(&q).is_none());
    q.trend.as_mut().unwrap().time_ms[2] = Some(-1.0);
    assert!(w.observed_activity(&q).is_none());
}

#[test]
fn a_run_costs_only_what_the_source_measured() {
    let (w, mut q) = running_totals(800.0, 3000.0);
    let each = |q: &QueryStat| {
        let cost = w.cost_of(q);
        [cost.cpu_ms_per_run, cost.rows_per_run, cost.reads_per_run]
    };
    (q.executions, q.cpu_time_ms, q.rows, q.logical_reads) = (4.0, Some(10.0), Some(0.0), None);
    assert_eq!(each(&q), [Some(2.5), Some(0.0), None], "a zero was measured, a missing counter was not");
    q.executions = 0.0;
    assert_eq!(each(&q), [None; 3], "no runs to divide by");
}

#[test]
fn cached_plan_statistics_never_substitute_for_workload_variants() {
    let mut s: SnapshotDraft = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let q = s.workload.as_mut().unwrap().queries.iter_mut().find(|q| !q.plans.is_empty()).unwrap();
    q.plan_id = Some(q.plans[0].id.clone());
    assert!(q.captured_plan_variant().is_some());
    assert!(!q.workload_plans().is_empty());
    q.plan_history = Some(PlanHistory {
        source: culprit_model::LocalizedText::engine("native plan cache"),
        kind: PlanHistoryKind::Cache,
        note: culprit_model::LocalizedText::engine("Independent cache periods"),
        captured_plan_id: None,
        captured_plan: None,
    });
    assert!(q.captured_plan_variant().is_none());
    assert!(q.workload_plans().is_empty());
    assert!(!q.plans.is_empty(), "retained entries remain available for inspection");
    let roundtrip: QueryStat = serde_json::from_value(serde_json::to_value(&*q).unwrap()).unwrap();
    assert!(!roundtrip.plan_history_matches_workload());
    assert!(roundtrip.workload_plans().is_empty());
}

#[test]
fn a_snapshot_saved_in_another_format_is_refused_not_half_read() {
    let mut saved: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    assert!(serde_json::from_value::<SnapshotDraft>(saved.clone()).is_ok());
    for format in [1, SNAPSHOT_FORMAT - 1] {
        saved["format"] = format.into();
        let refused = serde_json::from_value::<SnapshotDraft>(saved.clone()).unwrap_err().to_string();
        assert!(refused.contains(&format!("saved by another version of Culprit (format {format})")), "{refused}");
    }
}

// Every phrase the workload says, word for word, as English has always read it: the catalog must say them the same.
#[test]
fn the_workload_s_phrases_read_as_english_writes_them() {
    assert_eq!(span_words(0.01), "1 minute");
    assert_eq!(span_words(0.5), "30 minutes");
    assert_eq!(span_words(10.0), "10 hours");
    assert_eq!(span_words(168.0), "7 days");
    let mut w = six_days();
    assert_eq!(w.window_phrase(), "the last 6 days");
    w.window_hours = Some(0.0);
    assert_eq!(w.window_phrase(), "the recorded workload window");
    // Days the statement ran on, past three: how many, from the first to the last (in a window of ten days, of which
    // they are few).
    let mut w = six_days_in_buckets();
    (w.window_start, w.window_hours) = (Some("2026-10-07T06:00:00Z".into()), Some(240.0));
    let four =
        in_buckets(&[(0, 10.0), (24, 10.0), (36, 10.0), (60, 10.0)], "2026-10-11T06:10:00Z", "2026-10-16T07:00:00Z");
    assert_eq!(w.how_often_of(&four), "40 runs on 4 days between Oct 11 and Oct 16");
    let w = six_days_in_buckets();
    assert_eq!(w.how_often_of(&four), "about 7 runs a day");
    // One run across midnight.
    let w = six_days();
    let late = statement(1.0, Some("2026-10-11T23:10:00Z"), Some("2026-10-12T00:40:00Z"));
    assert_eq!(w.how_often_of(&late), "1 run, sometime between Oct 11, 23:10 and Oct 12, 00:40 UTC");
    // Fewer runs than days.
    assert_eq!(w.how_often(2.0), "2 runs in the last 6 days");
    // Every figure that differs from the totals, said beside the scans'.
    let (w, q) = running_totals(800.0, 300.0);
    assert_eq!(
        w.cost_of(&q).totals.as_deref(),
        Some(
            "33% of database time, about 388 runs a day and 5 ms on average over the 284 days since statistics were \
             reset"
        )
    );
    assert_eq!(w.over_scans(&q).unwrap().phrase(), "36 hours of Culprit's scans");
    // Days of scans, to a tenth.
    let mut s = w.over_scans(&q).unwrap();
    s.hours = 108.0;
    assert_eq!(s.length(), "4.5 days");
    s.runs = 2.0;
    assert_eq!(s.runs_phrase(), "2 runs over 4.5 days of Culprit's scans");
    // Observed calls, complete and not.
    let (mut w, q) = running_totals(800.0, 3000.0);
    w.timeline.as_mut().unwrap().unknown = Some(vec![false, false, true]);
    let cost = w.cost_of(&q);
    assert_eq!(cost.runs, "at least 800 runs observed over 12 hours of Culprit's scans on Oct 11, 00:00–12:00 UTC");
    assert_eq!(cost.over.as_deref(), Some("24 hours of Culprit's scans between Oct 10, 00:00 and Oct 11, 00:00 UTC"));
    let mut activity = cost.activity.unwrap();
    activity.incomplete = false;
    activity.runs = 1.0;
    assert_eq!(activity.runs_phrase(), "1 run observed over 12 hours of Culprit's scans on Oct 11, 00:00–12:00 UTC");
    assert_eq!(span_when("then", "now"), "between then and now");
}
#[test]
fn source_labels_follow_the_reader_without_changing_counter_identity() {
    let snapshot: SnapshotDraft = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let mut workload = snapshot.workload.unwrap();
    workload.kind = Some(WorkloadKind::PlanCache);
    workload.source = "Plan cache".into();
    for language in ["en", "fr", "de", "es", "en"] {
        culprit_model::i18n::scope(language, || {
            workload.refresh_language();
            assert_eq!(workload.source, "Plan cache");
            assert_eq!(workload.source_name(), culprit_model::t!("model.workload.source.plan_cache"));
            assert_eq!(
                workload.source_label.as_ref().map(culprit_model::LocalizedText::text),
                Some(workload.source_name().as_str())
            );
        });
    }
    // Replacing the source also replaces its presentation owner. A reader must not infer that a retained
    // explicit label became stale from its words or from a plugin's classification.
    (workload.kind, workload.source, workload.source_label) = (None, "private collector".into(), None);
    // A plugin's unclassified source is native text, never inferred from its spelling.
    workload.refresh_language();
    assert!(workload.source_label.is_none());
    assert_eq!(workload.source_name(), "private collector");
}

#[test]
fn source_labels_preserve_explicit_provider_authority_and_counter_identity_through_serde_and_reader_languages() {
    let snapshot: SnapshotDraft = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let mut workload = snapshot.workload.unwrap();
    workload.source = "native-plugin-counter-series".into();
    workload.kind = Some(WorkloadKind::PlanCache);
    let message = culprit_model::message!(
        "model.workload.source.ysql",
        scope = "node",
        node = "native-plugin-node",
        limited = "yes",
        role = "42"
    );
    workload.set_source_label(message.clone());
    let counters =
        serde_json::to_value((&workload.source, workload.kind, &workload.counter_set, &workload.queries)).unwrap();
    let encoded = serde_json::to_vec(&workload).unwrap();
    let mut restored: Workload = serde_json::from_slice(&encoded).unwrap();
    for language in ["en", "fr", "de", "es", "en"] {
        culprit_model::i18n::scope(language, || {
            restored.refresh_language();
            assert_eq!(restored.source_message(), message);
            assert_eq!(restored.source_name(), message.render());
            assert_eq!(restored.source_label.as_ref().unwrap().source(), Some(&message));
            assert_eq!(
                serde_json::to_value((&restored.source, restored.kind, &restored.counter_set, &restored.queries))
                    .unwrap(),
                counters
            );
        });
    }
}

#[test]
fn source_labels_keep_literal_plugin_words_and_only_explicit_clearing_restores_derived_presentation() {
    let snapshot: SnapshotDraft = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let mut workload = snapshot.workload.unwrap();
    workload.source = "native-plugin-counter-series".into();
    workload.kind = Some(WorkloadKind::PlanCache);
    let literal = "model.workload.source.plan_cache";
    workload.set_source_label(literal);
    for language in ["en", "fr", "de", "es"] {
        culprit_model::i18n::scope(language, || {
            workload.refresh_language();
            assert_eq!(workload.source_name(), literal);
            assert!(workload.source_label.as_ref().unwrap().source().is_none());
            assert_eq!(workload.source, "native-plugin-counter-series");
        });
    }
    workload.source_label = None;
    culprit_model::i18n::scope("fr", || {
        workload.refresh_language();
        assert_eq!(workload.source_name(), culprit_model::t!("model.workload.source.plan_cache"));
        assert_eq!(workload.source, "native-plugin-counter-series");
    });
    (workload.kind, workload.source, workload.source_label) = (None, literal.into(), None);
    workload.refresh_language();
    assert_eq!(workload.source_name(), literal);
    assert!(workload.source_label.is_none());
}

#[test]
fn session_id_numbers_preserve_existing_trimming_digits_and_range_policy() {
    for (input, expected) in
        [("42", 42u64), (" 42\n", 42), ("00042", 42), ("0", 0), ("9999999999999999999", 9_999_999_999_999_999_999)]
    {
        assert_eq!(session_number(input).unwrap(), expected);
    }
}

#[test]
fn session_id_errors_keep_english_bytes_and_can_render_the_original_error_in_each_language() {
    for input in ["", "  ", "42;KILL 7", "-1", "１２", "١٢", "18446744073709551615", " id "] {
        let error = culprit_model::i18n::scope("en", || session_number(input).unwrap_err());
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert_eq!(error.message, format!("'{}' is not a session id", input.trim()));
        assert!(error.detail.is_none() && error.hint.is_none());
        for language in ["es", "fr", "de"] {
            culprit_model::i18n::scope(language, || {
                let rendered = error.message_source().render();
                assert_eq!(rendered, culprit_model::t!("core.model.session_id", session = input.trim()));
                assert_ne!(rendered, error.message);
            });
        }
    }
}

#[test]
fn selecting_from_live_preserves_the_original_route_and_refuses_ambiguous_or_unqualified_rows() {
    use culprit_model::{
        ActivityKey, NativeActivityIdentity, SessionAction,
        identity::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    };
    use culprit_protocol::{NativeReadContext, Session, SessionActionRoute, SessionActionTarget, SourcePartition};

    let target = SessionActionTarget {
        context: NativeReadContext {
            target: DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::POSTGRES,
                "orders",
                "fixture.invalid",
                5432,
                None,
            )
            .into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::POSTGRES,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("native-cluster"),
                    native: NativeIdentity::new("native-member"),
                }),
                epoch: Some("native-process-epoch".into()),
            },
            observed_from: "2026-11-15T12:00:00Z".into(),
            observed_until: "2026-11-15T12:00:01Z".into(),
            database_writable: Some(true),
        },
        activity: ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "backend-start-1".into() },
            request: Some(NativeActivityIdentity { id: "42".into(), generation: "query-start-1".into() }),
            transaction: None,
        },
        statement: Some(NativeIdentity::new("native-statement-1")),
    };
    let roster = culprit_portable_roster::builtin_roster();
    let route = SessionActionRoute { connection: "staging".into(), revision: culprit_model::plan::digest(b"route") };
    let row: Session = serde_json::from_value(serde_json::json!({
        "id": "42", "state": "active", "action_target": target
    }))
    .unwrap();
    let original = LiveState {
        finished: Default::default(),
        activity_census: None,
        session_census: None,
        notes: vec![],
        taken_at: "2026-11-15T12:00:01Z".into(),
        sessions: vec![row.clone()],
        waits: vec![],
        session_actions: vec![SessionAction::Cancel, SessionAction::Terminate],
        session_actions_note: None,
        session_action_route: Some(route.clone()),
        blocking: None,
    };
    let request = original.action_request_in("42", SessionAction::Cancel, &roster).unwrap();
    assert_eq!(request.route, route);
    assert_eq!(request.target, row.action_target.clone().unwrap());
    assert!(original.action_request_in("43", SessionAction::Cancel, &roster).is_err());
    for change in 0..5 {
        let mut live = original.clone();
        match change {
            0 => live.sessions.push(row.clone()),
            1 => live.sessions[0].action_target = None,
            2 => live.session_action_route = None,
            3 => live.session_actions.clear(),
            _ => live.sessions[0].id = "another-actor".into(),
        }
        let selected = live.sessions[0].id.clone();
        assert!(live.action_request_in(&selected, SessionAction::Cancel, &roster).is_err(), "change {change}");
    }
}
