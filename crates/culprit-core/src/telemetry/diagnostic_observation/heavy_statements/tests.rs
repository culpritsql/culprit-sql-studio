use super::{Baseline, HeavyStatementEvidence, MOST_ROWS, can_change_incidents, invalid, signal};
use crate::telemetry::{
    CollectionDescription, DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticObservationUpdate, DiagnosticOriginalRow,
    DiagnosticRecoveryProof, DiagnosticReport, ExportedRecord, OriginalEvidence, SourceObservation, TelemetryRecord,
    read_context,
};
use culprit_checks::{
    following::is_unseen_for_long,
    ledger::{Ledger, hours_to_follow},
    query_family::recorded::TEXT_RULES,
};
use culprit_model::{
    CaptureIdentity, CaptureRevision, Counter, Digest, NativeIdentity, NativeQueryIdentity, Result, SourceContinuity,
    TelemetryInterval, UtcInstant,
    cause::CauseSubject,
    derived_diagnosis::CollectedQueryPopulation,
    ledger::{Covered, HourPage, LedgerKey, LedgerMeasure, LedgerValue, UtcHour},
    locate_error,
    runtime_measurement::{
        NativeDefinitionReference, NativeMeasurementKey, RuntimeMeasurement, RuntimeMetric, RuntimeMetricKey,
        RuntimeMetricUnit, StatementReferences,
    },
    workload::{
        RuntimePopulationMembership,
        family::{StatementId, WorkExtent},
        heavy::{FinishedHour, HeavyMeasure, HeavyStatement, HeavyWork, ReadPart},
        share::WorkMeasure,
    },
};
use culprit_protocol::{
    CollectionTarget, DiagnosisRefusal, DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef,
    DiagnosticLifecycle, QueryHistoryDescription, QueryHistoryPopulationBinding, QueryHistoryPopulationBindingEntry,
    QueryIdGeneration, RecordedHour, SourcePartition,
    diagnostic_revision::{Absence, Miss, Recurrence},
    query_definitions::NativeDefinitionIdentity,
    runtime_population::{NativeRuntimePopulation, NativeRuntimePopulationCatalog},
};
use std::collections::BTreeMap;

mod counters;
mod failures;

const NOW: &str = "2020-01-02T00:00:00Z";
const ORDERS: &str = "0123456789ABCDEF";
const STOCK: &str = "FEDCBA9876543210";

/// The first hour of the day has the number 0.
fn hour_of_day(number: i64) -> UtcHour {
    UtcHour(UtcHour::containing(&UtcInstant::parse("2020-01-01T00:00:00Z").unwrap()).0 + number)
}

fn minute(number: i64, minute: i64) -> UtcInstant {
    let start = hour_of_day(number).start().unwrap().datetime();
    UtcInstant::parse(&(start + chrono::TimeDelta::minutes(minute)).to_rfc3339()).unwrap()
}

fn query(id: &str, hash: &str) -> NativeQueryIdentity {
    let qualifiers = [
        ("context_settings_id".into(), "5".into()),
        ("object_id".into(), "0".into()),
        ("query_hash".into(), hash.into()),
        ("initial_compile_at".into(), "2020-01-01T00:00:00.000000000Z".into()),
    ];
    NativeQueryIdentity { query_id: id.into(), qualifiers: qualifiers.into() }
}

fn heavy(number: i64, hash: &str, queries: &[&str], is_unusual: bool) -> HeavyStatement {
    HeavyStatement {
        statement: StatementId::HashOnly { hash: hash.into(), schema: None },
        text_rules: TEXT_RULES,
        hour: hour_of_day(number).start().unwrap(),
        so_far: None,
        queries: queries.iter().map(|id| query(id, hash)).collect(),
        work: vec![HeavyWork {
            measure: HeavyMeasure::Elapsed,
            own: 600,
            whole: 1_000,
            extent: WorkExtent::Exact,
            highest_before: 10,
            hours_read: 24,
            last: None,
            is_unusual,
        }],
    }
}

/// One capture of an hour of the query history.
struct Captured {
    source: CollectionDescription,
    input: DiagnosticCaptureRef,
    rows: Vec<(DiagnosticEvidenceRef, TelemetryRecord)>,
    recorded: RecordedHour,
}

/// Each row is one plan of a query, with the time of one of its ten runs.
fn captured(number: i64, rows: &[(NativeQueryIdentity, f64)], heavy: Vec<HeavyStatement>) -> Captured {
    captured_from(QueryIdGeneration::InTarget, number, rows, heavy)
}

fn captured_from(
    query_ids: QueryIdGeneration,
    number: i64,
    rows: &[(NativeQueryIdentity, f64)],
    heavy: Vec<HeavyStatement>,
) -> Captured {
    captured_part(query_ids, number, (0, 60), rows, heavy)
}

/// From one minute of the hour to another.
fn captured_part(
    query_ids: QueryIdGeneration,
    number: i64,
    minutes: (i64, i64),
    rows: &[(NativeQueryIdentity, f64)],
    heavy: Vec<HeavyStatement>,
) -> Captured {
    captured_on(None, query_ids, number, minutes, rows, heavy)
}

/// The part of an hour that one of the two servers of this database ran.
fn captured_on(
    server: Option<&str>,
    query_ids: QueryIdGeneration,
    number: i64,
    (from, until): (i64, i64),
    rows: &[(NativeQueryIdentity, f64)],
    heavy: Vec<HeavyStatement>,
) -> Captured {
    let servers: &[&str] = if server.is_some() { &["one", "other"] } else { &[] };
    let population = |server: &str| NativeIdentity::new(server);
    let bindings = servers.iter().map(|server| QueryHistoryPopulationBindingEntry {
        population: population(server),
        qualifiers: [("server".into(), (*server).into())].into(),
    });
    let population_binding = match server {
        Some(_) => QueryHistoryPopulationBinding::Dimensions { bindings: bindings.collect() },
        None => QueryHistoryPopulationBinding::Unpartitioned,
    };
    let mut owner = read_context();
    let CollectionTarget::Database(database) = &mut owner.target else { panic!("a database") };
    database.incarnation = (query_ids == QueryIdGeneration::InTarget).then(|| "shop-incarnation".into());
    let at = |number| hour_of_day(number).start().unwrap();
    (owner.observed_from, owner.observed_until) =
        (at(number + 1).to_string(), at(number + 1).to_string().replace(":00:00", ":01:00"));
    let source = CollectionDescription {
        target: owner.target.clone(),
        partition: SourcePartition::Target,
        source: culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::QueryHistory(QueryHistoryDescription {
            interval: TelemetryInterval {
                native_id: number.to_string(),
                from: minute(number, from).to_string(),
                until: minute(number, until).to_string(),
            },
            recording: culprit_protocol::IntervalRecording::Throughout,
            query_ids,
            acquisition_owner: Some(Box::new(owner)),
            population_catalog: Some(NativeRuntimePopulationCatalog {
                source: "replicas".into(),
                membership: RuntimePopulationMembership::NativeCatalog,
                partitioned: server.is_some(),
                requires_selection: false,
                populations: servers
                    .iter()
                    .map(|server| NativeRuntimePopulation {
                        identity: population(server),
                        native_properties: BTreeMap::new(),
                    })
                    .collect(),
            }),
            population_binding,
            waits: None,
            unlisted: vec![],
            dimensions: server
                .map(|_| ("server".into(), servers.iter().map(|server| (*server).into()).collect()))
                .into_iter()
                .collect(),
            native_properties: Default::default(),
        }),
    };
    let sequence = (number * 60 + until).to_string();
    let revision = Some(CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence });
    let capture = CaptureIdentity { observation_id: format!("hour-{number}-{until}"), revision };
    let input = DiagnosticCaptureRef {
        capture: capture.clone(),
        manifest_sha256: Digest::sha256(format!("{number} {until}").as_bytes()).into_string().into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    let roster = culprit_portable_roster::builtin_roster();
    let engine = crate::test_support::engine(&roster, &source.target.engine());
    let rows = rows.iter().enumerate().map(|(index, (query, average))| {
        let plan = (index + 1).to_string();
        let native = NativeIdentity::new(plan.as_str()).qualified("plan_id", plan).qualified("execution_type", "0");
        let record = TelemetryRecord::QueryRuntime(RuntimeMeasurement {
            key: NativeMeasurementKey {
                native: server.into_iter().fold(native, |native, server| native.qualified("server", server)),
                references: StatementReferences {
                    query: Some(NativeDefinitionReference {
                        native: query.native(),
                        definition_id: Some(query.definition_id(&source).unwrap()),
                    }),
                    plan: None,
                },
                cohort: None,
            },
            executions: Counter::new(10),
            metrics: vec![RuntimeMetric::average(
                RuntimeMetricKey::Duration,
                RuntimeMetricUnit::Milliseconds,
                *average,
            )],
            page_server_reads: None,
            is_forced: None,
            first_execution_at: None,
            last_execution_at: None,
        });
        let exported = ExportedRecord::new_in(&source, &capture, record.clone(), engine).unwrap();
        let reference =
            DiagnosticEvidenceRef::from_export(&source, &input.manifest_sha256, &exported, index as u32).unwrap();
        (reference, record)
    });
    let rows = rows.collect();
    let history = server.map_or(CollectedQueryPopulation::Unpartitioned, |server| {
        CollectedQueryPopulation::Population { identity: population(server) }
    });
    let recorded = RecordedHour { heavy, ..RecordedHour::new(history, at(number), minute(number, until)) };
    Captured { source, input, rows, recorded }
}

impl Captured {
    fn evidence(&self) -> Result<HeavyStatementEvidence<'_>> {
        let rows = self.rows.iter().map(|(reference, record)| DiagnosticOriginalRow { reference, record });
        HeavyStatementEvidence::new(&self.source, &self.input, &rows.collect::<Vec<_>>(), &self.recorded)
    }

    fn observe(&self, previous: Option<&DiagnosticCheckpoint>) -> Option<DiagnosticObservationUpdate> {
        let hour = UtcHour::containing(&self.recorded.hour);
        self.evidence().unwrap().observe(previous, &quiet_since_two(hour), NOW).unwrap()
    }
}

/// Only the statement of the orders was busy, and not any more from the third hour of the day on.
fn quiet_since_two(last: UtcHour) -> Ledger {
    quiet_in((hour_of_day(2).0..=last.0).collect(), last)
}

fn quiet_in(hours: Vec<i64>, last: UtcHour) -> Ledger {
    let whole =
        LedgerKey { subject: CauseSubject::Database, by: None, measure: LedgerMeasure::Work(WorkMeasure::Elapsed) };
    let page = |hour: i64| HourPage {
        scope: "database-1".into(),
        source: "history".into(),
        hour: UtcHour(hour),
        epoch: "first".into(),
        text_rules: Some(TEXT_RULES),
        read_at: UtcInstant::parse(NOW).unwrap(),
        input: Digest::sha256(&hour.to_le_bytes()),
        covered: Covered::whole(),
        skipped: false,
        measured: [whole.measure].into(),
        entries: [(whole.clone(), LedgerValue::Sum { amount: 1_000_000.0, extent: WorkExtent::Exact })].into(),
        left_out: BTreeMap::new(),
        partly_listed: Default::default(),
        large_so_far: Default::default(),
        matching_calls: BTreeMap::new(),
        plans: BTreeMap::new(),
        followed: BTreeMap::new(),
        events: BTreeMap::new(),
    };
    Ledger::of(hours.into_iter().map(page), hours_to_follow(last))
}

/// The first hour, with the statement of the orders under two queries.
fn opened() -> Captured {
    let rows = [(query("3", ORDERS), 10_000.0), (query("4", ORDERS), 50_000.0), (query("5", STOCK), 90_000.0)];
    captured(0, &rows, vec![heavy(0, ORDERS, &["4", "3"], true)])
}

fn quiet(number: i64) -> Captured {
    captured(number, &[(query("5", STOCK), 90_000.0)], vec![])
}

#[test]
fn the_hour_opens_one_incident_with_the_rows_of_the_statement() {
    let hour = opened();
    let update = hour.observe(None).unwrap();
    let [revision] = update.revisions.as_slice() else { panic!("one incident") };
    let episode = &revision.episode;
    assert_eq!(episode.signal.heavy_statement(), Some(&hour.recorded.heavy[0]));
    assert_eq!((&episode.first, &episode.first_seen_at), (&hour.rows[1].0, &hour_of_day(1).start().unwrap()));
    let Some(DiagnosticReport::OriginalObservation { observation, peers, left_out: 0, definitions, .. }) =
        &episode.report
    else {
        panic!("its rows")
    };
    assert!(definitions.is_empty(), "the same capture has its text");
    assert_eq!((observation, peers.as_slice()), (&hour.rows[1].0, [hour.rows[0].0.clone()].as_slice()));
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Recorded);
    let evidence = hour.evidence().unwrap();
    assert!(evidence.starts_episode(episode).unwrap() && evidence.matches_episode(episode));
    assert!(episode.was_last_seen_in(&hour.source));
}

#[test]
fn the_same_incident_goes_on_and_ends_after_three_quiet_hours() {
    let first = opened().observe(None).unwrap();
    // In this hour so much is no longer unusual, but it's still a large part.
    let again = captured(1, &[(query("4", ORDERS), 60_000.0)], vec![heavy(1, ORDERS, &["4"], false)]);
    let second = again.observe(Some(&first.checkpoint)).unwrap();
    let [revision] = second.revisions.as_slice() else { panic!("one incident") };
    assert_eq!(revision.episode.id, first.revisions[0].episode.id);
    assert_eq!(revision.episode.signal, first.revisions[0].episode.signal);
    assert_eq!(revision.episode.last_seen_at, hour_of_day(2).start().unwrap());
    let evidence = again.evidence().unwrap();
    assert!(evidence.matches_episode(&revision.episode) && !evidence.starts_episode(&revision.episode).unwrap());

    assert!(quiet(3).observe(Some(&second.checkpoint)).is_none(), "two quiet hours aren't enough");
    let last = quiet(4);
    let ended = last.observe(Some(&second.checkpoint)).unwrap();
    let [revision] = ended.revisions.as_slice() else { panic!("one incident") };
    assert_eq!(revision.episode.lifecycle, DiagnosticLifecycle::Resolved);
    let proof = revision.episode.recovery.as_ref().unwrap();
    assert_eq!(
        *proof,
        DiagnosticRecoveryProof::QuietHours {
            capture: last.input.clone(),
            since: hour_of_day(2).start().unwrap(),
            until: hour_of_day(5).start().unwrap(),
        }
    );
    assert_eq!(ended.checkpoint.episodes, std::slice::from_ref(&revision.episode), "it can still come back");
    assert!(last.evidence().unwrap().confirms_recovery(&revision.episode, proof));
    assert!(!quiet(3).evidence().unwrap().confirms_recovery(&revision.episode, proof), "another hour");
    assert!(!revision.episode.was_last_seen_in(&last.source));
}

#[test]
fn a_restored_database_ends_the_incidents_of_the_one_before() {
    let of = |id: &str, number, minutes: f64| {
        let known = QueryIdGeneration::Known { id: id.into() };
        captured_from(known, number, &[(query("4", ORDERS), minutes)], vec![heavy(number, ORDERS, &["4"], true)])
    };
    let first = of("before", 0, 60_000.0).observe(None).unwrap();
    let before = &first.revisions[0].episode;
    let after = of("after", 1, 70_000.0);
    assert!(can_change_incidents(Some(&first.checkpoint), &after.recorded, &quiet_in(vec![], hour_of_day(1))));
    let restored = after.observe(Some(&reopened(&first.checkpoint))).unwrap();
    let closed = restored.revisions.iter().find(|revision| revision.episode.id == before.id).unwrap();
    let proof =
        DiagnosticRecoveryProof::HistoryReplaced { capture: after.input.clone(), at: hour_of_day(2).start().unwrap() };
    assert_eq!(
        (closed.episode.lifecycle, closed.episode.recovery.as_ref()),
        (DiagnosticLifecycle::Resolved, Some(&proof))
    );
    assert!(closed.episode.is_valid() && closed.check_predecessor(Some(before)).is_ok());
    assert!(after.evidence().unwrap().confirms_recovery(before, &proof));
    assert!(before.matches_recovery_header(&proof, &after.source, &after.input, None));
    // The same work has an incident of its own, because its queries have other IDs now.
    let [open] = restored.checkpoint.episodes.as_slice() else { panic!("only the new one stays") };
    assert_ne!(open.id, before.id);
    assert_eq!((open.lifecycle, &open.recurrence), (DiagnosticLifecycle::Active, &None));

    // The same database goes on as before.
    let same = of("before", 1, 70_000.0);
    assert!(!same.evidence().unwrap().confirms_recovery(before, &proof));
    assert!(!before.matches_recovery_header(&proof, &same.source, &after.input, None));
    let [revision] = &same.observe(Some(&first.checkpoint)).unwrap().revisions[..] else { panic!("one incident") };
    assert_eq!((&revision.episode.id, revision.episode.lifecycle), (&before.id, DiagnosticLifecycle::Active));
}

#[test]
fn an_hour_from_before_the_restore_ends_nothing_that_came_after_it() {
    let of = |id: &str, number, heavy| {
        captured_from(QueryIdGeneration::Known { id: id.into() }, number, &[(query("4", ORDERS), 60_000.0)], heavy)
    };
    let new = of("after", 5, vec![heavy(5, ORDERS, &["4"], true)]).observe(None).unwrap();
    assert!(of("before", 1, vec![]).observe(Some(&new.checkpoint)).is_none());
    // Without an ID of the database, nobody knows whether these are the same queries.
    let unknown =
        captured_from(QueryIdGeneration::Unknown { refusal: None }, 6, &[(query("4", ORDERS), 60_000.0)], vec![]);
    assert!(unknown.evidence().is_err());
}

#[test]
fn an_incident_that_breaks_a_rule_costs_the_others_of_its_hour_nothing() {
    let busy = |number| {
        let rows = [(query("4", ORDERS), 50_000.0), (query("5", STOCK), 90_000.0)];
        captured(number, &rows, vec![heavy(number, ORDERS, &["4"], true), heavy(number, STOCK, &["5"], true)])
    };
    // The step of the orders breaks a rule. For the stock there's nothing new.
    let without_orders = |hour: &Captured, previous: Option<&DiagnosticCheckpoint>, sees_stock: bool| {
        let scope = hour.evidence().unwrap().history.scope().clone();
        let mut batch = Baseline::admit(previous, &[], &scope, &hour.input, &hour.recorded.until, NOW).unwrap();
        let [orders, stock] = [0, 1].map(|at| {
            let (heavy, row) = (&hour.recorded.heavy[at], &hour.rows[at].0);
            let mut open = previous.into_iter().flat_map(|checkpoint| &checkpoint.episodes);
            let open = open.find(|episode| episode.signal.is_about(heavy)).map(|episode| episode.signal.clone());
            (open.unwrap_or_else(|| signal(heavy.clone(), row)), row)
        });
        assert!(!batch.observe(&orders.0, orders.1, |_, _| Err(locate_error!(invalid()))).unwrap());
        assert!(!sees_stock || batch.observe(&stock.0, stock.1, |_, _| Ok(())).unwrap());
        batch.review_absences(is_unseen_for_long, |_| Some(Absence { miss: Miss::Open, issue: None }));
        batch.finish().unwrap()
    };
    let hour = busy(0);
    let both = hour.observe(None).unwrap();
    let of_orders = |episode: &&DiagnosticEpisode| episode.signal.is_about(&hour.recorded.heavy[0]);
    let orders = both.checkpoint.episodes.iter().find(of_orders).unwrap();
    let is_refused = |refusals: &[DiagnosisRefusal]| matches!(refusals, [DiagnosisRefusal::Unfollowed { incident, rule: Some(_), .. }] if *incident == orders.id);

    let update = without_orders(&hour, None, true);
    assert!(is_refused(&update.refusals), "{:?}", update.refusals);
    let [stock] = update.checkpoint.episodes.as_slice() else { panic!("the other one opens") };
    assert!(stock.signal.is_about(&hour.recorded.heavy[1]) && stock.is_valid());

    let update = without_orders(&busy(1), Some(&both.checkpoint), false);
    assert!(is_refused(&update.refusals), "{:?}", update.refusals);
    let [missed] = update.revisions.as_slice() else { panic!("only the one that nobody saw") };
    assert_eq!((&missed.episode.id, missed.episode.lifecycle), (&stock.id, DiagnosticLifecycle::Uncertain));
    assert_eq!(update.checkpoint.episodes.iter().find(of_orders), Some(orders), "nothing says that it's over");
}

/// The first hour opened the incident, and the hours from the third to the fifth ended it.
fn over() -> DiagnosticObservationUpdate {
    let first = opened().observe(None).unwrap();
    let ended = quiet(4).observe(Some(&first.checkpoint)).unwrap();
    let (before, after) = (&first.revisions[0].episode, &ended.revisions[0].episode);
    assert_eq!(after.lifecycle, DiagnosticLifecycle::Resolved);
    assert!(before.goes_on() && !after.goes_on());
    assert!(before.retained_in_checkpoint() && after.retained_in_checkpoint(), "it can come back");
    ended
}

/// The hour has the statement of the orders again, and the ledger says when it was quiet after that.
fn again(number: i64, previous: &DiagnosticCheckpoint) -> Option<DiagnosticObservationUpdate> {
    let hour = captured(number, &[(query("4", ORDERS), 60_000.0)], vec![heavy(number, ORDERS, &["4"], true)]);
    let ledger = quiet_in(vec![], hour_of_day(number));
    hour.evidence().unwrap().observe(Some(previous), &ledger, "2020-02-01T00:00:00Z").unwrap()
}

/// As it is after a restart.
fn reopened(checkpoint: &DiagnosticCheckpoint) -> DiagnosticCheckpoint {
    serde_json::from_str(&serde_json::to_string(checkpoint).unwrap()).unwrap()
}

#[test]
fn an_incident_that_comes_back_within_a_day_is_the_same_one() {
    let ended = over();
    let before = &ended.revisions[0].episode;
    // The quiet hours began with the third hour of the day, and 24 hours later is still within a day.
    for number in [5, 26] {
        let back = again(number, &reopened(&ended.checkpoint)).unwrap();
        let [revision] = back.revisions.as_slice() else { panic!("one incident") };
        let episode = &revision.episode;
        assert_eq!((&episode.id, &episode.first, &episode.signal), (&before.id, &before.first, &before.signal));
        assert_eq!(episode.first_seen_at, before.first_seen_at);
        assert_eq!((episode.lifecycle, &episode.recovery), (DiagnosticLifecycle::Active, &None));
        assert_eq!(revision.previous_revision, Some(before.revision));
        assert_eq!(episode.last_seen_at, hour_of_day(number + 1).start().unwrap());
        assert_eq!(episode.came_back_at(), Some(&hour_of_day(number).start().unwrap()));
        let Some(Recurrence::Statement(returned)) = &episode.recurrence else { panic!("its pause") };
        let from = hour_of_day(2).start().unwrap();
        assert_eq!((returned.times, &returned.pauses[0].from, &returned.earlier), (1, &from, &None));
        assert!(revision.check_predecessor(Some(before)).is_ok());
        assert!(episode.is_valid() && back.checkpoint.episodes == [episode.clone()]);
    }
}

#[test]
fn an_incident_that_came_back_ends_only_with_new_quiet_hours() {
    let back = again(6, &over().checkpoint).unwrap();
    let follow = |number: i64, hours: &[i64]| {
        let ledger = quiet_in(hours.iter().map(|hour| hour_of_day(*hour).0).collect(), hour_of_day(number));
        quiet(number).evidence().unwrap().observe(Some(&back.checkpoint), &ledger, NOW).unwrap()
    };
    assert!(follow(8, &[2, 3, 4, 7, 8]).is_none(), "the hours of the pause don't count again");
    let ended = follow(9, &[2, 3, 4, 7, 8, 9]).unwrap();
    let quiet = ended.revisions[0].episode.quiet_hours().unwrap();
    assert_eq!((quiet.from, quiet.until), (hour_of_day(7).start().unwrap(), hour_of_day(10).start().unwrap()));
    // The second pause is added to the first one.
    let twice = again(12, &ended.checkpoint).unwrap();
    let Some(Recurrence::Statement(returned)) = &twice.revisions[0].episode.recurrence else { panic!("its pauses") };
    assert_eq!((returned.times, returned.pauses.len()), (2, 2));
}

/// It started in the first hour of a day, and the hours of that day are closed ten days later.
#[test]
fn an_open_incident_says_when_its_level_became_normal() {
    let first = opened().observe(None).unwrap();
    let at_hour = |number, previous: &DiagnosticCheckpoint| {
        let update = again(number, previous).unwrap();
        (update.revisions[0].episode.clone(), update.checkpoint)
    };
    let (before, _) = at_hour(10 * 24 + 23, &first.checkpoint);
    assert_eq!(before.normal_by_now(), None);
    let (long, checkpoint) = at_hour(11 * 24, &first.checkpoint);
    assert_eq!((&long.id, long.lifecycle), (&before.id, DiagnosticLifecycle::Active));
    let said = long.normal_by_now().unwrap().render();
    assert!(said.contains("since 2020-01-01") && said.contains("its normal level by now"), "{said}");
    // Once it's over, nothing about it is normal any more, and after a pause the time starts again.
    let quiet_hours = |from: i64| {
        let ledger = quiet_in((from..from + 3).map(|hour| hour_of_day(hour).0).collect(), hour_of_day(from + 2));
        quiet(from + 2).evidence().unwrap().observe(Some(&checkpoint), &ledger, "2020-02-01T00:00:00Z").unwrap()
    };
    let ended = quiet_hours(11 * 24 + 1).unwrap();
    let over = &ended.revisions[0].episode;
    assert_eq!((over.lifecycle, over.normal_by_now()), (DiagnosticLifecycle::Resolved, None));
    let (back, _) = at_hour(11 * 24 + 8, &ended.checkpoint);
    assert_eq!((&back.id, back.normal_by_now()), (&long.id, None));
}

#[test]
fn an_incident_after_more_than_a_day_is_another_one_that_names_the_first() {
    let ended = over();
    let before = &ended.revisions[0].episode;
    let later = again(27, &reopened(&ended.checkpoint)).unwrap();
    let [revision] = later.revisions.as_slice() else { panic!("one incident") };
    assert_ne!(revision.episode.id, before.id);
    assert_eq!((revision.previous_revision, revision.episode.came_back_at()), (None, None));
    let Some(Recurrence::Statement(returned)) = &revision.episode.recurrence else { panic!("the earlier one") };
    let earlier = returned.earlier.as_ref().unwrap();
    assert_eq!((&earlier.id, &earlier.last_seen_at), (&before.id, &before.last_seen_at));
    assert!(returned.times == 0 && revision.episode.is_valid());
    // Days later only its name is left.
    let ids = |update: &DiagnosticObservationUpdate| {
        update.checkpoint.episodes.iter().map(|episode| episode.id.clone()).collect::<Vec<_>>()
    };
    let much_later = again(80, &ended.checkpoint).unwrap();
    assert_eq!(ids(&much_later), [much_later.revisions[0].episode.id.clone()]);
    assert_eq!(much_later.checkpoint.ended[0].id, before.id);
}

#[test]
fn an_hour_of_the_pause_that_was_read_late_opens_nothing() {
    let ended = over();
    assert!(again(3, &ended.checkpoint).is_none());
    assert!(again(1, &ended.checkpoint).is_none(), "an hour before the pause");
}

#[test]
fn another_statement_does_not_bring_it_back() {
    let ended = over();
    let hour = captured(6, &[(query("5", STOCK), 90_000.0)], vec![heavy(6, STOCK, &["5"], true)]);
    let ledger = quiet_in(vec![], hour_of_day(6));
    let update = hour.evidence().unwrap().observe(Some(&ended.checkpoint), &ledger, NOW).unwrap().unwrap();
    let [revision] = update.revisions.as_slice() else { panic!("one incident") };
    assert_ne!(revision.episode.id, ended.revisions[0].episode.id);
    assert_eq!(revision.episode.recurrence, None);
    assert_eq!(update.checkpoint.episodes.len(), 2);
    // The one that is over doesn't need a look at each new hour.
    assert!(!can_change_incidents(Some(&ended.checkpoint), &quiet(6).recorded, &quiet_since_two(hour_of_day(6))));
}

#[test]
fn an_incident_belongs_to_the_state_of_the_database_that_its_queries_are_from() {
    let from = |query_ids, number| {
        let rows = [(query("4", ORDERS), 50_000.0)];
        captured_from(query_ids, number, &rows, vec![heavy(number, ORDERS, &["4"], true)])
    };
    let known = |id: &str| QueryIdGeneration::Known { id: id.into() };
    let first = from(known("before the restore"), 0).observe(None).unwrap();
    let opened = &first.revisions[0].episode;
    assert_eq!(opened.scope.native_epoch.as_deref(), Some("before the restore"));
    let again = from(known("before the restore"), 1).observe(Some(&first.checkpoint)).unwrap();
    assert_eq!(again.revisions[0].episode.id, opened.id);

    let restored = from(known("after the restore"), 1).observe(Some(&first.checkpoint)).unwrap();
    let [open] = restored.checkpoint.episodes.as_slice() else { panic!("only the incident of the restored database") };
    assert_ne!(open.id, opened.id, "query 4 may be another one by now");

    let nameless = from(QueryIdGeneration::Unknown { refusal: None }, 0);
    assert!(nameless.evidence().is_err(), "nobody could say which later hour is about the same query");
}

/// Query Store was cleared between the two hours. That changes nothing about the database, but query 4 is another one.
#[test]
fn an_incident_never_goes_on_with_another_statement_that_has_its_query_number() {
    let first = opened().observe(None).unwrap();
    let incident = &first.revisions[0].episode;
    let rows = [(query("4", STOCK), 50_000.0)];
    let cleared = captured(1, &rows, vec![heavy(1, STOCK, &["4"], true)]).observe(Some(&first.checkpoint)).unwrap();
    let [revision] = cleared.revisions.as_slice() else { panic!("only the incident of the other statement") };
    assert_ne!(revision.episode.id, incident.id);
    assert!(cleared.checkpoint.episodes.contains(incident), "the first one is still as that hour left it");
}

#[test]
fn an_hour_that_was_read_late_changes_nothing() {
    let later = captured(1, &[(query("4", ORDERS), 60_000.0)], vec![heavy(1, ORDERS, &["4"], true)]);
    let known = later.observe(None).unwrap();
    assert!(opened().observe(Some(&known.checkpoint)).is_none());
}

#[test]
fn only_an_unusual_hour_or_an_open_incident_needs_a_look_at_the_capture() {
    let ledger = quiet_since_two(hour_of_day(1));
    let usual = captured(0, &[(query("3", ORDERS), 1.0)], vec![heavy(0, ORDERS, &["3"], false)]);
    assert!(usual.observe(None).is_none());
    assert!(!can_change_incidents(None, &usual.recorded, &ledger));
    assert!(can_change_incidents(None, &opened().recorded, &ledger));
    let open = opened().observe(None).unwrap().checkpoint;
    assert!(can_change_incidents(Some(&open), &quiet(1).recorded, &ledger));
    // An open incident of another replica doesn't count.
    let history = CollectedQueryPopulation::Population { identity: NativeIdentity::new("2") };
    assert!(!can_change_incidents(Some(&open), &RecordedHour { history, ..quiet(1).recorded }, &ledger));
}

#[test]
fn a_statement_without_rows_in_the_capture_is_refused() {
    let rows = [(query("4", STOCK), 50_000.0)];
    assert!(captured(0, &rows, vec![heavy(0, ORDERS, &["4"], true)]).evidence().is_err(), "another hash");
    let other_hour = captured(0, &[(query("4", ORDERS), 1.0)], vec![heavy(1, ORDERS, &["4"], true)]);
    assert!(other_hour.evidence().is_err());
    let mut moved = opened();
    moved.recorded.hour = hour_of_day(1).start().unwrap();
    assert!(moved.evidence().is_err());
    let mut shorter = opened();
    shorter.recorded.until = minute(0, 40);
    assert!(shorter.evidence().is_err(), "the capture has more of the hour");
}

#[test]
fn only_the_costliest_rows_are_named() {
    let rows: Vec<_> = (0..20).map(|number| (query("4", ORDERS), f64::from(number))).collect();
    let hour = captured(0, &rows, vec![heavy(0, ORDERS, &["4"], true)]);
    let named = &hour.evidence().unwrap().rows[0];
    let costliest: Vec<_> = hour.rows.iter().rev().take(MOST_ROWS).map(|(reference, _)| reference.clone()).collect();
    assert_eq!(named.measured, costliest);
    assert!(named.definitions.is_empty(), "its text is in the same capture");
}

/// The statement of the orders is large in this part of the hour, which began with the hour.
fn running(number: i64, until: i64, is_unusual: bool) -> Captured {
    let seconds = until as u32 * 60;
    let so_far = Some(ReadPart { from: minute(number, 0), until: minute(number, until), seconds });
    let heavy = HeavyStatement { so_far, ..heavy(number, ORDERS, &["4"], is_unusual) };
    let rows = [(query("4", ORDERS), 60_000.0)];
    captured_part(QueryIdGeneration::InTarget, number, (until - 5, until), &rows, vec![heavy])
}

/// The last minutes of the hour, in which the statement of the orders didn't run. It had 600 of 3,000 seconds in the end.
fn end_of(number: i64) -> Captured {
    let rows = [(query("5", STOCK), 90_000.0)];
    let mut hour = captured_part(QueryIdGeneration::InTarget, number, (55, 60), &rows, vec![]);
    let HeavyStatement { statement, text_rules, work, .. } = heavy(number, ORDERS, &["4"], true);
    let work = work.into_iter().map(|work| HeavyWork { whole: 3_000, ..work }).collect();
    hour.recorded.finished = vec![FinishedHour { statement, text_rules, work }];
    hour
}

#[test]
fn an_incident_opens_while_its_hour_goes_on_and_gets_the_final_numbers_at_its_end() {
    let first = running(0, 20, true).observe(None).unwrap();
    let opened = &first.revisions[0].episode;
    assert_eq!((&opened.first_seen_at, &opened.last_seen_at), (&minute(0, 20), &minute(0, 20)));
    assert!(running(0, 20, true).evidence().unwrap().starts_episode(opened).unwrap());
    assert!(!running(0, 25, true).evidence().unwrap().starts_episode(opened).unwrap());
    // The next reads of this hour say nothing new.
    let checkpoint = reopened(&first.checkpoint);
    assert!(running(0, 25, true).observe(Some(&checkpoint)).is_none());

    let end = end_of(0);
    let last = end.observe(Some(&checkpoint)).unwrap();
    let [revision] = last.revisions.as_slice() else { panic!("one incident") };
    let episode = &revision.episode;
    assert_eq!((&episode.id, &episode.first, &episode.signal), (&opened.id, &opened.first, &opened.signal));
    assert_eq!((episode.lifecycle, &episode.last_seen_at), (DiagnosticLifecycle::Active, &minute(0, 20)));
    assert_eq!((episode.whole_hour[0].own, episode.whole_hour[0].whole), (600, 3_000));
    assert!(episode.is_valid() && revision.check_predecessor(Some(opened)).is_ok());
    let evidence = end.evidence().unwrap();
    assert!(evidence.confirms_whole_hour(episode) && !evidence.confirms_whole_hour(opened));
    let mut other = episode.clone();
    other.whole_hour[0].own = 601;
    assert!(!evidence.confirms_whole_hour(&other));
    assert!(!end_of(1).evidence().unwrap().confirms_whole_hour(episode));
    // Read again, it changes nothing.
    assert!(end_of(0).observe(Some(&last.checkpoint)).is_none());
}

#[test]
fn an_incident_that_is_still_large_at_the_end_of_its_hour_was_seen_until_then() {
    let first = running(0, 20, true).observe(None).unwrap();
    let rows = [(query("4", ORDERS), 60_000.0)];
    let heavy = heavy(0, ORDERS, &["4"], true);
    let mut end = captured_part(QueryIdGeneration::InTarget, 0, (55, 60), &rows, vec![heavy.clone()]);
    let HeavyStatement { statement, text_rules, work, .. } = heavy;
    end.recorded.finished = vec![FinishedHour { statement, text_rules, work }];
    let last = end.observe(Some(&first.checkpoint)).unwrap();
    let [revision] = last.revisions.as_slice() else { panic!("one incident") };
    assert_eq!((revision.episode.last_seen_at.clone(), revision.episode.whole_hour.len()), (minute(0, 60), 1));
    assert!(
        end.evidence().unwrap().matches_episode(&revision.episode) && revision.episode.was_last_seen_in(&end.source)
    );
    // In the next hour, the first read that shows it is the one that counts.
    let next = running(1, 10, false).observe(Some(&last.checkpoint)).unwrap();
    assert_eq!(next.revisions[0].episode.last_seen_at, minute(1, 10));
    assert!(running(1, 15, false).observe(Some(&next.checkpoint)).is_none());
}

#[test]
fn only_an_incident_of_a_running_hour_has_final_numbers() {
    let whole = &opened().observe(None).unwrap().revisions[0].episode;
    let running = &running(0, 20, true).observe(None).unwrap().revisions[0].episode;
    let with_final = |episode: &DiagnosticEpisode| {
        let mut changed = episode.clone();
        changed.whole_hour = heavy(0, ORDERS, &["4"], true).work;
        changed.is_valid()
    };
    assert!(with_final(running) && !with_final(whole));
}

/// The fifth hour was the last quiet one, but only a read in the sixth found that out. So the statement can come back in
/// the sixth.
#[test]
fn the_pause_ends_with_the_last_quiet_hour_and_not_with_the_read_that_found_it() {
    let first = opened().observe(None).unwrap();
    let read = captured_part(QueryIdGeneration::InTarget, 5, (0, 10), &[(query("5", STOCK), 90_000.0)], vec![]);
    let hours = (2..5).map(|hour| hour_of_day(hour).0).collect();
    let ended = read.evidence().unwrap().observe(Some(&first.checkpoint), &quiet_in(hours, hour_of_day(5)), NOW);
    let ended = ended.unwrap().unwrap();
    let episode = &ended.revisions[0].episode;
    let quiet = episode.quiet_hours().unwrap();
    assert_eq!((quiet.from, quiet.until), (minute(2, 0), minute(5, 0)));
    assert!(read.evidence().unwrap().confirms_recovery(episode, episode.recovery.as_ref().unwrap()));
    let back = running(5, 30, true);
    let back = back.evidence().unwrap().observe(Some(&ended.checkpoint), &quiet_in(vec![], hour_of_day(5)), NOW);
    let [revision] = &back.unwrap().unwrap().revisions[..] else { panic!("one incident") };
    assert_eq!((&revision.episode.id, revision.episode.came_back_at()), (&episode.id, Some(&minute(5, 0))));
}

#[test]
fn a_statement_that_is_heavy_on_two_servers_has_one_incident() {
    let busy = |server, number, hash| {
        let (rows, heavy) = ([(query("3", hash), 60_000.0)], vec![heavy(number, hash, &["3"], true)]);
        captured_on(Some(server), QueryIdGeneration::InTarget, number, (0, 60), &rows, heavy)
    };
    let first = busy("one", 0, ORDERS).observe(None).unwrap().checkpoint;
    assert_eq!(first.episodes.len(), 1);
    assert!(busy("other", 0, ORDERS).observe(Some(&first)).is_none(), "it needs only one correction");
    let both = busy("other", 0, STOCK).observe(Some(&first)).unwrap().checkpoint;
    assert_eq!(both.episodes.len(), 2, "that is another statement");
    let idle = captured_on(Some("one"), QueryIdGeneration::InTarget, 4, (0, 60), &[], vec![]);
    let over = idle.observe(Some(&first)).unwrap().checkpoint;
    assert_eq!(over.episodes[0].lifecycle, DiagnosticLifecycle::Resolved);
    let later = busy("other", 5, ORDERS).observe(Some(&over)).unwrap().checkpoint;
    assert_eq!(later.episodes.len(), 2, "only the first server is quiet");
}
