//! What an engine says that it reads about a trouble is really asked about such an incident.
//!
//! The collector refuses a question that the engine doesn't declare. The other way round nothing happens: the declaration
//! looks like an investigation, and no incident ever comes to it.
use super::{DiagnosticEpisode, DiagnosticReport, DiagnosticSignal, Original, SourceReadQuestion, original};
use crate::facts::RequestWorkRules;
use crate::telemetry::{DiagnosticOriginalCondition, EngineSignal, ProviderIncident};
use culprit_check_kit::{
    incident_limit::{RepeatedFailure, Trouble as _},
    test_support::saved_cases,
};
use culprit_checks::work_share::incident::HourIncident;
use culprit_model::{ActivityKey, EngineId, workload::heavy::HeavyMeasure};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES, SQLITE, YUGABYTE};
use culprit_protocol::{
    ActivityCondition, CollectionTarget, SourcePartition,
    collector_fleet::ActivityPolicy,
    diagnostic_revision::{RecoveryBasis, RevisionSignal as _},
    recipes::{Opener, Questions, SharedTrigger, Trigger},
};
use std::collections::{BTreeMap, BTreeSet};

/// What such an incident looks like, whichever engine it is.
fn shared(trigger: SharedTrigger, key: &ActivityKey) -> DiagnosticSignal {
    let recorded = |condition| recorded(condition, key);
    let hour = |measure: HeavyMeasure| {
        let query = culprit_model::NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() };
        let mut opened = crate::test_support::failing_hour(query).0.heavy.remove(0);
        opened.work[0].measure = measure;
        recorded(DiagnosticOriginalCondition::HeavyStatement { opened: Box::new(opened) })
    };
    match trigger {
        SharedTrigger::LockWait => DiagnosticSignal::LockWait { key: key.clone(), head: None },
        SharedTrigger::LongRequest => DiagnosticSignal::Activity {
            key: key.clone(),
            condition: ActivityCondition::LongRunning,
            policy: ActivityPolicy::default(),
        },
        SharedTrigger::ClientWait => DiagnosticSignal::ClientResultOutput {
            key: key.clone(),
            statement_identity: Some(culprit_model::NativeIdentity::new("statement")),
            client: None,
        },
        SharedTrigger::Deadlock => recorded(DiagnosticOriginalCondition::DeadlockEvent),
        SharedTrigger::LoggedFailure => {
            let RepeatedFailure { error, statement } = RepeatedFailure { error: "701".into(), statement: None };
            recorded(DiagnosticOriginalCondition::RepeatedFailure { error, statement })
        }
        // An hour of a statement shows every other kind.
        _ => hour(HourIncident::all().find(|kind| kind.trigger == trigger).unwrap().looks_at[0]),
    }
}

fn recorded(condition: DiagnosticOriginalCondition, key: &ActivityKey) -> DiagnosticSignal {
    let native_key = culprit_protocol::NativeRecordIdentity::Activity(key.clone());
    DiagnosticSignal::OriginalObservation { condition, native_key }
}

/// The incidents that only this engine has, as its own package keeps an example of each.
fn own(engine: &EngineId, key: &ActivityKey) -> Vec<DiagnosticSignal> {
    macro_rules! examples {
        ($($file:literal as $read:expr),*) => {
            [$(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../engines/", $file)).lines().map($read).collect()),*]
                .into_iter()
                .flat_map(|all: Vec<DiagnosticSignal>| all)
                .collect()
        };
    }
    let signal = |line| DiagnosticSignal::Engine(serde_json::from_str::<EngineSignal>(line).unwrap());
    let condition = |line| {
        let saved = saved_cases(line).next().unwrap();
        recorded(serde_json::from_value(saved).unwrap(), key)
    };
    let incident = |line| {
        let incident = ProviderIncident::Engine(serde_json::from_str(line).unwrap());
        recorded(DiagnosticOriginalCondition::Provider { incident }, key)
    };
    match engine {
        engine if *engine == MSSQL => examples!(
            "mssql/knowledge/src/diagnostic_signal/saved.jsonl" as signal,
            "mssql/knowledge/src/diagnostic_signal/original/saved.jsonl" as condition,
            "mssql/knowledge/src/diagnostic_incident/saved.jsonl" as incident
        ),
        engine if *engine == POSTGRES => examples!(
            "postgres/knowledge/src/diagnostic_signal/saved.jsonl" as signal,
            "postgres/knowledge/src/diagnostic_incident/saved.jsonl" as incident
        ),
        engine if *engine == MYSQL => examples!("mysql/knowledge/src/diagnostic_incident/saved.jsonl" as incident),
        engine if *engine == YUGABYTE => {
            examples!("yugabyte/knowledge/src/diagnostic_incident/saved.jsonl" as incident)
        }
        engine if *engine == CLICKHOUSE => {
            examples!("clickhouse/knowledge/src/own_conditions/saved.jsonl" as condition)
        }
        _ => vec![],
    }
}

/// An example of each kind of incident that this engine can have.
fn of_every_kind(engine: &EngineId, key: &ActivityKey) -> impl Iterator<Item = DiagnosticSignal> {
    SharedTrigger::ALL.iter().map(|trigger| shared(*trigger, key)).chain(own(engine, key))
}

fn questions(engine: &EngineId) -> Questions {
    match engine {
        engine if *engine == MSSQL => culprit_mssql::capture_recipes::DECLARED_READS.questions,
        engine if *engine == POSTGRES => culprit_postgres_knowledge::reads::recipes::DECLARED_READS.questions,
        engine if *engine == MYSQL => culprit_mysql_knowledge::reads::capture::recipes::DECLARED_READS.questions,
        engine if *engine == YUGABYTE => culprit_yugabyte_knowledge::reads::recipes::DECLARED_READS.questions,
        engine if *engine == CLICKHOUSE => culprit_clickhouse_knowledge::reads::DECLARED_READS.questions,
        other => panic!("{other:?} has incidents, so its questions belong here"),
    }
}

fn asks_something(incident: &DiagnosticEpisode) -> bool {
    let follows = |question: SourceReadQuestion| {
        incident.has_question(question)
            && (question.nominate(incident).is_some() || question.origin(incident).is_some())
    };
    !incident.primary_questions().is_empty() || SourceReadQuestion::all().any(follows)
}

#[test]
fn an_incident_about_which_an_engine_reads_something_has_a_question() {
    let Original { mut episode, .. } = original();
    let DiagnosticSignal::Engine(EngineSignal::Mssql(signal)) = &episode.signal else { panic!("a poll saw it") };
    let key = culprit_check_kit::own_signals::OwnSignal::activity_key(signal).clone();
    // SQLite has nobody who waits, and keeps no record of itself.
    for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
        if engine == SQLITE {
            continue;
        }
        let questions = questions(&engine);
        let CollectionTarget::Database(database) = &mut episode.scope.target else { panic!("a poll of a database") };
        database.engine = engine.clone();
        // An engine can ask about some incidents of a kind and not about the others, such as about a process that was killed
        // and not about one that crashed.
        let mut shown = BTreeMap::new();
        for signal in of_every_kind(&engine, &key) {
            episode.report = matches!(signal, DiagnosticSignal::OriginalObservation { .. }).then(|| {
                let observation = episode.first.clone();
                DiagnosticReport::OriginalObservation {
                    observation,
                    peers: vec![],
                    left_out: 0,
                    definitions: vec![],
                    compared_with: None,
                    verdict: None,
                }
            });
            episode.signal = signal;
            let trigger = episode.trigger();
            let is_asked = questions.of(trigger).reads().is_empty() || asks_something(&episode);
            *shown.entry(trigger.name()).or_insert(false) |= is_asked;
        }
        let unasked: Vec<_> = shown.iter().filter(|(_, is_asked)| !**is_asked).collect();
        assert!(unasked.is_empty(), "{engine:?} reads something about these, and nobody asks for it: {unasked:?}");
        let all = questions.own.iter().copied().flatten().map(|(name, _)| *name);
        let without =
            all.chain(SharedTrigger::ALL.iter().map(|one| one.name())).filter(|name| !shown.contains_key(name));
        assert_eq!(without.collect::<Vec<_>>(), [""; 0], "{engine:?} has no example of these");
    }
}

/// Otherwise the whole incident is refused with its question.
#[test]
fn an_incident_of_a_whole_server_asks_nothing_that_only_a_database_can_answer() {
    let Original { mut episode, .. } = original();
    let has = |episode: &DiagnosticEpisode| {
        [MssqlQuestion::WorkerStarvation, MssqlQuestion::CompilationHistory]
            .map(|question| episode.has_question(SourceReadQuestion::Mssql(question)))
    };
    assert_eq!(has(&episode), [true, true]);
    let context = crate::telemetry::native_read_context::tests::read_context();
    let SourcePartition::InstanceLocal { member: Some(server), .. } = context.partition else { panic!("one server") };
    episode.scope.target = CollectionTarget::Shared(server);
    assert_eq!(has(&episode), [true, false]);
}

/// Whoever starts the collector or reads a report has to hear what is missing until somebody names the files.
#[test]
fn an_engine_with_troubles_that_only_its_log_shows_says_so() {
    for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
        let says = crate::own_policies(&engine).only_in_its_log.is_some();
        if engine == SQLITE {
            assert!(!says, "it has no server");
            continue;
        }
        let questions = questions(&engine);
        let own = questions.own.iter().copied().flatten().map(|(_, case)| case.opened_by);
        let mut openers = SharedTrigger::ALL.iter().map(|one| (questions.shared)(*one).opened_by).chain(own).flatten();
        assert_eq!(says, openers.any(|opener| matches!(opener, Opener::LogFile)), "{engine:?}");
    }
}

/// Its kind says when it is over. An incident that nothing can end stands among the open ones for ever.
#[test]
fn only_an_incident_that_was_a_single_moment_has_nothing_that_can_end_it() {
    let Original { episode, .. } = original();
    let key = episode.signal.activity_key().unwrap().clone();
    for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
        for signal in of_every_kind(&engine, &key) {
            let kind = signal.declared();
            let nothing_ends_it = matches!(signal.recovery_basis(), RecoveryBasis::PointOnly);
            assert_eq!(nothing_ends_it, kind.over.old_moment().is_some(), "{engine:?}: {:?}", kind.trigger);
        }
    }
}

const NO_READ_OF_ONE_REQUEST: &str = "Culprit has no read for the work of one running request yet.";

/// The kinds of incidents about a session that nothing gives the statement of, and why.
const WITHOUT_A_STATEMENT: &[(EngineId, &str, &str)] = &[
    (POSTGRES, "TransactionMetadataWait", "Its one question is about the cache of the session that blocked it."),
    (YUGABYTE, "LongRequest", NO_READ_OF_ONE_REQUEST),
    (YUGABYTE, "ClientWait", NO_READ_OF_ONE_REQUEST),
    (YUGABYTE, "LockWait", "The cluster itself names who holds the lock, and not what they ran."),
];

/// No poll has the statement of a request that runs. If no question brings it either, the incident says that nobody collected
/// it, although the server knows it.
#[test]
fn an_incident_about_a_session_has_a_question_that_brings_its_statement() {
    let Original { episode, .. } = original();
    let DiagnosticSignal::Engine(EngineSignal::Mssql(signal)) = &episode.signal else { panic!("a poll saw it") };
    let key = culprit_check_kit::own_signals::OwnSignal::activity_key(signal).clone();
    let mut without = BTreeSet::new();
    for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
        if engine == SQLITE {
            continue;
        }
        let questions = questions(&engine);
        for signal in of_every_kind(&engine, &key) {
            let trigger = signal.declared().trigger;
            if signal.activity_key().is_none() || !opens(&questions, trigger) {
                continue;
            }
            let rules = crate::own_policies(&engine).wait_rules;
            assert!(
                trigger != Trigger::Shared(SharedTrigger::ClientWait) || !rules.client_output.is_empty(),
                "{engine:?} names no wait for a client, so its poll opens no such incident"
            );
            // If a later read found the trouble, it asked for the statement at the same time.
            let brings_it = if signal.seen_by_read().is_some() {
                true
            } else if signal.asks_about_its_work() {
                RequestWorkRules::of(&engine).is_some()
            } else {
                signal.asks_about_its_request() && !questions.of(trigger).reads().is_empty()
            };
            if !brings_it {
                without.insert((engine.clone(), trigger.name()));
            }
        }
    }
    let known = WITHOUT_A_STATEMENT.iter().map(|(engine, kind, _)| (engine.clone(), *kind)).collect();
    assert_eq!(without, known);
}

fn opens(questions: &Questions, trigger: Trigger) -> bool {
    match trigger {
        Trigger::Shared(shared) => !(questions.shared)(shared).opened_by.iter().all(|opener| opener.opens_nothing()),
        Trigger::Own(_) => true,
    }
}
