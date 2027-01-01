//! A poll with blocked sessions, from the original rows to the words of the incident.
use super::super::{Explanation, IncidentExplanations};
use crate::{
    evidence::{EvidenceCapture, NativeProjection},
    telemetry::{ActivityObservation, DiagnosticEpisode, DiagnosticSignal, SourceObservation, TelemetryRecord},
    test_support::captures::{self, ReadOnlyFixture},
};
use culprit_checks::case::JudgedExplanation;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{
    ActivityKey, Counter, NativeActivityIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    UtcInstant,
    derived_diagnosis::{DerivedAttributionStatus, DerivedParticipantRole},
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityCaptureHeader, ActivityCondition, ActivityWaitOwner, CollectionStop,
    DiagnosticAnalysisStatus, DiagnosticCaptureRef, SourcePartition,
    activity::{ChainAnswer, ChainMember, NameLookup},
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
    derived_diagnosis::participants::{DerivedActor, DerivedParticipant, DerivedStatementIdentity},
    diagnostic_revision::{AnsweredPart, AnsweredSession, KeptAnswer},
};

/// Session 61 waits for session 64, which runs nothing and has a transaction open. Session 63 can stand between them.
pub(super) async fn idle_transaction(between: bool) -> EvidenceCapture {
    poll(between, true).await
}

async fn poll(between: bool, texts: bool) -> EvidenceCapture {
    poll_with(between, |row| {
        if !texts {
            row.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
        }
    })
    .await
}

async fn poll_with(between: bool, change: impl Fn(&mut ActivityObservation)) -> EvidenceCapture {
    poll_at(None, between, change).await
}

pub(super) async fn poll_at(
    later: Option<(u64, &str)>,
    between: bool,
    change: impl Fn(&mut ActivityObservation),
) -> EvidenceCapture {
    let takes_writes = captures::activity().0.observation.activity().unwrap().database_writable;
    poll_of(takes_writes, later, between, change).await
}

async fn poll_of(
    takes_writes: Option<bool>,
    later: Option<(u64, &str)>,
    between: bool,
    change: impl Fn(&mut ActivityObservation),
) -> EvidenceCapture {
    let (mut source, mut rows) = captures::activity();
    let mut snapshot = source.observation.activity().unwrap().clone();
    snapshot.database_writable = takes_writes;
    if let Some((_, later)) = later {
        (snapshot.at, snapshot.observed_until) = (later.into(), later.into());
    }
    source.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: source.target.engine(),
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("logical-database"),
            native: NativeIdentity::new("primary-replica"),
        }),
        epoch: snapshot.epoch.clone(),
    };
    let at = snapshot.at.clone();
    source.observation = SourceObservation::plain_activity(snapshot);
    let [TelemetryRecord::Activity(waiter), TelemetryRecord::Activity(middle), TelemetryRecord::Activity(blocker)] =
        rows.as_mut_slice()
    else {
        panic!("expected three sessions")
    };
    blocker.transaction_age_ms = Some(Counter::new(300_000));
    let waits_for = |row: &mut ActivityObservation, session: &NativeActivityIdentity| {
        let (id, generation) = (session.id.clone(), Some(session.generation.clone()));
        row.blocking_status = ActivityBlockingStatus::Known;
        let wait = row.wait.as_mut().unwrap();
        // An open transaction holds locks. A page in memory would be free as soon as the session runs nothing.
        wait.native_type = Some("LCK_M_X".into());
        wait.identified_resources.clear();
        wait.owners = vec![ActivityWaitOwner::Session { id, generation }];
    };
    waits_for(waiter, if between { &middle.key.session } else { &blocker.key.session });
    if between {
        waits_for(middle, &blocker.key.session);
    }
    [waiter, middle, blocker].into_iter().for_each(|row| change(row));
    let sequence = later.map_or(1, |(sequence, _)| sequence);
    ReadOnlyFixture::capture_selected(source, rows, sequence, &at, &[EvidenceFamily::ActivityObservations]).await
}

/// The incident that the row at this position opened.
fn incident(poll: &EvidenceCapture, position: usize, condition: ActivityCondition) -> Explanation {
    judged(poll, position, condition).explanation
}

fn judged(poll: &EvidenceCapture, position: usize, condition: ActivityCondition) -> JudgedExplanation {
    judged_with(None, poll, position, activity(condition), None)
}

pub(super) fn activity(condition: ActivityCondition) -> impl FnOnce(ActivityKey) -> DiagnosticSignal {
    move |key| DiagnosticSignal::Activity { key, condition, policy: ActivityPolicy::default() }
}

fn explained(
    poll: &EvidenceCapture,
    position: usize,
    signal: impl FnOnce(ActivityKey) -> DiagnosticSignal,
    unread: Option<DiagnosticAnalysisIssue>,
) -> Explanation {
    judged_with(None, poll, position, signal, unread).explanation
}

/// How an incident keeps a read of the texts: as one of its own, or as an earlier one.
type Keep = fn(&mut DiagnosticEpisode, DiagnosticCaptureRef);

fn judged_with(
    texts: Option<(&EvidenceCapture, Keep)>,
    poll: &EvidenceCapture,
    position: usize,
    signal: impl FnOnce(ActivityKey) -> DiagnosticSignal,
    unread: Option<DiagnosticAnalysisIssue>,
) -> JudgedExplanation {
    let texts = texts.map(|(read, keep)| (read.verified_original().unwrap(), keep));
    let poll = poll.verified_original().unwrap();
    let mut episode = opened(&poll, position, signal);
    if unread.is_some() {
        episode.analysis = DiagnosticAnalysisStatus::Deferred;
        episode.issue = unread;
    }
    if let Some((read, keep)) = &texts {
        keep(&mut episode, read.reference(0).unwrap().capture_ref());
    }
    let roster = culprit_portable_roster::builtin_roster();
    let captures: Vec<_> = std::iter::once(&poll).chain(texts.iter().map(|(read, _)| read)).collect();
    IncidentExplanations::new(&captures).for_episode_in(&episode, &roster).unwrap()
}

pub(super) fn opened(
    poll: &NativeProjection<'_>,
    position: usize,
    signal: impl FnOnce(ActivityKey) -> DiagnosticSignal,
) -> DiagnosticEpisode {
    let TelemetryRecord::Activity(row) = &poll.records()[position].row().record else { panic!("expected activity") };
    let signal = signal(row.key.clone());
    let opened = UtcInstant::parse(&poll.source().observation.activity().unwrap().at).unwrap();
    let scope = poll.source().diagnostic_scope().unwrap();
    DiagnosticEpisode::start(scope, signal, opened, poll.reference(position).unwrap()).unwrap()
}

/// The sessions of the primary aren't in this incident. Somebody who isn't told so looks for them here. A server that didn't
/// say whether its database takes writes can be the primary itself.
#[tokio::test]
async fn only_an_incident_of_a_database_that_is_only_read_points_to_the_primary() {
    for (takes_writes, points_to_it) in [(Some(false), true), (Some(true), false), (None, false)] {
        let said = incident(&poll_of(takes_writes, None, false, |_| ()).await, 2, ActivityCondition::IdleBlocker);
        let limits: Vec<_> = said.limitations.iter().map(|limit| limit.render()).collect();
        let says_so = limits.iter().any(|limit| limit.starts_with("This server only reads the database."));
        assert_eq!(says_so, points_to_it, "{takes_writes:?}: {limits:?}");
    }
}

#[tokio::test]
async fn an_idle_transaction_that_blocks_others_says_who_waited() {
    let said = incident(&idle_transaction(false).await, 2, ActivityCondition::IdleBlocker);
    let victims = said.victim_summary.expect("the session that waited").render();
    assert!(
        victims.starts_with(
            "One session waited for session 64. The longest measured wait was 40.0 s, by session 61. Session 61 came"
        ),
        "{victims}"
    );
    let mechanism = said.claims[0].1.render();
    assert!(mechanism.contains("it still had an open transaction, which had begun 5 min earlier"), "{mechanism}");
    assert!(said.action.expect("the next step").render().contains("session 64"));
}

#[tokio::test]
async fn a_blocked_blocker_leads_to_the_session_where_the_chain_begins() {
    let said = incident(&idle_transaction(true).await, 0, ActivityCondition::Blocked);
    let mechanism = said.claims[0].1.render();
    for expected in [
        "named session 63 as the one that blocked it. Session 63 was itself waiting for session 64.",
        "The chain begins with session 64. Session 64 ran nothing at that moment, but it still had an open transaction, \
         which had begun 5 min earlier.",
    ] {
        assert!(mechanism.contains(expected), "{mechanism}");
    }
    assert!(said.action.expect("the next step").render().contains("session 64"));
}

/// No later question was answered, so all of it comes from the poll that opened the incident.
#[tokio::test]
async fn the_first_poll_alone_names_everybody_in_the_chain_and_who_waited_for_whom() {
    let JudgedExplanation { explanation, verdict } =
        judged(&idle_transaction(true).await, 0, ActivityCondition::Blocked);
    let taken = &explanation.participants;
    let with = |role: DerivedParticipantRole| -> Vec<&str> {
        taken.entries.iter().filter(|one| one.is(role)).map(DerivedParticipant::id).collect()
    };
    assert_eq!((taken.entries.len(), with(DerivedParticipantRole::HeadBlocker)), (3, vec!["64"]));
    assert_eq!(with(DerivedParticipantRole::IntermediateBlocker), ["63"]);
    assert_eq!(with(DerivedParticipantRole::Affected).len(), 2);
    let edges: Vec<_> = taken.edges.iter().map(|edge| (edge.waiter.as_str(), edge.blocker_id().unwrap())).collect();
    assert_eq!(edges, [("61", "63"), ("63", "64")]);
    assert!(taken.is_valid());
    assert_eq!(
        verdict.status,
        DerivedAttributionStatus::ActorOnly,
        "the session is known, and none of its statements is blamed"
    );
}

/// The questions about a wait come within seconds, and the wait can go on for long. Only a later poll shows that.
#[tokio::test]
async fn an_incident_says_how_long_the_wait_had_gone_on_when_it_was_seen_last() {
    let first = idle_transaction(false).await;
    let first = first.verified_original().unwrap();
    let mut episode = opened(&first, 0, activity(ActivityCondition::Blocked));
    let later = poll_at(Some((2, "2020-01-01T12:05:00.000100000Z")), false, |row| {
        if let Some(wait) = &mut row.wait {
            wait.elapsed_ms = Some(Counter::new(300_000));
        }
    });
    let later = later.await;
    let later = later.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let headline = |episode: &DiagnosticEpisode| {
        let answer = IncidentExplanations::new(&[&first, &later]).for_episode_in(episode, &roster).unwrap();
        answer.verdict.headline.unwrap().render()
    };
    assert_eq!(headline(&episode), "Session 64 kept 1 request waiting. The longest had waited 40.0 s.");
    episode.latest = later.reference(0).unwrap();
    assert_eq!(headline(&episode), "Session 64 kept 1 request waiting. The longest had waited 5 min.");
}

/// The rows of a poll can arrive in any order. Each session keeps its own statement, its own client and its own row.
#[tokio::test]
async fn reordered_rows_keep_the_statement_and_the_client_of_each_session() {
    let poll = idle_transaction(true).await;
    let original = poll.verified_original().unwrap();
    let mut reordered = original.clone();
    reordered.rows.reverse();
    let roster = culprit_portable_roster::builtin_roster();
    for position in [0, 1] {
        let row = original.records()[position].row().record.activity_observation().unwrap();
        let episode = opened(&original, position, activity(ActivityCondition::Blocked));
        let said = IncidentExplanations::new(&[&reordered]).for_episode_in(&episode, &roster).unwrap().explanation;
        let its_own = Some(DerivedActor::Activity(row.key.clone()));
        let entry = said.participants.entries.iter().find(|entry| entry.actor == its_own).unwrap();
        let [known] = &entry.statements[..] else { panic!("{entry:?}") };
        let identity = row.statement_identity.clone().map(DerivedStatementIdentity::Native);
        assert_eq!((&known.statement().identity, &known.statement().sql), (&identity, &row.statement));
        assert_eq!(entry.client, row.client);
        assert!(entry.sightings.iter().all(|seen| seen.evidence == episode.first));
    }
    // The row that opened the incident isn't there.
    let first = opened(&original, 0, activity(ActivityCondition::Blocked));
    reordered.rows.pop();
    assert!(IncidentExplanations::new(&[&reordered]).for_episode_in(&first, &roster).is_err());
}

/// The read of the texts can wait, be refused because of the load, or be cut off. None of that costs the chain.
#[tokio::test]
async fn an_incident_without_the_texts_keeps_its_chain_and_says_what_is_missing() {
    let named = poll(true, false).await;
    let stopped = |stopped| DiagnosticAnalysisIssue::SourceUnavailable { code: None, stopped: Some(stopped) };
    let lock_wait = |key| DiagnosticSignal::LockWait { key, head: None };
    for (issue, expected) in [
        (DiagnosticAnalysisIssue::Queued, "The SQL of these statements is on its way."),
        (stopped(CollectionStop::Pressure), "The server was too busy for this follow-up, so it wasn't sent."),
        (stopped(CollectionStop::CancellationUnconfirmed), "the server hasn't confirmed that it stopped."),
    ] {
        let said = explained(&named, 0, lock_wait, Some(issue));
        let limits: Vec<_> = said.limitations.iter().map(|limit| limit.render()).collect();
        assert!(limits.iter().any(|limit| limit.contains(expected)), "{limits:?}");
        assert_eq!((said.participants.entries.len(), said.participants.edges.len()), (3, 2));
    }
    // Session 63 has no text in this poll either, so it stays out of this chain.
    let said = explained(&poll(false, true).await, 0, lock_wait, Some(DiagnosticAnalysisIssue::Queued));
    assert!(!said.limitations.iter().any(|limit| limit.render().contains("SQL of these")), "nothing is missing");
}

/// The session went on to something else before its own statement could be read. Somebody who waits for a lock was asked
/// about those in front, so a question that came too late says nothing about the waiting session's own statement.
#[tokio::test]
async fn only_a_request_that_was_asked_for_its_own_statement_had_moved_on() {
    let named = poll(false, false).await;
    let long_running = |key| activity(ActivityCondition::LongRunning)(key);
    let lock_wait = |key| DiagnosticSignal::LockWait { key, head: None };
    let reason = |said: Explanation| match &said.participants.get("61").unwrap().statements[0].statement().sql {
        DefinitionPayload::Unavailable { reason } => *reason,
        shown => panic!("{shown:?}"),
    };
    let (too_late, queued) = (Some(DiagnosticAnalysisIssue::NativeContextGone), Some(DiagnosticAnalysisIssue::Queued));
    let moved_on = PayloadUnavailable::SessionMovedOn;
    assert_eq!(reason(explained(&named, 0, long_running, too_late.clone())), moved_on);
    assert_ne!(reason(explained(&named, 0, long_running, queued)), moved_on);
    assert_ne!(reason(explained(&named, 0, lock_wait, too_late)), moved_on);
}

/// A read of the texts with one answer about the request that it was asked for.
async fn read_of_texts(answer: impl FnOnce(&mut ActivityObservation) -> ChainAnswer) -> EvidenceCapture {
    let (mut source, _, rows) = crate::telemetry::blocking_fixture(true);
    let SourceObservation::Activity {
        snapshot, header: Some(ActivityCaptureHeader::FocusedBlocking { result }), ..
    } = &mut source.observation
    else {
        panic!("a read of blocked sessions")
    };
    result.chain.answers = vec![answer(&mut result.focus.original)];
    let (at, rows) = (snapshot.at.clone(), rows.into_iter().map(TelemetryRecord::from).collect());
    // Every poll here has the number 1.
    ReadOnlyFixture::capture_selected(source, rows, 2, &at, &[EvidenceFamily::ActivityObservations]).await
}

/// The question about this incident is still on its way. An earlier incident had the same statement.
#[tokio::test]
async fn an_incident_shows_the_text_that_an_earlier_read_has_and_says_where_it_is_from() {
    let mut named = None;
    let read = read_of_texts(|original| {
        original.query_hash = Some("AB12".into());
        named = Some((original.statement_identity.clone(), original.query_hash.clone()));
        let statement = DefinitionPayload::from_redacted_text("UPDATE orders SET paid = ?".into());
        ChainAnswer { statement, ..ChainAnswer::about(&ChainMember::of(original)) }
    })
    .await;
    let (name, hash) = named.unwrap();
    for (hash, known) in [(hash, true), (Some("CD34".to_owned()), false)] {
        let named = poll_with(true, |row| {
            row.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
            if !row.idle {
                (row.statement_identity, row.query_hash) = (name.clone(), hash.clone());
            }
        })
        .await;
        let lock_wait = |key| DiagnosticSignal::LockWait { key, head: None };
        let queued = Some(DiagnosticAnalysisIssue::Queued);
        let earlier: Keep = |episode, capture| episode.earlier_texts = Some(capture);
        let said = judged_with(Some((&read, earlier)), &named, 0, lock_wait, queued).explanation;
        let statement = said.participants.get("61").unwrap().statements[0].statement();
        assert_eq!(statement.sql.is_available(), known);
        assert_eq!(statement.text_from.as_ref().map(|read| read.read_at.is_empty()), known.then_some(false));
        let limits: Vec<_> = said.limitations.iter().map(|limit| limit.render()).collect();
        assert_eq!(limits.iter().any(|limit| limit.contains("the same name and the same hash")), known, "{limits:?}");
    }
}

#[tokio::test]
async fn an_incident_says_how_to_find_the_name_of_the_locked_object() {
    let read = read_of_texts(|original| {
        let lookup = NameLookup { command: "SELECT OBJECT_NAME(7, 5)".into(), permission: "VIEW DEFINITION".into() };
        ChainAnswer { object_lookup: Some(lookup), ..ChainAnswer::about(&ChainMember::of(original)) }
    })
    .await;
    let own: Keep = |episode, capture| {
        let session = episode.signal.activity_key().unwrap().session.clone();
        let adds = vec![AnsweredSession { text_key: None, session, parts: [AnsweredPart::Text].into() }];
        episode.answers.push(KeptAnswer { capture, adds, has_text_of_a_blocker: false });
    };
    let lock_wait = |key| DiagnosticSignal::LockWait { key, head: None };
    let said = judged_with(Some((&read, own)), &poll(false, true).await, 0, lock_wait, None).explanation;
    let limits: Vec<_> = said.limitations.iter().map(|limit| limit.render()).collect();
    assert!(limits.iter().any(|limit| limit.contains("SELECT OBJECT_NAME(7, 5)")), "{limits:?}");
}
