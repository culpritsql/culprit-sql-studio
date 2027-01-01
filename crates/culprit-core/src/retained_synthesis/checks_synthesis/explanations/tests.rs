use super::{
    DiagnosticEpisode, DiagnosticLifecycle, DiagnosticSignal, IncidentExplanations, NativeProjection, TelemetryRecord,
};
use crate::telemetry::{EngineSignal, SessionNativeContext, SourceObservation};
use crate::test_support::captures::{self, ReadOnlyFixture};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::NativeActivityIdentity;
use culprit_mysql_knowledge::session_context::MysqlSessionContext;
use culprit_protocol::{
    ActivityCondition,
    collector_fleet::ActivityPolicy,
    derived_diagnosis::explanation::IncidentExplanation,
    diagnostic_revision::{EarlierIncident, NotFollowed, ReadLacks, UnseenEnd},
};

mod blocking;
mod broken_parts;
mod log_rate;
mod logged_failure;
mod slower_statement;
mod thread_pool;

fn opening(first: &NativeProjection<'_>) -> DiagnosticEpisode {
    let TelemetryRecord::Activity(actor) = &first.records()[0].row().record else { panic!("expected activity") };
    DiagnosticEpisode::start(
        first.source().diagnostic_scope().unwrap(),
        DiagnosticSignal::Activity {
            key: actor.key.clone(),
            condition: ActivityCondition::LongRunning,
            policy: ActivityPolicy::default(),
        },
        culprit_model::UtcInstant::parse("2020-01-01T12:00:02Z").unwrap(),
        first.reference(0).unwrap(),
    )
    .unwrap()
}

async fn scheduled_activity(sequence: u64, empty: bool) -> crate::evidence::EvidenceCapture {
    let (mut source, mut rows) = captures::blocking_context();
    let mut frame = source.observation.activity().unwrap().clone();
    if sequence > 1 {
        frame.observed_from = "2020-01-01T12:00:03Z".into();
        frame.observed_until = "2020-01-01T12:00:04Z".into();
        frame.at = "2020-01-01T12:00:03.1Z".into();
    }
    if empty {
        rows.clear();
        frame.native_rows = 0;
        frame.observations = 0;
        frame.coverage = culprit_model::StateSourceCoverage::collected(frame.coverage.source, 0);
    }
    let at = frame.observed_from.clone();
    source.observation = SourceObservation::plain_activity(frame);
    ReadOnlyFixture::capture_selected(source, rows, sequence, &at, &[EvidenceFamily::ActivityObservations]).await
}

fn assert_substitution_refused(
    first: &NativeProjection<'_>,
    later: &NativeProjection<'_>,
    original: &DiagnosticEpisode,
    changed: &DiagnosticEpisode,
) {
    assert!(original.is_valid() && changed.is_valid());
    let full = culprit_portable_roster::builtin_roster();
    IncidentExplanations::new(&[first, later]).for_episode_in(original, &full).unwrap();
    // A caller can omit an original. Reopening it makes the saved claim independently checkable.
    IncidentExplanations::new(&[first]).for_episode_in(changed, &full).unwrap();
    for inputs in [[first, later], [later, first]] {
        let explanations = IncidentExplanations::new(&inputs);
        let refusal = explanations.for_episode_in(changed, &full).expect_err("substituted original");
        assert_eq!(
            refusal.detail,
            Some(culprit_model::error::ErrorDetail::Delivery(culprit_model::error_detail::DeliveryProblem::Integrity,))
        );
        assert!(explanations.explanation_started.get().is_none());
    }
}

#[tokio::test]
async fn reopened_latest_and_peak_receipts_are_checked_even_without_a_report() {
    let first = scheduled_activity(1, false).await;
    let first = first.verified_original().unwrap();
    let later = scheduled_activity(2, false).await;
    let later = later.verified_original().unwrap();
    let latest = later.reference(0).unwrap();
    let mut changed = latest.clone();
    changed.payload_sha256 = culprit_model::plan::digest(b"substituted activity receipt").into();
    let mut episode = opening(&first);
    let mut replacement = episode.clone();
    episode.latest = latest.clone();
    replacement.latest = changed.clone();
    assert_substitution_refused(&first, &later, &episode, &replacement);

    let mut episode = opening(&first);
    let mut replacement = episode.clone();
    episode.peak = Some(latest);
    replacement.peak = Some(changed);
    assert_substitution_refused(&first, &later, &episode, &replacement);
}

#[tokio::test]
async fn a_capture_only_recovery_must_match_the_reopened_empty_original() {
    use culprit_protocol::{DiagnosticLifecycle, DiagnosticRecoveryProof};
    let first = scheduled_activity(1, false).await;
    let first = first.verified_original().unwrap();
    let empty = scheduled_activity(2, true).await;
    let empty = empty.verified_original().unwrap();
    assert!(empty.records().is_empty());
    let mut episode = opening(&first);
    episode.lifecycle = DiagnosticLifecycle::Resolved;
    let mut capture = empty.original().clone();
    episode.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture: capture.clone() });
    let mut replacement = episode.clone();
    capture.manifest_sha256 = culprit_model::plan::digest(b"substituted recovery manifest").into();
    replacement.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture });
    assert_substitution_refused(&first, &empty, &episode, &replacement);
}

#[tokio::test]
async fn a_complete_recovery_roster_cannot_still_contain_the_original_request() {
    use culprit_protocol::{DiagnosticLifecycle, DiagnosticRecoveryProof};
    let first = scheduled_activity(1, false).await;
    let first = first.verified_original().unwrap();
    let (mut source, rows) = captures::blocking_context();
    let mut snapshot = source.observation.activity().unwrap().clone();
    let at = "2020-01-01T12:00:04Z";
    snapshot.observed_from = at.into();
    snapshot.observed_until = at.into();
    snapshot.at = at.into();
    snapshot.coverage = culprit_model::StateSourceCoverage::collected(snapshot.coverage.source, snapshot.observations);
    source.observation = SourceObservation::plain_activity(snapshot);
    let later = ReadOnlyFixture::capture_selected(source, rows, 2, at, &[EvidenceFamily::ActivityObservations]).await;
    let later = later.verified_original().unwrap();
    let mut episode = opening(&first);
    assert_eq!(episode.latest.native_key, later.reference(0).unwrap().native_key);
    episode.lifecycle = DiagnosticLifecycle::Resolved;
    episode.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture: later.original().clone() });
    assert!(episode.is_valid());

    let inputs: [&NativeProjection<'_>; 2] = [&first, &later];
    let explanations = IncidentExplanations::new(&inputs);
    let roster = culprit_portable_roster::builtin_roster();
    assert!(explanations.for_episode_in(&episode, &roster).is_err());
    assert!(explanations.explanation_started.get().is_none());
}

#[tokio::test]
async fn a_matching_manifest_cannot_upgrade_a_partial_activity_frame_to_complete_recovery() {
    use culprit_protocol::{DiagnosticLifecycle, DiagnosticRecoveryProof};
    let first = scheduled_activity(1, false).await;
    let first = first.verified_original().unwrap();
    let partial = scheduled_activity(2, false).await;
    let partial = partial.verified_original().unwrap();
    let mut episode = opening(&first);
    episode.lifecycle = DiagnosticLifecycle::Resolved;
    let proof = DiagnosticRecoveryProof::CompleteScope { capture: partial.original().clone() };
    assert!(!episode.matches_recovery_header(&proof, partial.source(), partial.original(), None));
    episode.recovery = Some(proof);
    assert!(episode.is_valid());

    let roster = culprit_portable_roster::builtin_roster();
    IncidentExplanations::new(&[&first]).for_episode_in(&episode, &roster).unwrap();
    let inputs: [&NativeProjection<'_>; 2] = [&first, &partial];
    let explanations = IncidentExplanations::new(&inputs);
    assert!(explanations.for_episode_in(&episode, &roster).is_err());
    assert!(explanations.explanation_started.get().is_none());
}

#[tokio::test]
async fn malformed_later_original_precedes_membership_and_any_explanation_builder() {
    let (mut source, rows) = captures::blocking_context();
    // Use a scheduled Activity frame so the original receipt is independent of request focus.
    source.observation = SourceObservation::plain_activity(source.observation.activity().unwrap().clone());
    let families = &[EvidenceFamily::ActivityObservations];
    let first =
        ReadOnlyFixture::capture_selected(source.clone(), rows.clone(), 590, "2020-01-01T12:00:00Z", families).await;
    let first = first.verified_original().unwrap();
    let episode = opening(&first);

    let mut malformed = rows;
    let TelemetryRecord::Activity(actor) = &mut malformed[0] else { panic!("expected activity") };
    actor.key.session.generation = "1".into();
    actor.key.request = Some(NativeActivityIdentity { id: "2".into(), generation: "3".into() });
    actor.session_context.as_mut().unwrap().native = Some(Box::new(SessionNativeContext::Mysql(MysqlSessionContext {
        default_database: Some("orders".into()),
        request_schema: None,
        thread_type: None,
        thread_name: None,
        last_statement_ms: None,
        unseen_owners: Default::default(),
        unnamed_waiters: None,
        waiters: None,
    })));
    assert!(actor.is_valid());
    let later = ReadOnlyFixture::capture_selected_for_foreign_owner_refusal(
        source,
        malformed,
        591,
        "2020-01-01T12:00:01Z",
        families,
    )
    .await;
    let later = later.verified_original().unwrap();

    let full = culprit_portable_roster::builtin_roster();
    let excluding = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let only_valid: [&NativeProjection<'_>; 1] = [&first];
    let admitted = IncidentExplanations::new(&only_valid);
    admitted.for_episode_in(&episode, &full).unwrap();
    assert!(admitted.explanation_started.get().is_some());
    let excluded = IncidentExplanations::new(&only_valid);
    let refusal = excluded.for_episode_in(&episode, &excluding).expect_err("excluded original");
    let expected = excluding.require(&first.source().target.engine()).unwrap_err();
    assert_eq!(serde_json::to_value(refusal).unwrap(), serde_json::to_value(expected).unwrap());
    assert!(excluded.explanation_started.get().is_none());

    for order in [[&first, &later], [&later, &first]] {
        let originals: [&NativeProjection<'_>; 2] = order.map(|original| original);
        for roster in [&full, &excluding] {
            let explanations = IncidentExplanations::new(&originals);
            let error = explanations.for_episode_in(&episode, roster).expect_err("invalid typed session owner");
            let expected = culprit_model::error::Error::from(culprit_model::EngineRefusal::InvalidSource);
            assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());
            assert!(explanations.explanation_started.get().is_none());
        }
    }
}

#[tokio::test]
async fn a_page_wait_without_a_report_is_told_from_its_poll() {
    use culprit_model::{NativeIdentity, wait_resources};
    let (source, mut rows) = captures::activity();
    let page = wait_resources::ObservedWaitResource {
        kind: wait_resources::WaitResourceKind::MemoryPage,
        native: NativeIdentity::new("7:1:4144").qualified("source", "native-request-wait-resource"),
    };
    let TelemetryRecord::Activity(waiter) = &mut rows[0] else { panic!("expected activity") };
    let wait = waiter.wait.as_mut().unwrap();
    (wait.native_type, wait.identified_resources) = (Some("PAGELATCH_EX".into()), vec![page.clone()]);
    let signal = DiagnosticSignal::Engine(EngineSignal::Mssql(crate::telemetry::MssqlDiagnosticSignal::PageWait {
        key: waiter.key.clone(),
        statement_identity: waiter.statement_identity.clone(),
        code: None,
        resource: page,
    }));
    let at = source.observation.activity().unwrap().at.clone();
    let poll = ReadOnlyFixture::capture_selected(source, rows, 1, &at, &[EvidenceFamily::ActivityObservations]).await;
    let poll = poll.verified_original().unwrap();
    let episode = DiagnosticEpisode::start(
        poll.source().diagnostic_scope().unwrap(),
        signal,
        culprit_model::UtcInstant::parse(&at).unwrap(),
        poll.reference(0).unwrap(),
    )
    .unwrap();
    assert!(episode.report.is_none());
    let roster = culprit_portable_roster::builtin_roster();
    let explanation = IncidentExplanations::new(&[&poll]).for_episode_in(&episode, &roster).unwrap().explanation;
    let told = explanation.victim_summary.as_ref().expect("the poll names the wait").render();
    assert!(told.contains("7:1:4144") && told.contains("PAGELATCH_EX"), "{told}");

    // Once nobody reads its database any more, the answer is the same and says that nobody has looked since.
    let mut unobserved = episode.clone();
    unobserved.lifecycle = DiagnosticLifecycle::NoLongerObserved;
    let last = IncidentExplanations::new(&[&poll]).for_episode_in(&unobserved, &roster).unwrap().explanation;
    let says_all_of = |explanation: &IncidentExplanation, episode: &DiagnosticEpisode| {
        let said = culprit_checks::following::left_open(episode);
        assert!(!said.is_empty());
        said.iter().all(|sentence| explanation.limitations.contains(sentence))
    };
    assert!(!says_all_of(&explanation, &unobserved) && says_all_of(&last, &unobserved));
    assert_eq!((&last.action, &last.claims), (&explanation.action, &explanation.claims));

    // The same when Culprit itself can't go on with it.
    let stopped = NotFollowed { rule: Some("diagnostic.commit.size".into()), since: episode.last_seen_at.clone() };
    let mut ended = episode.clone();
    (ended.lifecycle, ended.not_followed) = (DiagnosticLifecycle::NotFollowed, Some(stopped.clone()));
    let last = IncidentExplanations::new(&[&poll]).for_episode_in(&ended, &roster).unwrap().explanation;
    assert!(says_all_of(&last, &ended));
    assert_eq!((&last.action, &last.claims), (&explanation.action, &explanation.claims));

    // As long as a poll can't show the end, the open incident gives the reason.
    let mut open = episode.clone();
    let missed = UnseenEnd { since: episode.last_seen_at.clone(), until: None, why: ReadLacks::Limit { taken: 500 } };
    (open.lifecycle, open.unseen_end) = (DiagnosticLifecycle::Uncertain, Some(missed));
    let last = IncidentExplanations::new(&[&poll]).for_episode_in(&open, &roster).unwrap().explanation;
    assert!(!says_all_of(&explanation, &open) && says_all_of(&last, &open));

    // The incident after one that nobody could follow names it.
    let earlier = EarlierIncident {
        id: ended.id.clone(),
        first_seen_at: ended.first_seen_at.clone(),
        lifecycle: ended.lifecycle,
        ended_at: stopped.since.clone(),
    };
    let mut next = episode.clone();
    next.earlier = Some(earlier.clone());
    let next = IncidentExplanations::new(&[&poll]).for_episode_in(&next, &roster).unwrap().explanation;
    let link = culprit_checks::following::goes_on_from(&earlier);
    assert!(next.claims.iter().any(|(_, claim)| *claim == link), "{:?}", next.claims);
}
