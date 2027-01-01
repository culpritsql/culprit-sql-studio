//! An incident whose steps keep breaking a rule of Culprit, or whose end no poll can show. The others open, go on and end,
//! and this one doesn't stay open for ever.
use super::*;
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, analyze_pending},
    outbox::{Outbox, pass},
};
use culprit_collector::capture::CaptureAdmission;
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_protocol::{CaptureFileAdmission, DiagnosisRefusal};
use std::collections::BTreeSet;
use tokio_util::sync::CancellationToken;

const RULE: &str = "diagnostic.commit.planted";

struct Polls {
    outbox: Option<Outbox>,
    path: std::path::PathBuf,
    second: u32,
    _root: tempfile::TempDir,
}

/// What the state says about the session of an incident.
fn session(episode: &DiagnosticEpisode) -> &str {
    let NativeRecordIdentity::Activity(key) = &episode.first.native_key else { panic!("an activity") };
    &key.session.id
}

impl Polls {
    /// The second poll that sees a request at work opens its incident.
    async fn of(sessions: &[&str]) -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("outbox");
        drop(Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap());
        let mut polls = Self { outbox: None, path, second: 0, _root: root };
        polls.restart().await;
        polls.see(sessions).await;
        polls.see(sessions).await;
        assert_eq!(polls.open().await, sessions);
        polls
    }

    async fn restart(&mut self) {
        drop(self.outbox.take());
        let mut outbox = Outbox::open(test_capture_admission(), &self.path).unwrap();
        outbox.recover().await.unwrap();
        self.outbox = Some(outbox);
    }

    fn outbox(&mut self) -> &mut Outbox {
        self.outbox.as_mut().unwrap()
    }

    /// From now on, the history refuses each step of an open incident of this session, or also its end and its start.
    async fn refuse(&mut self, of: &'static str, also: &'static [DiagnosticLifecycle], new: bool) {
        let plant = || {
            move |files: &mut Files| {
                files.planted = Some(Box::new(move |change| {
                    let is_end = change.episode.lifecycle.ended_without_proof();
                    session(&change.episode) == of
                        && (new || change.previous_revision.is_some())
                        && (!is_end || also.contains(&change.episode.lifecycle))
                }));
                Ok(())
            }
        };
        self.outbox().files.run(plant).await.unwrap();
    }

    async fn see(&mut self, sessions: &[&str]) -> BTreeSet<DiagnosisRefusal> {
        self.poll(sessions, true).await
    }

    /// `is_complete` says whether nobody else can be there.
    async fn poll(&mut self, sessions: &[&str], is_complete: bool) -> BTreeSet<DiagnosisRefusal> {
        let (second, rows) = (self.second, sessions.iter().map(|session| activity(session)).collect::<Vec<_>>());
        self.second += 2;
        let poll = || {
            let rows = rows.clone();
            move |files: &mut Files| Ok(baseline(files, rows, is_complete, second))
        };
        self.outbox().files.run(poll).await.unwrap();
        let policies =
            DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default());
        let before = self.named().await;
        let analyzed =
            analyze_pending(self.outbox(), &policies.unwrap(), &CancellationToken::new(), 9, None).await.unwrap();
        assert_eq!(analyzed, 1, "each poll is diagnosed");
        let mut now = self.named().await;
        now.retain(|refusal, times| before.get(refusal) != Some(times));
        now.into_keys().collect()
    }

    async fn named(&mut self) -> BTreeMap<DiagnosisRefusal, u64> {
        self.outbox().delivery().newest_refusals().into_iter().map(|((_, refusal), times)| (refusal, times)).collect()
    }

    async fn incidents(&mut self) -> Vec<DiagnosticEpisode> {
        let page = self.outbox().diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 2).await.unwrap();
        page.checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes).collect()
    }

    /// The sessions whose incident goes on.
    async fn open(&mut self) -> Vec<String> {
        let incidents = self.incidents().await;
        let open = incidents.iter().filter(|incident| !incident.lifecycle.has_ended());
        let mut open = open.map(|incident| session(incident).to_owned()).collect::<Vec<_>>();
        open.sort();
        open
    }

    async fn only(&mut self, of: &str, lifecycle: DiagnosticLifecycle) -> DiagnosticEpisode {
        let mut found = self.incidents().await;
        found.retain(|incident| session(incident) == of && incident.lifecycle == lifecycle);
        let [found] = found.try_into().unwrap_or_else(|found| panic!("one {lifecycle:?} incident: {found:?}"));
        found
    }
}

/// Without this end, it would stay open for as long as its database is read.
#[tokio::test]
async fn one_that_incomplete_polls_miss_for_an_hour_ends_and_the_next_one_names_it() {
    const MINUTE: u32 = 60;
    let mut polls = Polls::of(&["41", "42"]).await;
    polls.poll(&["42"], false).await;
    let missed = polls.only("41", DiagnosticLifecycle::Uncertain).await;
    let since = missed.unseen_end.clone().unwrap().since;
    polls.second += 58 * MINUTE;
    polls.poll(&["42"], false).await;
    assert_eq!(polls.open().await, ["41", "42"], "two minutes are missing");
    polls.restart().await;
    polls.second += 2 * MINUTE;
    assert_eq!(polls.poll(&["42"], false).await, BTreeSet::new());
    let ended = polls.only("41", DiagnosticLifecycle::NoLongerObserved).await;
    let unseen = ended.unseen_end.clone().unwrap();
    assert_eq!((&ended.id, &unseen.since, ended.recovery.is_some()), (&missed.id, &since, false));
    assert!(!ended.has_owed_question());
    assert_eq!(polls.open().await, ["42"]);

    // It was there all the time. The second poll that sees it at work opens an incident.
    polls.poll(&["41", "42"], false).await;
    polls.poll(&["41", "42"], false).await;
    let next = polls.only("41", DiagnosticLifecycle::Active).await;
    let earlier = next.earlier.clone().unwrap();
    assert_eq!((earlier.id, earlier.lifecycle), (ended.id.clone(), DiagnosticLifecycle::NoLongerObserved));
    assert_eq!(Some(earlier.ended_at), unseen.until);
}

#[tokio::test]
async fn a_poll_that_shows_the_trouble_again_starts_the_hour_again() {
    const MINUTE: u32 = 60;
    let mut polls = Polls::of(&["41"]).await;
    for (minutes, sessions, is_open) in [
        (1, &[][..], true),
        (40, &["41"][..], true),
        (0, &["41"], true),
        (40, &[], true),
        (59, &[], true),
        (1, &[], false),
    ] {
        polls.second += minutes * MINUTE;
        polls.poll(sessions, false).await;
        assert_eq!(!polls.open().await.is_empty(), is_open, "after {minutes} more minutes with {sessions:?}");
    }
}

fn unfollowed(incident: &str) -> BTreeSet<DiagnosisRefusal> {
    let (incident, opened_by) = (incident.to_owned(), "LongRequest".to_owned());
    [DiagnosisRefusal::Unfollowed { incident, opened_by, rule: Some(RULE.into()) }].into()
}

/// One rule more for the rows of a capture, and which of them breaks it.
struct OneRuleMore<Breaks> {
    others: Arc<dyn CaptureAdmission<BuiltinCaptureFiles>>,
    breaks: Breaks,
}

impl<Breaks: Fn(&TelemetryRecord) -> bool + Send + Sync> CaptureFileAdmission<CollectionDescription, TelemetryRecord>
    for OneRuleMore<Breaks>
{
    fn require(&self, id: &culprit_model::EngineId) -> Result<culprit_model::Engine> {
        self.others.require(id)
    }
    fn check_description(&self, source: &CollectionDescription) -> Result<()> {
        self.others.check_description(source)
    }
    fn check_record(&self, source: &CollectionDescription, row: &TelemetryRecord) -> Result<()> {
        if (self.breaks)(row) {
            return Err(locate_error!(integrity(), "diagnostic.commit.planted"));
        }
        self.others.check_record(source, row)
    }
}

impl Polls {
    /// Until the next restart.
    async fn add_a_rule(&mut self, breaks: impl Fn(&TelemetryRecord) -> bool + Clone + Send + Sync + 'static) {
        let add = || {
            let breaks = breaks.clone();
            move |files: &mut Files| {
                let others = files.capture_admission.clone();
                files.capture_admission = Arc::new(OneRuleMore { others, breaks });
                Ok(())
            }
        };
        self.outbox().files.run(add).await.unwrap();
    }
}

/// The writer of a capture has rules of its own for a row. If the first one that breaks one of them is noticed only while
/// its file is written, the whole poll is lost, and so is each one after it.
#[tokio::test]
async fn a_row_that_the_files_do_not_take_costs_only_its_incident_too() {
    let mut polls = Polls::of(&["41", "42"]).await;
    let (before, refused) =
        (polls.only("41", DiagnosticLifecycle::Active).await, polls.only("42", DiagnosticLifecycle::Active).await);
    let goes_on = |row: &TelemetryRecord| {
        let TelemetryRecord::Operational(row) = row else { return false };
        let culprit_core::ObservationBody::DiagnosticRevision(revision) = &row.body else { return false };
        revision.previous_revision.is_some() && session(&revision.episode) == "42"
    };
    polls.add_a_rule(goes_on).await;
    assert_eq!(polls.see(&["41", "42", "43"]).await, unfollowed(&refused.id));
    let after = polls.only("41", DiagnosticLifecycle::Active).await;
    assert!(after.id == before.id && after.last_seen_at > before.last_seen_at);
    assert_eq!(polls.only("42", DiagnosticLifecycle::Active).await, refused, "it stays as it was");
    let status = polls.outbox().status(1, None).await.unwrap();
    assert_eq!((status.unfinished, status.source_debts), (0, 0), "no half step is left");

    assert_eq!(polls.see(&["41", "42", "43"]).await, unfollowed(&refused.id));
    assert_eq!(polls.open().await, ["41", "42", "43"], "a new one opens as always");
    assert!(polls.outbox().records().standstills().is_empty(), "the others go on");
}

fn now() -> i64 {
    culprit_collector::clock::now().timestamp_millis()
}

/// Every incident of this database stands still then, and none opens. Only the log said so, and nobody reads it during an
/// incident.
#[tokio::test]
async fn a_database_whose_whole_state_breaks_a_rule_is_named_with_its_first_lost_poll_until_one_is_used() {
    let mut polls = Polls::of(&["41"]).await;
    let before = polls.only("41", DiagnosticLifecycle::Active).await;
    let last = before.last_seen_at.clone();
    let went_on = move |row: &TelemetryRecord| {
        let TelemetryRecord::DiagnosticCheckpoint(state) = row else { return false };
        state.episodes.iter().any(|incident| incident.last_seen_at > last)
    };
    polls.add_a_rule(went_on).await;
    let why = DiagnosisRefusal::Content { rule: Some(RULE.into()) };
    let (began, mut first_ended) = (now(), None);
    for lost in 1..=3 {
        assert_eq!(polls.see(&["41"]).await, BTreeSet::from([why.clone()]));
        first_ended.get_or_insert_with(now);
        assert_eq!(polls.outbox().records().standstills().len(), usize::from(lost == 3), "after {lost}");
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    assert_eq!(polls.only("41", DiagnosticLifecycle::Active).await, before);
    let named = polls.outbox().records().standstills();
    let ("fixture", named_as) = named.first_key_value().map(|(name, still)| (name.as_str(), still)).unwrap() else {
        panic!("{named:?}")
    };
    assert_eq!(named_as.why, why);
    assert!((began..=first_ended.unwrap()).contains(&named_as.since_ms), "the first one: {named_as:?}");

    polls.restart().await;
    assert_eq!(polls.outbox().records().standstills(), named, "a restart doesn't hide it");
    // The new run doesn't have the rule.
    assert_eq!(polls.see(&["41"]).await, BTreeSet::new());
    assert!(polls.outbox().records().standstills().is_empty());
    let after = polls.only("41", DiagnosticLifecycle::Active).await;
    assert!(after.id == before.id && after.last_seen_at > before.last_seen_at, "it goes on");
}

/// Then such a poll is tried four times and leaves no diagnosis at all.
#[tokio::test]
async fn a_database_is_named_too_if_not_even_the_end_of_a_lost_poll_can_be_saved() {
    let mut polls = Polls::of(&["41"]).await;
    polls.add_a_rule(|row| matches!(row, TelemetryRecord::DiagnosticCheckpoint(_))).await;
    // Otherwise the whole stage would count as broken, which has a line of its own.
    polls.outbox().records().reads_connections(2);
    for lost in 1..=3 {
        polls.second += 2;
        let second = polls.second;
        let poll = || move |files: &mut Files| Ok(baseline(files, vec![activity("41")], true, second));
        polls.outbox().files.run(poll).await.unwrap();
        for _ in 0..4 {
            assert_eq!(polls.outbox().records().standstills().len(), 0, "{lost}");
            let policies =
                DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default());
            let policies = policies.unwrap();
            analyze_pending(polls.outbox(), &policies, &CancellationToken::new(), 9, None).await.unwrap();
            pass(std::time::Duration::from_secs(8 * 60)).await;
        }
    }
    let named = polls.outbox().records().standstills();
    let why = DiagnosisRefusal::Content { rule: Some(RULE.into()) };
    assert_eq!(named.iter().map(|(name, still)| (name.as_str(), &still.why)).collect::<Vec<_>>(), [("fixture", &why)]);
}

#[tokio::test]
async fn one_that_breaks_a_rule_costs_only_itself_and_the_others_open_and_end() {
    let mut polls = Polls::of(&["41", "42"]).await;
    polls.see(&["41", "42", "43"]).await;
    let before = polls.only("41", DiagnosticLifecycle::Active).await;
    polls.refuse("41", &[], true).await;
    // In this poll one goes on, one is over and one opens.
    assert_eq!(polls.see(&["41", "43"]).await, unfollowed(&before.id));
    assert_eq!(polls.open().await, ["41", "43"]);
    assert_eq!(polls.only("41", DiagnosticLifecycle::Active).await, before, "it stays as it was");

    polls.refuse("41", &[], false).await;
    assert_eq!(polls.see(&["41", "43"]).await, unfollowed(&before.id));
    polls.refuse("nobody", &[], true).await;
    assert_eq!(polls.see(&["41", "43"]).await, BTreeSet::new());
    let after = polls.only("41", DiagnosticLifecycle::Active).await;
    assert!(after.id == before.id && after.last_seen_at > before.last_seen_at, "it goes on");
}

#[tokio::test]
async fn one_that_could_not_open_is_named_and_opens_with_the_next_poll() {
    let mut polls = Polls::of(&["42"]).await;
    polls.refuse("43", &[], true).await;
    polls.see(&["42", "43"]).await;
    for _ in 0..4 {
        let named = polls.see(&["42", "43"]).await;
        let [DiagnosisRefusal::Unfollowed { opened_by, rule, .. }] = &Vec::from_iter(named)[..] else {
            panic!("it is named each time")
        };
        assert_eq!((opened_by.as_str(), rule.as_deref()), ("LongRequest", Some(RULE)));
        assert_eq!(polls.open().await, ["42"]);
    }
    polls.refuse("nobody", &[], true).await;
    polls.see(&["42", "43"]).await;
    assert_eq!(polls.open().await, ["42", "43"]);
    assert_eq!(polls.only("43", DiagnosticLifecycle::Active).await.earlier, None);
}

#[tokio::test]
async fn the_third_poll_in_a_row_ends_it_and_the_next_one_opens_an_incident_that_names_it() {
    let mut polls = Polls::of(&["41", "42"]).await;
    polls.refuse("41", &[], false).await;
    for _ in 0..2 {
        polls.see(&["41", "42"]).await;
        assert_eq!(polls.open().await, ["41", "42"]);
    }
    polls.see(&["41", "42"]).await;
    let ended = polls.only("41", DiagnosticLifecycle::NotFollowed).await;
    let why = ended.not_followed.clone().unwrap();
    assert_eq!(why.rule.as_deref(), Some(RULE));
    assert!(!ended.has_owed_question());
    assert_eq!(polls.open().await, ["42"]);

    // It is about the same trouble, so whoever reads the new one is told of the one before it.
    polls.see(&["41", "42"]).await;
    let next = polls.only("41", DiagnosticLifecycle::Active).await;
    let earlier = next.earlier.clone().unwrap();
    assert_eq!((&earlier.id, &earlier.first_seen_at), (&ended.id, &ended.first_seen_at));
    assert_eq!((earlier.lifecycle, &earlier.ended_at), (DiagnosticLifecycle::NotFollowed, &why.since));
    assert_eq!(polls.only("42", DiagnosticLifecycle::Active).await.earlier, None);

    // The rule breaks again. One cause doesn't open and end an incident every few polls.
    polls.restart().await;
    polls.refuse("41", &[], false).await;
    for _ in 0..8 {
        assert_eq!(polls.see(&["41", "42"]).await, unfollowed(&next.id));
        assert_eq!(polls.only("41", DiagnosticLifecycle::Active).await, next);
    }
    assert_eq!(polls.incidents().await.len(), 3);
}

#[tokio::test]
async fn a_poll_that_it_goes_on_with_starts_the_count_again() {
    let mut polls = Polls::of(&["41"]).await;
    for _ in 0..3 {
        polls.refuse("41", &[], false).await;
        polls.see(&["41"]).await;
        polls.see(&["41"]).await;
        polls.refuse("nobody", &[], true).await;
        polls.see(&["41"]).await;
    }
    assert_eq!(polls.open().await, ["41"]);
}

/// The count is only in the memory of the collector, and the end is in the history.
#[tokio::test]
async fn a_restart_gives_it_three_polls_again_and_takes_no_end_back() {
    let mut polls = Polls::of(&["41"]).await;
    polls.refuse("41", &[], false).await;
    polls.see(&["41"]).await;
    polls.see(&["41"]).await;
    polls.restart().await;
    polls.refuse("41", &[], false).await;
    polls.see(&["41"]).await;
    polls.see(&["41"]).await;
    assert_eq!(polls.open().await, ["41"]);
    polls.see(&["41"]).await;
    let ended = polls.only("41", DiagnosticLifecycle::NotFollowed).await;
    polls.restart().await;
    assert_eq!(polls.only("41", DiagnosticLifecycle::NotFollowed).await, ended);
}

/// Even its end breaks a rule. Then it stays, and each poll says so.
#[tokio::test]
async fn one_that_cannot_even_end_is_named_with_each_poll() {
    let mut polls = Polls::of(&["41", "42"]).await;
    let id = polls.only("41", DiagnosticLifecycle::Active).await.id.clone();
    polls.refuse("41", &[DiagnosticLifecycle::NotFollowed], false).await;
    for poll in 1..=5 {
        let mut expected = unfollowed(&id);
        if poll >= 3 {
            expected.insert(DiagnosisRefusal::Incident { incident: id.clone(), rule: Some(RULE.into()) });
        }
        assert_eq!(polls.see(&["41", "42"]).await, expected, "poll {poll}");
        assert_eq!(polls.open().await, ["41", "42"]);
    }
}
