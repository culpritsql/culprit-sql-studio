use super::*;
use crate::blocking::{RecordedCrowd, WaitCrowd};
use culprit_model::{CaptureIdentity, CaptureRevision, DatabaseIdentity, EngineId, UtcInstant, plan::digest};

fn parent() -> DiagnosticCaptureRef {
    DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: "capture".into(),
            revision: Some(CaptureRevision {
                outbox_id: "outbox".into(),
                owner_epoch: "1".into(),
                sequence: "2".into(),
            }),
        },
        manifest_sha256: digest(b"manifest").into(),
        source_scope_id: digest(b"source"),
    }
}

/// The warehouse's views only show incidents in a state of this list.
#[ts_rs::writer]
#[test]
fn every_state_of_an_incident_is_in_the_list_that_the_views_know() {
    let every = <DiagnosticLifecycle as TS>::inline(&ts_rs::Config::default());
    let listed: Vec<_> = DiagnosticLifecycle::ALL.map(|state| serde_json::to_string(&state).unwrap()).into();
    assert_eq!(every.split(" | ").collect::<Vec<_>>(), listed);
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Scope(String);
impl DiagnosticScopeKey for Scope {
    fn scope_key(&self) -> Result<String> {
        Ok(digest(self.0.as_bytes()))
    }
    fn names_the_same(&self, other: &Self) -> bool {
        self == other
    }
}

#[test]
fn scope_keys_survive_round_trip_but_cannot_be_substituted() {
    let scope = Scope("original".into());
    let key = scope.scope_key().unwrap();
    let original = DiagnosticCaptureDescription {
        refusals: Default::default(),
        controller_version: 1,
        parent: parent(),
        step_id: digest(b"step"),
        analyzed_at: culprit_model::UtcInstant::parse("2026-01-01T10:00:00Z").unwrap(),
        records: 1,
        checkpoint_records: 1,
        scope_bindings: BTreeMap::from([(key.clone(), scope.clone())]),
    };
    let wire = serde_json::to_value(&original).unwrap();
    assert_eq!(wire["scope_bindings"][&key], scope.0);
    let mut decoded: DiagnosticCaptureDescription<Scope> = serde_json::from_value(wire).unwrap();
    assert_eq!(decoded, original);
    assert_eq!(decoded.work_key().unwrap(), original.work_key().unwrap());
    assert!(decoded.is_valid());
    assert!(decoded.accepts_scope(&scope));
    decoded.checkpoint_records = 0;
    assert!(!decoded.is_valid());
    decoded.checkpoint_records = original.checkpoint_records;
    decoded.records = MAX_DIAGNOSTIC_EPISODES as u32 + 1;
    assert!(!decoded.is_valid());
    decoded.records = original.records;
    let replaced = Scope("replacement".into());
    decoded.scope_bindings.insert(key, replaced.clone());
    assert!(!decoded.is_valid());
    assert!(!decoded.accepts_scope(&scope));
    assert!(!decoded.accepts_scope(&replaced));
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
struct Episode {
    id: String,
    target: CollectionTarget,
    retained: bool,
}
impl CheckpointEpisode for Episode {
    const CONTROLLER_VERSION: u32 = 1;

    fn checkpoint_identity(&self) -> Option<(&str, &CollectionTarget)> {
        self.retained.then_some((&self.id, &self.target))
    }

    fn visit_checkpoint_originals<'a>(&'a self, _receipts: &mut RevisionEvidence<'a>) -> Result<()> {
        Ok(())
    }
}

fn database(name: &str) -> CollectionTarget {
    DatabaseIdentity::server(EngineId::from_static("fixture-first"), name, "db.example.test", 1000, None).into()
}

#[test]
fn shared_incidents_keep_the_exact_owner_and_its_native_epoch() {
    use DiagnosticInputIneligibility as Issue;
    use culprit_model::NativeIdentity;

    let owner = |id| SharedResourceIdentity {
        engine: database("orders").engine(),
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("deployment"),
        native: NativeIdentity::new(id),
    };
    let member = owner("first");
    let target = CollectionTarget::Shared(member.clone());
    let partition = |id, epoch| SourcePartition::InstanceLocal { member: Some(owner(id)), epoch };
    let accepts = |kind| kind == SharedResourceKind::Instance;
    let qualified = partition("first", Some("start".into()));
    assert_eq!(qualified.diagnostic_member(&target, accepts), Ok(&member));
    assert_eq!(qualified.diagnostic_member(&database("orders"), accepts), Ok(&member));
    assert_eq!(partition("second", None).diagnostic_member(&target, accepts), Err(Issue::SharedOwnerMismatch));
    assert_eq!(partition("first", None).diagnostic_member(&target, accepts), Err(Issue::NativeEpochUnavailable));
    assert_eq!(SourcePartition::Target.diagnostic_member(&target, accepts), Err(Issue::SharedOwnershipUnavailable));
    assert_eq!(
        SourcePartition::Target.diagnostic_member(&database("orders"), accepts),
        Err(Issue::DatabaseReadOwnerUnavailable)
    );
}

#[test]
fn a_query_history_needs_to_know_who_served_it() {
    let target = database("orders");
    let member = SharedResourceIdentity {
        engine: target.engine(),
        kind: SharedResourceKind::Instance,
        namespace: culprit_model::NativeIdentity::new("deployment"),
        native: culprit_model::NativeIdentity::new("first"),
    };
    let reader = NativeReadContext {
        target: target.clone(),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("start".into()) },
        observed_from: "2026-01-01T10:00:00Z".into(),
        observed_until: "2026-01-01T10:00:01Z".into(),
        database_writable: Some(true),
    };
    let unknown = Err(DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable);
    assert_eq!(qualify_history_reader(&target, Some(&reader)), Ok(()));
    assert_eq!(qualify_history_reader(&target, None), unknown);
    assert_eq!(qualify_history_reader(&database("other"), Some(&reader)), unknown);
    let unnamed = NativeReadContext { partition: SourcePartition::Target, ..reader };
    assert_eq!(qualify_history_reader(&target, Some(&unnamed)), unknown);
}

fn part(index: u32) -> DiagnosticCheckpointPart<Episode> {
    let target = database("orders");
    let mut part = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: 1,
        target: target.clone(),
        input: parent(),
        part: index,
        parts: 2,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![Episode { id: index.to_string(), target, retained: true }],
    };
    part.id = part.expected_id().unwrap();
    part
}

#[test]
fn checkpoint_assembly_requires_each_part_and_rechecks_episode_ownership_and_uniqueness() {
    let recorded = Recorded::Crowd(RecordedCrowd {
        scope: digest(b"scope"),
        source: "statement-history".into(),
        crowd: WaitCrowd { trouble: "page-7".into(), at: UtcInstant::parse("2026-12-26T14:00:00Z").unwrap() },
    });
    let mut first = part(0);
    first.recorded = vec![recorded.clone()];
    let second = part(1);
    let wire = serde_json::to_vec(&[&second, &first]).unwrap();
    let decoded: Vec<DiagnosticCheckpointPart<Episode>> = serde_json::from_slice(&wire).unwrap();
    let checkpoint = DiagnosticCheckpointPart::assemble(decoded).unwrap();
    assert_eq!(checkpoint.episodes[0].id, "0");
    assert_eq!(checkpoint.episodes[1].id, "1");
    assert_eq!(checkpoint.recorded, std::slice::from_ref(&recorded));
    assert!(checkpoint.key().is_ok());
    assert!(DiagnosticCheckpointPart::assemble(vec![first.clone()]).is_err());
    let mut other = second.clone();
    other.episodes[0].id.clone_from(&first.episodes[0].id);
    assert!(other.is_valid());
    assert!(DiagnosticCheckpointPart::assemble(vec![first.clone(), other]).is_err());
    let mut other = second.clone();
    other.episodes[0].target = database("another");
    assert!(DiagnosticCheckpointPart::assemble(vec![first.clone(), other]).is_err());
    let mut other = second.clone();
    other.recorded = vec![recorded];
    assert!(DiagnosticCheckpointPart::assemble(vec![first.clone(), other]).is_err(), "only the first part has it");
    let mut other = first.clone();
    other.episodes.clear();
    assert!(other.is_valid(), "it can take a whole part");
    let mut other = second;
    other.episodes[0].retained = false;
    assert!(DiagnosticCheckpointPart::assemble(vec![first, other]).is_err());
}

#[test]
fn a_refusal_says_whether_it_loses_the_whole_sample_and_whether_its_question_can_still_be_proven() {
    let (rule, name) = (None, String::from("one"));
    for (refusal, loses_sample, leaves_question_unproven) in [
        (DiagnosisRefusal::ClockWentBack, true, false),
        (DiagnosisRefusal::HistoryMissing, true, true),
        (DiagnosisRefusal::Content { rule: rule.clone() }, true, false),
        (DiagnosisRefusal::Answer { rule: rule.clone() }, true, true),
        (DiagnosisRefusal::Quarantined { rule: rule.clone() }, true, false),
        (DiagnosisRefusal::Question { question: name.clone(), rule: rule.clone() }, false, false),
        (DiagnosisRefusal::Incident { incident: name.clone(), rule: rule.clone() }, false, false),
        (DiagnosisRefusal::Unfollowed { incident: name.clone(), opened_by: "LockWait".into(), rule }, false, false),
        (DiagnosisRefusal::NoRoom { incident: name.clone(), opened_by: "PageWait".into() }, false, false),
        (DiagnosisRefusal::Forgotten { incident: name, opened_by: "PageWait".into() }, false, false),
        (DiagnosisRefusal::ServerForgotten, false, false),
    ] {
        assert_eq!(refusal.loses_sample(), loses_sample, "{refusal:?}");
        assert_eq!(refusal.leaves_question_unproven(), leaves_question_unproven, "{refusal:?}");
    }
}

#[test]
fn a_header_names_only_some_incidents_for_each_cause() {
    let no_room = |incident: usize, kind: &str| DiagnosisRefusal::NoRoom {
        incident: format!("{incident:064}"),
        opened_by: kind.to_owned(),
    };
    let others = [no_room(9_999, "PageWait"), DiagnosisRefusal::HistoryMissing];
    let mut refusals =
        (0..MAX_DIAGNOSTIC_EPISODES).map(|incident| no_room(incident, "LockWait")).collect::<BTreeSet<_>>();
    refusals.extend(others.clone());
    let named = named_refusals(&refusals);
    assert_eq!(named.len(), NAMED_FOR_A_CAUSE + others.len());
    assert!(named.is_subset(&refusals) && others.iter().all(|other| named.contains(other)));
}

/// Whatever stands in a later part is lost, because the assembled checkpoint takes it from the first one.
#[test]
fn a_later_part_of_a_checkpoint_cannot_bring_what_the_polls_or_the_ended_statements_left() {
    use crate::blocking::{PollWatch, PollWatches, ShortWaits, WatchMark};
    use culprit_model::{Counter, NativeIdentity, workload::family::StatementId};

    let at = UtcInstant::parse("2026-12-26T14:00:00Z").unwrap();
    let member = SharedResourceIdentity {
        engine: database("orders").engine(),
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("deployment"),
        native: NativeIdentity::new("first"),
    };
    let watches = PollWatches::from(PollWatch {
        scope_id: digest(b"scope"),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("start".into()) },
        hides_its_start: false,
        at: at.clone(),
        reached: WatchMark { polls: 1, covered_ms: Counter::new(0) },
        ended: vec![],
        short: ShortWaits::default(),
        pausing: vec![],
        long: vec![],
        texts: vec![],
        spoken_for: vec![],
    });
    let ended = vec![EndedStatement {
        id: digest(b"incident"),
        scope: digest(b"scope"),
        statement: StatementId::HashOnly { hash: "0A".into(), schema: None },
        last_seen_at: at,
    }];
    for (first, name) in [
        (DiagnosticCheckpointPart { watches, ..part(0) }, "what the polls left"),
        (DiagnosticCheckpointPart { ended, ..part(0) }, "the statements whose incidents ended"),
    ] {
        assert!(first.is_valid(), "{name}");
        let mut later = DiagnosticCheckpointPart { part: 1, ..first };
        later.id = later.expected_id().unwrap();
        assert!(!later.is_valid(), "{name}");
    }
}

/// The next start goes on from it. With a damaged one an incident would go on with the evidence of another.
#[test]
fn a_checkpoint_is_of_one_read_of_one_database_and_has_only_whole_records() {
    use crate::diagnostic_revision::EndedStatement;
    use culprit_model::workload::family::StatementId;
    let valid = |change: fn(&mut DiagnosticCheckpointPart<Episode>)| {
        let mut part = part(0);
        part.ended = vec![EndedStatement {
            id: digest(b"incident"),
            scope: digest(b"scope"),
            statement: StatementId::HashOnly { hash: "0x1".into(), schema: None },
            last_seen_at: UtcInstant::parse("2026-12-26T14:00:00Z").unwrap(),
        }];
        part.recorded = vec![Recorded::Crowd(RecordedCrowd {
            scope: digest(b"scope"),
            source: "statement-history".into(),
            crowd: WaitCrowd { trouble: "page-7".into(), at: UtcInstant::parse("2026-12-26T14:00:00Z").unwrap() },
        })];
        change(&mut part);
        part.id = part.expected_id().unwrap_or_default();
        let is_valid = part.is_valid();
        let DiagnosticCheckpointPart { controller_version, target, input, watches, ended, recorded, episodes, .. } =
            part;
        let whole = DiagnosticCheckpoint { controller_version, target, input, watches, ended, recorded, episodes };
        assert_eq!(whole.is_valid(), is_valid);
        is_valid
    };
    assert!(valid(|_| {}) && valid(|part| part.episodes.clear()));
    assert!(!valid(|part| part.controller_version = 0));
    assert!(!valid(|part| {
        part.episodes.clear();
        part.input.source_scope_id.clear();
    }));
    assert!(!valid(|part| {
        part.episodes.clear();
        part.target = database(" ");
    }));
    assert!(!valid(|part| {
        let named = |id: usize| Episode { id: id.to_string(), ..part.episodes[0].clone() };
        part.episodes = (0..=MAX_DIAGNOSTIC_EPISODES).map(named).collect();
    }));
    assert!(!valid(|part| part.ended[0].scope.clear()));
    assert!(!valid(|part| {
        let Recorded::Crowd(crowd) = &mut part.recorded[0] else { unreachable!() };
        crowd.scope.clear();
    }));
}

/// An incident that ends by mistake hides a trouble that goes on.
#[test]
fn only_another_read_that_covers_the_trouble_can_show_that_it_is_over() {
    use crate::{NativeRecordIdentity, source_read::tests::episode::evidence};
    use DiagnosticRecoveryProof::{ObservedHealthySubject, QuietHours, ReplicationGaugeReturned};
    let original = evidence("first");
    let of = |proof: &DiagnosticRecoveryProof, spans| proof.qualifies(&original, |_| spans);
    let (capture, now) = (evidence("later").capture_ref(), UtcInstant::parse("2026-12-26T14:00:00Z").unwrap());
    let whole = DiagnosticRecoveryProof::CompleteScope { capture: capture.clone() };
    assert!(of(&whole, true) && !of(&whole, false));
    assert!(!of(&DiagnosticRecoveryProof::CompleteScope { capture: original.capture_ref() }, true), "it shows it");

    let healthy = |observation: DiagnosticEvidenceRef, compared_with: Option<DiagnosticEvidenceRef>| {
        let (capture, observed_at) = (capture.clone(), now.clone());
        let compared_with = compared_with.map(Box::new);
        of(&ObservedHealthySubject { observation: observation.into(), compared_with, capture, observed_at }, true)
    };
    let native_key = NativeRecordIdentity::Operational { source: "waits".into(), key: digest(b"another row") };
    let other_row = || DiagnosticEvidenceRef { native_key: native_key.clone(), ..evidence("later") };
    assert!(healthy(evidence("later"), None) && !healthy(other_row(), None));
    assert!(!healthy(evidence("another read"), None));
    assert!(!healthy(DiagnosticEvidenceRef { batch_id: String::new(), ..evidence("later") }, None));
    assert!(healthy(other_row(), Some(evidence("first"))), "one row can have several subjects");
    assert!(!healthy(evidence("later"), Some(evidence("later"))), "a read can't be compared with itself");
    assert!(!healthy(evidence("later"), Some(DiagnosticEvidenceRef { batch_id: String::new(), ..evidence("first") })));

    let returned = |reference: DiagnosticEvidenceRef| {
        let point = ReplicationPressurePoint { reference, value: culprit_model::Counter::new(1) };
        of(&ReplicationGaugeReturned { capture: capture.clone(), observed_at: now.clone(), point: point.into() }, true)
    };
    assert!(returned(evidence("later")) && !returned(evidence("another read")));
    assert!(!returned(DiagnosticEvidenceRef { batch_id: String::new(), ..evidence("later") }));

    let quiet = |since: &str| {
        let since = UtcInstant::parse(since).unwrap();
        of(&QuietHours { capture: capture.clone(), since, until: now.clone() }, true)
    };
    assert!(quiet("2026-12-26T12:00:00Z") && !quiet("2026-12-26T14:00:00Z"), "no hour was read");
}
