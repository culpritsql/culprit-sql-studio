//! An incident that goes on after its first original was delivered and removed here.
use super::*;
use crate::collector::{
    answers::{self, NewAnswer},
    delivery::recovery::stage_and_commit,
    outbox::{
        records::answers::{LastAnswer, charged_bytes, read},
        tests::{eviction, restored_diagnostics},
    },
};
use culprit_core::{
    retained_synthesis::{ChecksSynthesizer, EarlierAnalyses},
    telemetry::{ExportedRecord, ObservationBody, TelemetryRecord},
};
use culprit_model::{derived_diagnosis::DerivedParticipantRole, plan::DefinitionPayload};
use culprit_protocol::DiagnosticRecoveryProof;

pub(in crate::collector) type SeenIncidents = Arc<Mutex<Vec<Analyzed>>>;

/// One analysis: its incidents, how many earlier answers it knew, and the rows of its capture.
type Analyzed = (Vec<DerivedIncident>, usize, Vec<ExportedRecord>);

/// The rules that the product uses. Keeps the incidents of each analysis, and what it knew about them before.
struct RealAnalysis {
    checks: ChecksSynthesizer,
    seen: SeenIncidents,
}

impl Synthesizer for RealAnalysis {
    fn analyzer(&self) -> ComponentVersion {
        ChecksSynthesizer::builtin_analyzer()
    }

    fn rules_version(&self) -> &str {
        self.checks.rules_version()
    }

    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        use culprit_synthesis::checks_synthesis::{Replay, SynthesisRequest, analyze_originals_in, replay_captures_in};
        let roster = culprit_portable_roster::builtin_roster();
        let context = input.context().iter().collect::<Vec<_>>();
        let answers = input.earlier_answers();
        let verify = SynthesisCapture::verified_original;
        let refuse = |capture: &SynthesisCapture, why| Ok(capture.refused(why));
        let Replay { reply: diagnosis, unusable } =
            replay_captures_in(input.primary(), &context, input.refused(), verify, refuse, |originals, refused| {
                let request = SynthesisRequest {
                    originals,
                    refused,
                    recorded_at: input.recorded_at(),
                    display: input.display(),
                    context_issues: input.derived_context_issues(),
                    roster: &roster,
                    analyzer: self.analyzer(),
                    rules_version: self.rules_version(),
                };
                let polls = input.seen_waits();
                let earlier = EarlierAnalyses { answers: Some(answers), polls, ..EarlierAnalyses::default() };
                analyze_originals_in(request, |selection, roster| self.checks.prepare(selection, roster, earlier))
                    .map(|replayed| replayed.diagnosis)
            })?;
        if !diagnosis.incidents.is_empty() {
            let rows = input.primary().records().to_vec();
            self.seen.lock().unwrap().push((diagnosis.incidents.clone(), answers.kept.len(), rows));
        }
        Ok(Synthesis { unusable, ..diagnosis.into() })
    }
}

pub(in crate::collector) fn real_rules(seen: &SeenIncidents) -> impl Synthesizer + use<> {
    let checks =
        ChecksSynthesizer::new(Arc::new(culprit_core::analysis::Pipeline::builtin()), "queue-answers-1").unwrap();
    RealAnalysis { checks, seen: seen.clone() }
}

pub(super) fn real_analysis(seen: &SeenIncidents) -> AutomaticSynthesis {
    AutomaticSynthesis::new(Arc::new(real_rules(seen)), CompletedCaptureBudget::default()).unwrap()
}

const SQL: &str = "UPDATE parcel SET depot = @depot WHERE route = @route";

pub(super) fn slow_update() -> ActivityObservation {
    let mut observation = restored_diagnostics::observation();
    let grammar = culprit_portable_roster::builtin_roster().require(&engine_ids::MSSQL).unwrap().grammar();
    observation.statement = DefinitionPayload::sql_with_grammar(SQL, grammar);
    observation
}

async fn diagnose(outbox: &mut Outbox, step: &str) {
    let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    let update = restored_diagnostics::pending_update(&input, step);
    outbox.commit_diagnostics(input, update).await.unwrap();
}

/// It takes two polls that see the update. The returned capture is the second one, the first original of the incident.
pub(super) async fn open_incident(outbox: &mut Outbox) -> CollectionManifest {
    restored_diagnostics::earlier_poll(outbox, slow_update(), SourcePartition::Target).await;
    let first = eviction::activity(outbox, "2020-01-01T06:00:00Z", Some(slow_update())).await;
    diagnose(outbox, "opens").await;
    first
}

pub(super) async fn analyze_all(outbox: &Outbox, analysis: &AutomaticSynthesis) {
    loop {
        match turn(outbox, analysis).await {
            SynthesisTurn::Committed { queue_retired: true, lost: None, .. } => {}
            SynthesisTurn::Idle => return,
            other => panic!("{other:?}"),
        }
    }
}

fn sql_of(incident: &DerivedIncident) -> Vec<(DerivedParticipantRole, String)> {
    let mut found = Vec::new();
    for participant in &incident.case.participants.entries {
        for statement in &participant.statements {
            if let DefinitionPayload::Available { text, .. } = &statement.statement().sql {
                found.extend(participant.all_roles().into_iter().map(|role| (role, text.clone())));
            }
        }
    }
    found
}

#[tokio::test]
async fn an_incident_keeps_its_sql_after_its_first_original_is_gone_and_the_collector_started_again() {
    for keeps_answers in [true, false] {
        let temp = tempfile::tempdir().unwrap();
        let (store, owner, contract, mut outbox) = eviction::remote_box(temp.path()).await;
        let root = temp.path().join("outbox");
        let seen = SeenIncidents::default();
        let analysis = real_analysis(&seen);
        install(&mut outbox, &analysis).await;
        let first = open_incident(&mut outbox).await;
        analyze_all(&outbox, &analysis).await;
        if !keeps_answers {
            journal_fault(&outbox, "DELETE FROM incident_answers").await;
        }
        eviction::activity(&mut outbox, "2020-01-01T06:01:00Z", None).await;
        diagnose(&mut outbox, "ends").await;

        // A queue that was restored from the archive can have the diagnosis without its original.
        let removed = original(&root, &first);
        let delivery = outbox.delivery();
        let prepared = delivery.prepare(&first.capture.observation_id, contract, vec![]).await.unwrap();
        let archived = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
        journal_fault(&outbox, "DELETE FROM diagnostic_pins").await;
        outbox.needs_room().await;
        assert!(delivery.evict(&archived).await.unwrap());
        drop((delivery, outbox));

        let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
        outbox.recover().await.unwrap();
        let owner = store.acquire().await.unwrap();
        outbox.begin_remote_epoch(&owner, 100).await.unwrap();
        install(&mut outbox, &analysis).await;
        analyze_all(&outbox, &analysis).await;
        let seen = seen.lock().unwrap();
        let [(opened, 0, _), (ended, known_before, _)] = seen.as_slice() else { panic!("{seen:?}") };
        let ([opened], [ended]) = (opened.as_slice(), ended.as_slice()) else { panic!("{seen:?}") };
        assert_eq!(opened.entry.episode_id, ended.entry.episode_id);
        assert_eq!((opened.earlier.as_ref(), *known_before), (None, usize::from(keeps_answers)));
        let suffered = sql_of(opened);
        assert!(matches!(suffered.as_slice(), [(DerivedParticipantRole::Affected, text)] if text.contains("parcel")));
        if keeps_answers {
            assert_eq!(sql_of(ended), suffered);
            let earlier = ended.earlier.as_ref().unwrap();
            assert_eq!(earlier.analysis_id, opened.analysis_id);
            assert_eq!(earlier.captures, [removed]);
        } else {
            assert_eq!((sql_of(ended), ended.earlier.as_ref()), (Vec::new(), None), "nothing is invented");
        }
    }
}

/// It can come back, and until then its answer gets old like that of any other that ended.
#[tokio::test]
async fn an_answer_stays_only_as_long_as_its_incident_goes_on_even_if_that_can_come_back() {
    let temp = tempfile::tempdir().unwrap();
    let (_store, _owner, _contract, mut outbox) = eviction::remote_box(temp.path()).await;
    let seen = SeenIncidents::default();
    let analysis = real_analysis(&seen);
    install(&mut outbox, &analysis).await;
    open_incident(&mut outbox).await;
    analyze_all(&outbox, &analysis).await;
    eviction::activity(&mut outbox, "2020-01-01T06:01:00Z", None).await;
    diagnose(&mut outbox, "ends").await;
    analyze_all(&outbox, &analysis).await;
    let seen = seen.lock().unwrap();
    let [(opened, _, first), (ended, _, last)] = seen.as_slice() else { panic!("{seen:?}") };
    let is_open = |incidents: &[DerivedIncident], rows: &[ExportedRecord]| {
        let [answer] = answers::of(rows, incidents).try_into().unwrap_or_else(|_| panic!("one incident"));
        answer.is_open
    };
    assert!(is_open(opened, first));
    assert!(!is_open(ended, last));

    let mut quiet = last.clone();
    for row in &mut quiet {
        let TelemetryRecord::Operational(sample) = &mut row.record else { continue };
        let ObservationBody::DiagnosticRevision(revision) = &mut sample.body else { continue };
        let episode = &mut revision.episode;
        let at = |time: &str| culprit_model::UtcInstant::try_from(time.to_owned()).unwrap();
        episode.recovery = Some(DiagnosticRecoveryProof::QuietHours {
            capture: episode.first.capture_ref(),
            since: at("2020-01-01T06:00:00Z"),
            until: at("2020-01-01T06:01:00Z"),
        });
        assert!(episode.retained_in_checkpoint(), "it can come back");
    }
    assert!(!is_open(ended, &quiet));
}

/// So many incidents of a day are too much for the room that the journal has for answers.
const A_DAY: usize = 24;
const AN_HOUR: usize = 20;

/// Large answers of a whole day, one hour after the other. In each hour one incident begins that goes on.
async fn a_day_of_others(outbox: &Outbox, like: &DerivedIncident) {
    let mut large = like.clone();
    large.verification = "a".repeat(100_000);
    outbox
        .files
        .run(|| {
            move |files| {
                let limits = OutboxLimits::default();
                for hour in 0..A_DAY {
                    let at = format!("2020-01-0{}T{:02}:30:00Z", 1 + (7 + hour) / 24, (7 + hour) % 24);
                    let of_this_hour: Vec<_> = (0..AN_HOUR).map(|n| other(&large, hour, n)).collect();
                    files.journal.with_tx(|tx| answers::save(tx, &of_this_hour, "analysis", &at, &limits))?;
                }
                Ok(())
            }
        })
        .await
        .unwrap();
}

fn other(like: &DerivedIncident, hour: usize, n: usize) -> NewAnswer {
    let mut incident = like.clone();
    incident.entry.episode_id = name(hour, n);
    NewAnswer { incident, is_open: n == 0 }
}

/// Answers of the same time leave in the order of their names.
fn name(hour: usize, n: usize) -> String {
    format!("other-{hour:02}-{n:02}")
}

/// The room for answers is what can fill up in a long day, and not the size of one of them.
#[tokio::test]
async fn a_day_of_incidents_costs_only_the_oldest_that_are_over_their_answer_and_that_is_said() {
    for goes_on in [true, false] {
        let temp = tempfile::tempdir().unwrap();
        let (.., mut outbox) = eviction::remote_box(temp.path()).await;
        let seen = SeenIncidents::default();
        let analysis = real_analysis(&seen);
        install(&mut outbox, &analysis).await;
        open_incident(&mut outbox).await;
        analyze_all(&outbox, &analysis).await;
        let opened = seen.lock().unwrap()[0].0[0].clone();
        // It is the oldest of all, whether it goes on or not.
        journal_fault(&outbox, "UPDATE incident_answers SET saved_at=unixepoch('2020-01-01T06:00:00Z')").await;
        if !goes_on {
            journal_fault(&outbox, "UPDATE incident_answers SET is_open=0").await;
        }
        a_day_of_others(&outbox, &opened).await;

        let first = opened.entry.episode_id.clone();
        let (bytes, first, others) = outbox
            .files
            .run(|| {
                move |files| {
                    files.journal.with_conn(|conn| {
                        let of_an_hour = |hour| (0..AN_HOUR).map(move |n| read(conn, &name(hour, n)));
                        let others = (0..A_DAY).map(|hour| of_an_hour(hour).collect::<Result<Vec<_>>>());
                        Ok((charged_bytes(conn)?, read(conn, &first)?, others.collect::<Result<Vec<_>>>()?))
                    })
                }
            })
            .await
            .unwrap();
        assert!(bytes <= 32 * 1024 * 1024 && A_DAY * AN_HOUR * 100_000 > 32 * 1024 * 1024, "{bytes}");
        let is_kept = |answer: &Option<LastAnswer>| matches!(answer, Some(LastAnswer::Kept(_)));
        assert_eq!(is_kept(&first), goes_on, "nothing that goes on is lost");
        assert!(others.iter().all(|hour| is_kept(&hour[0])), "nothing that goes on is lost");
        let over: Vec<_> = others.iter().flat_map(|hour| &hour[1..]).collect();
        let gone = over.iter().take_while(|answer| ***answer == Some(LastAnswer::NotKept)).count();
        assert!((1..over.len()).contains(&gone), "{gone}");
        assert!(over[gone..].iter().all(|answer| is_kept(answer)), "the oldest go first");

        eviction::activity(&mut outbox, "2020-01-01T06:01:00Z", None).await;
        diagnose(&mut outbox, "ends").await;
        analyze_all(&outbox, &analysis).await;
        let seen = seen.lock().unwrap();
        let (ended, known_before, _) = seen.last().unwrap();
        assert_eq!((seen.len(), *known_before), (2, usize::from(goes_on)));
        let limit = culprit_model::t!("view.synthesis.limit.earlier_answer_not_kept");
        let is_said = ended[0].entry.reasons.iter().any(|said| said.as_str() == limit);
        assert_eq!(is_said, !goes_on, "{:?}", ended[0].entry.reasons);
    }
}
