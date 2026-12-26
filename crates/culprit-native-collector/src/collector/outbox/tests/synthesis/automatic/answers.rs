//! An incident that goes on after its first original was delivered and removed here.
use super::*;
use crate::collector::{
    delivery::recovery::stage_and_commit,
    outbox::tests::{eviction, restored_diagnostics},
};
use culprit_core::retained_synthesis::{ChecksSynthesizer, EarlierAnalyses};
use culprit_model::{derived_diagnosis::DerivedParticipantRole, plan::DefinitionPayload};

type SeenIncidents = Arc<Mutex<Vec<(Vec<DerivedIncident>, usize)>>>;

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
        use culprit_synthesis::checks_synthesis::{SynthesisRequest, analyze_originals_in, replay_captures_in};
        let roster = culprit_portable_roster::builtin_roster();
        let context = input.context().iter().collect::<Vec<_>>();
        let answers = input.earlier_answers();
        let diagnosis =
            replay_captures_in(input.primary(), &context, SynthesisCapture::verified_original, |originals| {
                let request = SynthesisRequest {
                    originals,
                    recorded_at: input.recorded_at(),
                    display: input.display(),
                    context_issues: input.derived_context_issues(),
                    roster: &roster,
                    analyzer: self.analyzer(),
                    rules_version: self.rules_version(),
                };
                let earlier = EarlierAnalyses { hours: None, answers: Some(answers) };
                analyze_originals_in(request, |selection, roster| self.checks.prepare(selection, roster, earlier))
                    .map(|replayed| replayed.diagnosis)
            })?;
        if !diagnosis.incidents.is_empty() {
            self.seen.lock().unwrap().push((diagnosis.incidents.clone(), answers.kept.len()));
        }
        Ok(diagnosis.into())
    }
}

fn real_analysis(seen: &SeenIncidents) -> AutomaticSynthesis {
    let checks =
        ChecksSynthesizer::new(Arc::new(culprit_core::analysis::Pipeline::builtin()), "queue-answers-1").unwrap();
    let analysis = RealAnalysis { checks, seen: seen.clone() };
    AutomaticSynthesis::new(Arc::new(analysis), CompletedCaptureBudget::default()).unwrap()
}

const SQL: &str = "UPDATE parcel SET depot = @depot WHERE route = @route";

fn slow_update() -> ActivityObservation {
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

async fn analyze_all(outbox: &Outbox, analysis: &AutomaticSynthesis) {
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
        restored_diagnostics::earlier_poll(&mut outbox, slow_update(), SourcePartition::Target).await;
        let first = eviction::activity(&mut outbox, "2020-01-01T06:00:00Z", Some(slow_update())).await;
        diagnose(&mut outbox, "opens").await;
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
        let [(opened, 0), (ended, known_before)] = seen.as_slice() else { panic!("{seen:?}") };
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
