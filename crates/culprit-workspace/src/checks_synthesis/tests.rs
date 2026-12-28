use super::case_reading::{Ran, TakingPart};
use super::test_support::{CAPTURE_CHECK, CaptureFinding, Reports};
use super::*;
use culprit_core::SnapshotDraft;
use culprit_model::{
    Severity,
    check_evidence::CheckStatus,
    coverage::StateSourceCoverage,
    derived_diagnosis::{
        DerivedAttributionStatus, DerivedContextIssue, DerivedOutputCoverage, DerivedOutputGap,
        DerivedParticipantRole as Role,
    },
    error::Result,
    finding::Actionability,
    plan::ActivityClient,
    time::canonical_time,
};
use culprit_native_collector::collector::analytical::test_support::LocalCaptureFixture;
use culprit_native_collector::collector::outbox::CompletedCaptureBudget;
use culprit_native_collector::collector::synthesis::SynthesisRequest;
#[cfg(test)]
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticLifecycle, TelemetryStream,
    derived_diagnosis::{DerivedLeftOut, MAX_DERIVED_ROWS, participants::DerivedActor},
};

use culprit_model::limits::OperationGuard;
use std::sync::atomic::{AtomicBool, Ordering};

fn synthesizer() -> ChecksSynthesizer {
    ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "controlled-rules-1",
        Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap()
}
fn original(fixture: &LocalCaptureFixture) -> DiagnosticCaptureRef {
    fixture.original_reference()
}

/// These tests are about rules, so how fast this machine is mustn't matter. Their clock stands still while they work.
async fn run(
    fixture: &LocalCaptureFixture,
    context: Vec<DiagnosticCaptureRef>,
    synthesizer: ChecksSynthesizer,
) -> Result<DerivedDiagnosis> {
    let guard = OperationGuard::until_dropped();
    fixture
        .outbox
        .as_ref()
        .unwrap()
        .delivery()
        .with_synthesis_inputs(
            SynthesisRequest { primary: original(fixture), context, budget: CompletedCaptureBudget::default() },
            guard.handle(),
            (),
            move |input| synthesizer.synthesize(&input).map(|synthesis| synthesis.diagnosis),
        )
        .await
}
#[tokio::test(start_paused = true)]
async fn sealed_query_original_reuses_native_checks_without_warehouse_handles_or_source_work() {
    let (source, records) = crate::capture_fixtures::queries::query_evidence();
    let fixture = LocalCaptureFixture::query_history(source, records).await;
    assert_eq!(fixture.manifest.source_queries, 0);
    let guard = OperationGuard::until_dropped();
    let output = fixture
        .outbox
        .as_ref()
        .unwrap()
        .delivery()
        .with_synthesis_inputs(
            SynthesisRequest {
                primary: original(&fixture),
                context: vec![],
                budget: CompletedCaptureBudget::default(),
            },
            guard.handle(),
            (),
            move |input| {
                let policy = synthesizer();
                let native = input.primary().verified_original()?;
                let roster = culprit_portable_roster::builtin_roster();
                let mut expected = Vec::new();
                crate::collected_evidence::analyze_original_for_findings(
                    &native,
                    &native.original().key()?,
                    policy.pipeline(),
                    &crate::collected_evidence::catalogs::CatalogContext::default(),
                    &roster,
                    &mut |report| {
                        let snapshot = culprit_core::ResolvedSnapshot::resolve(&report.snapshot, &roster)?;
                        for finding in &report.findings {
                            expected.push(culprit_core::redact::redact_finding_in(finding, &snapshot)?);
                        }
                        Ok(())
                    },
                )?;
                let output = policy.synthesize(&input)?.diagnosis;
                assert_eq!(output.findings.iter().map(|row| row.finding.clone()).collect::<Vec<_>>(), expected);
                assert_eq!(output.description.inputs[0].capture, *input.primary().original());
                assert_eq!(output.description.recorded_at, canonical_time(input.recorded_at())?);
                assert_eq!(
                    output
                        .findings
                        .iter()
                        .map(|row| &row.display.connection_alias)
                        .collect::<std::collections::BTreeSet<_>>(),
                    if output.findings.is_empty() {
                        Default::default()
                    } else {
                        std::collections::BTreeSet::from([&input.display().connection_alias])
                    }
                );
                assert_eq!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
                assert!(matches!(
                    output.description.output_coverage.changes,
                    DerivedOutputCoverage::ContextUnavailable {
                        reason: DerivedOutputGap::CatalogComparisonUnavailable
                    }
                ));
                assert!(output.changes.is_empty());
                assert!(output.incidents.is_empty());
                assert!(!serde_json::to_string(&output).unwrap().contains("fixture-private-literal"));
                Ok(output)
            },
        )
        .await
        .unwrap();
    output.validate().unwrap();
}
#[tokio::test(start_paused = true)]
async fn resolved_and_pending_revisions_keep_canonical_history_and_unknown_unopened_queries() {
    for resolved in [false, true] {
        let fixture = LocalCaptureFixture::diagnostic_history(resolved).await;
        let output = run(&fixture, vec![], synthesizer()).await.unwrap();
        assert_eq!(output.incidents.len(), 1);
        let incident = &output.incidents[0];
        assert_eq!(
            incident.entry.lifecycle,
            if resolved { DiagnosticLifecycle::Resolved } else { DiagnosticLifecycle::Active }
        );
        assert_eq!(incident.entry.original.as_ref(), Some(&incident.revision_reference));
        assert!(!incident.entry.evidence.is_empty());
        assert!(incident.case.participants.is_empty());
        assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished);
        assert!(matches!(output.description.output_coverage.changes, DerivedOutputCoverage::ContextUnavailable { .. }));
        assert_eq!(output.description.output_coverage.incidents, DerivedOutputCoverage::Evaluated);
    }
}
#[tokio::test(start_paused = true)]
async fn original_affected_query_is_not_relabelled_as_culprit_and_native_clocks_stay_independent() {
    let fixture = LocalCaptureFixture::diagnostic_history(false).await;
    let SourceObservation::Diagnostics(header) = &fixture.manifest.description.as_ref().unwrap().observation else {
        panic!()
    };
    let output = run(&fixture, vec![header.parent.clone()], synthesizer()).await.unwrap();
    let incident = &output.incidents[0];
    let affected = incident.only(Role::Affected);
    assert!(matches!(affected.actor, Some(DerivedActor::Activity(_))) && affected.sql().is_some());
    // It named the session that it waits for. The poll didn't list that one, so nothing else is known about it.
    let [named] = incident.others()[..] else { panic!("{:?}", incident.case.participants) };
    assert_eq!(named.session_id().as_deref(), Some("62"));
    assert!(named.statements.is_empty() && incident.blames_no_statement());
    assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished);
    assert!(incident.original_interval.is_none());
    assert_eq!(incident.entry.original.as_ref(), Some(&incident.revision_reference));
    assert!(output.description.contains_capture_for(&affected.sightings[0].evidence));
    // The time of the analysis is that of its incident, from the first poll that saw it to the last.
    let seen = [&incident.entry.first_seen_at, &incident.entry.last_seen_at].map(|at| at.canonical());
    assert_eq!([&output.description.observed_from, &output.description.observed_until], seen.each_ref());
    assert!(!output.description.context_issues.contains(&DerivedContextIssue::UnknownServerTime));
    assert!(
        chrono::DateTime::parse_from_rfc3339(&output.description.recorded_at).unwrap()
            >= chrono::DateTime::parse_from_rfc3339(&output.description.judged_read_until).unwrap()
    );
}
#[tokio::test(start_paused = true)]
async fn cancelled_or_tampered_originals_do_not_enter_the_pure_pipeline() {
    let (source, records) = crate::capture_fixtures::queries::query_evidence();
    let fixture = LocalCaptureFixture::query_history(source, records).await;
    let entered = Arc::new(AtomicBool::new(false));
    let observed = entered.clone();
    let guard = OperationGuard::until_dropped();
    let operation = guard.handle();
    drop(guard);
    let result = fixture
        .outbox
        .as_ref()
        .unwrap()
        .delivery()
        .with_synthesis_inputs(
            SynthesisRequest { primary: original(&fixture), context: vec![], budget: Default::default() },
            operation,
            (),
            move |_| {
                observed.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .await;
    assert!(result.is_err());
    assert!(!entered.load(Ordering::SeqCst));
    let reference = original(&fixture);
    let file = &fixture.manifest.files[0];
    std::fs::write(fixture.capture_directory.join(&file.file), b"private-synthesis-tamper").unwrap();
    let observed = entered.clone();
    let guard = OperationGuard::until_dropped();
    let error = fixture
        .outbox
        .as_ref()
        .unwrap()
        .delivery()
        .with_synthesis_inputs(
            SynthesisRequest { primary: reference, context: vec![], budget: Default::default() },
            guard.handle(),
            (),
            move |_| {
                observed.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .unwrap_err();
    assert!(!entered.load(Ordering::SeqCst));
    assert!(!serde_json::to_string(&error).unwrap().contains("private-synthesis-tamper"));
}
#[tokio::test(start_paused = true)]
async fn unqualified_task_point_has_no_caller_or_allocating_query_but_checked_child_can_retain_db_client() {
    let cases = crate::capture_fixtures::task_space::task_space_evidence_cases();
    for qualified in [true, false] {
        let (source, mut records) = cases[0].clone();
        records.truncate(1);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::TaskSpace(task),
                )),
            ..
        }) = &mut records[0]
        else {
            panic!()
        };
        if qualified {
            task.request.as_mut().unwrap().client = Some(ActivityClient {
                application: Some("native-app".into()),
                user: Some("native-user".into()),
                host: None,
            });
        } else {
            task.request = None;
            task.before_check = None;
            task.after_check = None;
            task.statement_identity = None;
            task.plan_identity = None;
        }
        let mut source = source;
        let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation
        else {
            panic!()
        };
        header.records = 1;
        header.sources[0] = StateSourceCoverage::observed(header.sources[0].source.clone(), 1, true);
        let fixture = LocalCaptureFixture::snapshot(source, records).await;
        let guard = OperationGuard::until_dropped();
        fixture
            .outbox
            .as_ref()
            .unwrap()
            .delivery()
            .with_synthesis_inputs(
                SynthesisRequest { primary: original(&fixture), context: vec![], budget: Default::default() },
                guard.handle(),
                (),
                move |input| {
                    let view = input.primary().verified_original()?;
                    let explanation =
                        explanations::original_observation_in(&view, 0, crate::fixture_admission::fixture_roster())?;
                    if qualified {
                        let [seen] = explanation.participants.entries.as_slice() else { panic!("one session") };
                        assert_eq!(seen.client.as_ref().unwrap().user.as_deref(), Some("native-user"));
                        assert_eq!(seen.sightings[0].evidence.stream, TelemetryStream::OperationalSamples);
                    } else {
                        assert!(explanation.participants.is_empty());
                    }
                    Ok(())
                },
            )
            .await
            .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn injected_pipeline_rules_and_capture_wide_basis_are_preserved_without_the_findings_that_have_no_room() {
    for too_large in [false, true] {
        let (source, records) = crate::capture_fixtures::queries::query_evidence();
        let fixture = LocalCaptureFixture::query_history(source, records).await;
        let pipeline = Arc::new(culprit_core::analysis::Pipeline::builtin().with_check_in(
            Arc::new(CaptureFinding { too_large }),
            culprit_model::CheckEngines::Admitted(crate::fixture_admission::fixture_roster()),
        ));
        let policy = ChecksSynthesizer::new_in(
            pipeline,
            "controlled-plugin-policy-2",
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        assert_eq!(policy.rules_version(), "controlled-plugin-policy-2");
        let output = run(&fixture, vec![], policy).await.unwrap();
        if too_large {
            assert!(output.findings.iter().all(|row| row.finding.check != CAPTURE_CHECK));
            assert_eq!(output.description.left_out.unwrap().findings[CAPTURE_CHECK], 2);
        } else {
            assert_eq!(output.description.left_out, None);
            let finding = output.findings.iter().find(|row| row.finding.check == "controlled-capture").unwrap();
            assert!(finding.inputs.is_empty());
            assert!(!output.description.inputs.is_empty());
            assert_eq!(output.description.rules_version, "controlled-plugin-policy-2");
        }
    }
}

/// The findings of an analysis whose controlled check reports these, and what the analysis says about the others.
async fn analysis_of(report: fn(Finding) -> Vec<Finding>) -> (Vec<Finding>, Option<DerivedLeftOut>, Vec<String>) {
    let (source, records) = crate::capture_fixtures::queries::query_evidence();
    let fixture = LocalCaptureFixture::query_history(source, records).await;
    let pipeline = Arc::new(culprit_core::analysis::Pipeline::builtin().with_check_in(
        Arc::new(Reports(report)),
        culprit_model::CheckEngines::Admitted(crate::fixture_admission::fixture_roster()),
    ));
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let synthesizer = ChecksSynthesizer::new_in(pipeline, "controlled-rules-1", roster).unwrap();
    let output = run(&fixture, vec![], synthesizer).await.unwrap();
    let limitations = output.description.limitations();
    (output.findings.into_iter().map(|row| row.finding).collect(), output.description.left_out, limitations)
}

fn named(one: &Finding, name: &str, change: impl FnOnce(&mut Finding)) -> Finding {
    let mut one = one.clone();
    one.base.id = culprit_model::FindingId::new(&one.base.check, name).unwrap();
    change(&mut one);
    one
}

/// One row is saved with at most 256 KB, and JSON knows no infinite number.
#[tokio::test(start_paused = true)]
async fn a_finding_that_cannot_be_saved_costs_only_itself_and_the_analysis_names_its_check() {
    let (without, _, before) = analysis_of(|_| vec![]).await;
    let (saved, left_out, limitations) = analysis_of(|one| {
        let huge = |one: &mut Finding| one.base.verify = vec!["Compare originals".into(); 25_000];
        let infinite = |one: &mut Finding| {
            one.base.metrics = vec![culprit_model::Metric::new("Rows", f64::INFINITY, culprit_model::Unit::Count)];
        };
        vec![named(&one, "huge", huge), named(&one, "infinite", infinite), one]
    })
    .await;
    assert_eq!(saved.len(), without.len() + 1);
    let of_check = saved.iter().filter(|finding| finding.check == CAPTURE_CHECK).collect::<Vec<_>>();
    assert_eq!(of_check.len(), 1);
    assert_eq!(left_out.unwrap(), DerivedLeftOut::new(0, 0, [CAPTURE_CHECK, CAPTURE_CHECK]).unwrap());
    let said = "2 findings couldn't be saved with this analysis. Their checks: controlled-capture (2).";
    assert!(limitations.contains(&said.into()) && !before.contains(&said.into()), "{limitations:?}");
}

/// The checks report more than one analysis can save.
#[tokio::test(start_paused = true)]
async fn an_analysis_with_too_many_findings_keeps_the_most_severe_ones() {
    const REPORTED: usize = 4_200;
    let (without, _, _) = analysis_of(|_| vec![]).await;
    let (saved, left_out, _) = analysis_of(|one| {
        let severe = |one: &mut Finding| {
            (one.base.severity, one.base.actionability) = (Severity::High, Actionability::NeedsAttention);
        };
        let others = (1..REPORTED).map(|index| named(&one, &format!("other {index}"), |_| {}));
        others.chain([named(&one, "severe", severe)]).collect()
    })
    .await;
    assert_eq!(saved.len(), MAX_DERIVED_ROWS);
    assert!(saved.iter().any(|finding| finding.severity == Severity::High && finding.check == CAPTURE_CHECK));
    assert!(
        without.iter().all(|usual| saved.iter().any(|finding| finding.id == usual.id)),
        "the others are more useful"
    );
    let expected = without.len() + REPORTED - MAX_DERIVED_ROWS;
    assert_eq!(left_out.unwrap().findings[CAPTURE_CHECK] as usize, expected);
}

#[tokio::test(start_paused = true)]
async fn independent_native_populations_retain_compact_assessments_when_findings_are_empty_or_partial() {
    for (source, records) in
        crate::capture_fixtures::query_populations::query_population_evidence_cases().into_iter().take(4)
    {
        let fixture = LocalCaptureFixture::query_history(source.clone(), records).await;
        let output = run(&fixture, vec![], synthesizer()).await.unwrap();
        let evaluations = &output.description.finding_evaluations;
        assert!(evaluations.assessment_count > 0);
        assert_eq!(evaluations.assessment_count as usize, evaluations.assessments.len());
        assert_eq!(evaluations.omitted_assessments, 0);
        // A check without anything from this capture doesn't run. One that had too little says so.
        let had_too_little = [CheckStatus::Unavailable, CheckStatus::InsufficientEvidence];
        assert!(evaluations.checks.iter().any(|state| had_too_little.contains(&state.status)));
        assert!(evaluations.assessments.iter().all(|population| population.input == 0));
        assert!(output.description.input_read_complete);
        assert!(!output.description.limitations().is_empty());
        assert!(serde_json::to_vec(&output.description).unwrap().len() < 128 * 1024);
    }
}
#[tokio::test(start_paused = true)]
async fn missing_context_adds_plain_reasons_without_changing_native_lifecycle_or_selected_body_completeness() {
    let fixture = LocalCaptureFixture::diagnostic_history(true).await;
    let guard = OperationGuard::until_dropped();
    fixture
        .outbox
        .as_ref()
        .unwrap()
        .delivery()
        .with_synthesis_inputs(
            SynthesisRequest { primary: original(&fixture), context: vec![], budget: Default::default() },
            guard.handle(),
            (),
            move |input| {
                let originals =
                    input.captures().map(|capture| capture.verified_original()).collect::<Result<Vec<_>>>()?;
                let borrowed = originals.iter().collect::<Vec<_>>();
                let output = synthesizer().analyze_originals(
                    &borrowed,
                    input.recorded_at(),
                    input.display(),
                    vec![DerivedContextIssue::MissingOriginal, DerivedContextIssue::CatalogNotRetainedAsOf],
                )?;
                assert!(output.description.input_read_complete);
                assert_eq!(output.incidents[0].entry.lifecycle, DiagnosticLifecycle::Resolved);
                assert!(
                    output.incidents[0].entry.reasons.contains(&DerivedContextIssue::MissingOriginal.message().into())
                );
                assert!(output.incidents[0].case.participants.is_empty());
                assert_eq!(output.description.limitations().len(), 4);
                Ok(())
            },
        )
        .await
        .unwrap();
}
#[tokio::test(start_paused = true)]
async fn the_workspace_synthesis_adapter_admits_before_running_checks_and_preserves_full_roster_output() {
    struct MustNotPrepare;
    impl culprit_core::analysis::Prepare for MustNotPrepare {
        fn name(&self) -> &str {
            "refused-original"
        }

        fn prepare_in_roster(
            &self,
            _: &mut SnapshotDraft,
            _: culprit_core::analysis::PrepareContext<'_>,
        ) -> culprit_model::error::Result<()> {
            panic!("the Workspace adapter analyzed a capture whose owner the roster excluded");
        }
    }

    let (source, rows) = crate::capture_fixtures::queries::query_evidence();
    let engine = source.target.engine();
    let fixture = LocalCaptureFixture::query_history(source, rows).await;
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap());
    let pipeline = Arc::new(culprit_core::analysis::Pipeline::builtin().with_prepare(Arc::new(MustNotPrepare)));
    let excluded = ChecksSynthesizer::new_in(pipeline, "controlled-rules-1", roster.clone()).unwrap();
    let error = run(&fixture, vec![], excluded).await.unwrap_err();
    let expected = roster.require(&engine).unwrap_err();
    assert_eq!((error.code, error.message, error.hint), (expected.code, expected.message, expected.hint));

    let full = Arc::new(culprit_portable_roster::builtin_roster());
    let pipeline = Arc::new(culprit_core::analysis::Pipeline::builtin().with_check_in(
        Arc::new(CaptureFinding { too_large: false }),
        culprit_model::CheckEngines::Admitted(crate::fixture_admission::fixture_roster()),
    ));
    let saved = ChecksSynthesizer::new_in(
        pipeline.clone(),
        "controlled-rules-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let scoped = ChecksSynthesizer::new_in(pipeline, "controlled-rules-1", full).unwrap();
    let guard = OperationGuard::until_dropped();
    fixture
        .outbox
        .as_ref()
        .unwrap()
        .delivery()
        .with_synthesis_inputs(
            SynthesisRequest {
                primary: original(&fixture),
                context: vec![],
                budget: CompletedCaptureBudget::default(),
            },
            guard.handle(),
            (),
            move |input| {
                let saved = saved.synthesize(&input)?.diagnosis;
                let scoped = scoped.synthesize(&input)?.diagnosis;
                assert!(!scoped.findings.is_empty());
                assert_eq!(serde_json::to_vec(&saved).unwrap(), serde_json::to_vec(&scoped).unwrap());
                Ok(())
            },
        )
        .await
        .unwrap();
}
