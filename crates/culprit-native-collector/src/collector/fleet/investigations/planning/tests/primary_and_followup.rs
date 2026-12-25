//! Exercise the actual finite roster with a genuine existing question and its original receipts.

use super::*;
use crate::capture_fixtures::current_execution_profile::ExecutionProfileCase;
use crate::capture_fixtures::current_execution_profile::current_execution_profile_fixture;
use culprit_protocol::{
    DiagnosticAnalysisStatus,
    collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity},
};

#[test]
fn declared_child_refusals_never_remove_the_existing_primary_roster() {
    let fixture = current_execution_profile_fixture(ExecutionProfileCase::Observed);
    for issue in [
        DiagnosticAnalysisIssue::CostUnqualified,
        DiagnosticAnalysisIssue::Unsupported,
        DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Statement },
    ] {
        let mut episode = fixture
            .episode
            .enroll_source_read(fixture.focus.clone())
            .unwrap()
            .transition_source_read(&fixture.focus, SourceReadStageState::Deferred { issue })
            .unwrap();
        episode.analysis = DiagnosticAnalysisStatus::Deferred;
        episode.issue = Some(DiagnosticAnalysisIssue::PolicyChanged);
        assert!(episode.is_valid());
        let stage = episode.source_reads.get(fixture.focus.question).unwrap();
        assert_eq!(
            possible_questions(&episode),
            vec![
                EpisodeQuestion::Primary(RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                    culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWaitTasks
                ))),
                EpisodeQuestion::Primary(RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork)),
                EpisodeQuestion::Followup(stage),
            ]
        );
        let TelemetryRecord::Activity(original) = &fixture.basis.record else { panic!() };
        let DiagnosticFocusPlan::Ready(primary) =
            episode.plan_focus(&fixture.basis_source, original, &episode.first).unwrap()
        else {
            panic!("one existing native primary question is still eligible")
        };
        assert_eq!(primary.selector(), RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork));
        assert!(episode.needs_question(&primary));
        let terminal = episode
            .transition_source_read(
                &fixture.focus,
                SourceReadStageState::Stopped { issue: DiagnosticAnalysisIssue::Unsupported },
            )
            .unwrap();
        assert_eq!(
            possible_questions(&terminal),
            vec![
                EpisodeQuestion::Primary(RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                    culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWaitTasks
                ))),
                EpisodeQuestion::Primary(RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork)),
            ]
        );
        assert!(terminal.has_owed_question());
    }
}

#[test]
fn completed_primary_remains_settled_while_the_same_finite_roster_keeps_a_child() {
    let fixture = current_execution_profile_fixture(ExecutionProfileCase::Observed);
    let episode = fixture.episode.enroll_source_read(fixture.focus.clone()).unwrap();
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Analyzed);
    let TelemetryRecord::Activity(original) = &fixture.basis.record else { panic!() };
    assert_eq!(
        episode.plan_focus(&fixture.basis_source, original, &episode.first).unwrap(),
        DiagnosticFocusPlan::NotRequired
    );
    let roster = possible_questions(&episode);
    assert_eq!(roster.len(), MAX_PRIMARY_STAGES_PER_EPISODE + 1);
    assert!(matches!(roster.last(), Some(EpisodeQuestion::Followup(stage))
        if stage.focus == fixture.focus));
    assert!(roster.len() <= MAX_PRIMARY_STAGES_PER_EPISODE + SourceReadQuestion::COUNT);
}

#[test]
fn only_a_postgres_standby_asks_about_recovery_before_it_asks_what_the_query_does() {
    use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};
    for (engine, recovery_first) in [(POSTGRES, true), (MSSQL, false)] {
        let original = crate::capture_fixtures::readable_secondary_recovery::readable_secondary_original(engine);
        let general = possible_questions(&original.episode);
        assert!(matches!(general.as_slice(), [EpisodeQuestion::Primary(_), ..]), "{general:?}");
        assert!(general.iter().all(|question| matches!(question, EpisodeQuestion::Primary(_))), "{general:?}");

        let on_standby = original.episode.enroll_source_read(original.focus.clone()).unwrap();
        let recovery = EpisodeQuestion::Followup(on_standby.source_reads.get(original.focus.question).unwrap());
        let mut expected = general;
        expected.insert(if recovery_first { 0 } else { expected.len() }, recovery);
        assert_eq!(possible_questions(&on_standby), expected);
    }
}
