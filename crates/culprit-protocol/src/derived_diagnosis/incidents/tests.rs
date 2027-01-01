use super::*;
use crate::{
    DiagnosticAnalysisStatus, DiagnosticLifecycle, EpisodeRevision, NativeRecordIdentity,
    derived_diagnosis::{CaseVerdict, DerivedConfidence, DerivedImpact, DerivedParticipants},
    diagnostic_revision::{Moment, Moments, TroubleOf},
    source_read::tests::{at, episode::evidence},
};
use culprit_model::{
    MeasurementScope, derived_diagnosis::DerivedAttributionStatus, finding::Confidence, message, plan::digest,
};

/// An incident with nothing in it but what every one has.
fn incident(trouble: Option<MomentTrouble>, moments: Option<Moments>) -> DerivedIncident {
    let sentence = || message!("view.synthesis.verify");
    let revision_id = digest(b"revision");
    let entry = IncidentHistoryEntry {
        controller_version: 1,
        revision_id: revision_id.clone(),
        episode_id: digest(b"episode"),
        target_id: digest(b"target"),
        target_scope: MeasurementScope::Database,
        trouble_of: TroubleOf::Database,
        scope_id: digest(b"scope"),
        source: "jobs".into(),
        scope: MeasurementScope::Database,
        scope_label: sentence().into(),
        revision: EpisodeRevision::FIRST,
        previous_revision: None,
        predecessor_selected: false,
        lifecycle: DiagnosticLifecycle::Active,
        analysis: DiagnosticAnalysisStatus::Partial,
        title: sentence().into(),
        phase: sentence().into(),
        moments,
        first_seen_at: at(0),
        last_seen_at: at(1),
        goes_on_in: None,
        recorded_at: at(2),
        original: None,
        evidence: vec![],
        input_references: 1,
        followup_recipe: None,
        followup_recipe_version: None,
        issue: None,
        reasons: vec![],
        next_step: sentence().into(),
    };
    let verdict = CaseVerdict {
        status: DerivedAttributionStatus::Unestablished,
        headline: None,
        confidence: DerivedConfidence { level: Confidence::Low, reasons: vec![] },
        impact: DerivedImpact { score: 40.0, waiting: None, shares: vec![], over_day: vec![] },
    };
    let messages = DerivedIncidentMessages::for_entry(&entry, None, None, sentence());
    DerivedIncident {
        analysis_id: digest(b"analysis"),
        engine: EngineId::from_static("primary"),
        database: None,
        display: DerivedDisplayContext { connection_alias: "shop".into(), environment: None, database_name: None },
        entry,
        original_interval: None,
        trouble,
        revision_reference: DiagnosticEvidenceRef {
            native_key: NativeRecordIdentity::Operational { source: DIAGNOSTICS_SOURCE.into(), key: revision_id },
            ..evidence("revision")
        },
        victim_summary: sentence().render(),
        case: DerivedCase::new(verdict, vec![], DerivedParticipants::default()),
        earlier: None,
        developer_action: sentence().render(),
        verification: sentence().render(),
        messages,
    }
}

/// The notifications count how often it happened under this key.
#[test]
fn only_an_incident_that_says_when_it_happened_names_its_trouble() {
    let named = |key: String| Some(MomentTrouble { key, is_deadlock: false });
    let once = || {
        let moment = Moment { at: None, mark: "1".into() };
        Some(Moments {
            times: 1,
            first: moment.clone(),
            last: moment,
            has_gap: false,
            read_back_to: None,
            before: None,
        })
    };
    assert!(incident(named(digest(b"job 7")), once()).is_valid());
    assert!(incident(None, None).is_valid() && incident(None, once()).is_valid());
    assert!(!incident(named(digest(b"job 7")), None).is_valid(), "it doesn't say how often that happened");
    assert!(!incident(named("job 7".into()), once()).is_valid(), "that key could be a name out of the database");
}
