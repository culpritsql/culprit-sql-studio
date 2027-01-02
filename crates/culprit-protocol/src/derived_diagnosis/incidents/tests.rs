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

/// Who reads a saved incident can open every capture that it names, or is told which answer had read it.
#[test]
fn an_incident_says_where_all_of_its_evidence_was_read() {
    use crate::{
        derived_diagnosis::{
            DerivedDiagnosisDescription, DerivedEarlierAnswer, DerivedInputReference,
            changes::tests::header,
            participants::tests::{case, head},
        },
        saved_catalog::CatalogFamily,
    };
    let mut open = incident(None, None);
    open.case.participants = case([head("61")]);
    assert!(open.is_valid());
    let seen = open.case.captures().next().unwrap();
    let mut read = header(CatalogFamily::Indexes);
    (read.analysis_id, read.display) = (open.analysis_id.clone(), open.display.clone());
    read.inputs.truncate(1);
    read.inputs[0].capture = open.revision_reference.capture_ref();
    let mut both = read.clone();
    both.inputs.push(DerivedInputReference { capture: seen.clone(), ..both.inputs[0].clone() });
    assert!(open.fits_description(&both) && !open.fits_description(&read), "nobody read that capture");
    for other in [
        DerivedDiagnosisDescription { analysis_id: digest(b"another"), ..both.clone() },
        DerivedDiagnosisDescription { inputs: both.inputs[1..].to_vec(), ..both.clone() },
    ] {
        assert!(!open.fits_description(&other));
    }

    let mut kept = open.clone();
    kept.case.name_kept([&seen, &seen, &read.inputs[0].capture]);
    assert_eq!(kept.case.kept_captures, std::slice::from_ref(&seen), "only what the case cites, and once");
    assert!(kept.fits_description(&read));
    kept.take_over_from(&open, &read);
    assert_eq!(kept.earlier, None, "the case itself says where it comes from");
    for wrong in [vec![seen.clone(), seen.clone()], vec![read.inputs[0].capture.clone()]] {
        let mut case = kept.case.clone();
        case.kept_captures = wrong;
        assert!(!case.is_valid());
    }

    let mut later = open.clone();
    later.take_over_from(&open, &both);
    assert_eq!(later.earlier, None, "it read all of it itself");
    later.take_over_from(&DerivedIncident { analysis_id: digest(b"before"), ..open.clone() }, &read);
    let earlier = later.earlier.clone().unwrap();
    assert_eq!(earlier.captures, [seen]);
    assert!(later.fits_description(&read));
    let fits = |change: fn(&mut DerivedEarlierAnswer)| {
        let mut earlier = earlier.clone();
        change(&mut earlier);
        DerivedIncident { earlier: Some(earlier), ..open.clone() }.fits_description(&both)
    };
    assert!(fits(|_| {}));
    assert!(!fits(|one| one.analysis_id = digest(b"analysis")), "this answer isn't an earlier one");
    assert!(!fits(|one| one.analysis_id = "before".into()) && !fits(|one| one.revision_id = "before".into()));
    assert!(!fits(|one| one.captures.clear()) && !fits(|one| one.captures[0].source_scope_id.clear()));
}

/// A report shows these as they are, in the language of its reader.
#[test]
fn a_saved_case_has_a_score_and_sentences_that_can_be_shown_in_another_language() {
    use crate::derived_diagnosis::{
        DerivedClaim, DerivedMachines, DerivedWaiting,
        participants::tests::{case, head},
    };
    use culprit_model::{derived_diagnosis::DerivedClaimKind, error::ReadInterval, i18n::LocalizedText};
    let sentence = || LocalizedText::new(message!("view.synthesis.verify"));
    let foreign = || LocalizedText::engine("Nobody can translate this");
    let read = ReadInterval { from: "2026-10-11T09:00:00Z".into(), until: "2026-10-11T09:00:01Z".into() };
    let mut whole = incident(None, None).case;
    whole.participants = case([head("61")]);
    whole.headline = Some(sentence());
    whole.claims = vec![DerivedClaim { kind: DerivedClaimKind::Observed, text: sentence() }];
    whole.confidence.reasons = vec![sentence()];
    whole.machines = Some(DerivedMachines { read: Some(read), said: vec![sentence()] });
    let observed_at = "2026-10-11T09:00:00Z".into();
    whole.impact.waiting = Some(DerivedWaiting { observed_at, requests: 3, at_least: false, longest_ms: None });
    let valid = |change: fn(&mut DerivedCase)| {
        let mut case = whole.clone();
        change(&mut case);
        case.is_valid()
    };
    assert!(valid(|_| {}));
    assert!(!valid(|case| case.status = DerivedAttributionStatus::Ring), "nobody waits in a ring");
    assert!(!valid(|case| case.impact.score = 101.0));
    assert!(!valid(|case| case.impact.waiting.as_mut().unwrap().requests = 0));
    assert!(!valid(|case| case.impact.waiting.as_mut().unwrap().observed_at = "at nine".into()));
    assert!(!valid(|case| case.machines.as_mut().unwrap().said.clear()));
    assert!(valid(|case| case.machines.as_mut().unwrap().read = None));
    assert!(!valid(|case| case.machines.as_mut().unwrap().read.as_mut().unwrap().from = "at nine".into()));
    assert!(!valid(|case| case.machines.as_mut().unwrap().read.as_mut().unwrap().until = "at nine".into()));
    for at in 0..4 {
        let mut case = whole.clone();
        match at {
            0 => case.headline = Some(foreign()),
            1 => case.claims[0].text = foreign(),
            2 => case.confidence.reasons = vec![foreign()],
            _ => case.machines.as_mut().unwrap().said = vec![foreign()],
        }
        assert!(!case.is_valid(), "{at}");
        assert!(!DerivedIncident { case, ..incident(None, None) }.is_valid(), "the incident shows its case");
    }
}
