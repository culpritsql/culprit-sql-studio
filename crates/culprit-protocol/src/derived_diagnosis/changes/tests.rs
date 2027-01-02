use super::*;
use crate::{batch_id, custody::REPRESENTATION_VERSION, saved_catalog::CatalogFamily};
use culprit_model::{
    AnalysisOrigin, ComponentVersion,
    derived_diagnosis::{DerivedCatalogProvenance, DerivedOutputCoverageSet},
    events::EventTable,
    identity::{CaptureIdentity, CaptureRevision},
    plan::digest,
};

const FIRST: &str = "2026-10-11T09:00:00Z";
const LAST: &str = "2026-10-11T10:00:00Z";

fn receipt(sequence: u32) -> DiagnosticEvidenceRef {
    let observation_id = format!("indexes-{sequence}");
    let stream = TelemetryStream::OperationalSamples;
    DiagnosticEvidenceRef {
        origin: Default::default(),
        batch_id: batch_id(&observation_id, stream).unwrap(),
        capture: CaptureIdentity {
            observation_id,
            revision: Some(CaptureRevision {
                outbox_id: "box".into(),
                owner_epoch: "1".into(),
                sequence: sequence.to_string(),
            }),
        },
        manifest_sha256: digest(b"manifest").into(),
        source_scope_id: digest(b"scope"),
        stream,
        native_key: NativeRecordIdentity::Operational { source: "indexes".into(), key: digest(b"ix") },
        record_id: digest(&sequence.to_be_bytes()).into(),
        payload_sha256: digest(b"payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
    }
}

fn input(at: &str, position: u32) -> DerivedInputReference {
    DerivedInputReference {
        capture: receipt(position).capture_ref(),
        role: DerivedInputRole::Catalog,
        catalog: Some(DerivedCatalogProvenance {
            observed_from: at.into(),
            observed_until: at.into(),
            native_time: None,
        }),
    }
}

fn comparison(family: CatalogFamily) -> DerivedChangeEvaluation {
    DerivedChangeEvaluation::Catalog {
        family,
        previous_input: 1,
        current_input: 0,
        observed_after: FIRST.into(),
        observed_until: LAST.into(),
    }
}

pub(crate) fn header(family: CatalogFamily) -> DerivedDiagnosisDescription {
    DerivedDiagnosisDescription {
        analysis_id: digest(b"analysis"),
        analyzer: ComponentVersion::package("analyzer", "1", None),
        rules_version: "1".into(),
        language: "en".into(),
        display: DerivedDisplayContext { connection_alias: "shop".into(), environment: None, database_name: None },
        recorded_at: LAST.into(),
        observed_from: LAST.into(),
        observed_until: LAST.into(),
        judged_read_from: LAST.into(),
        judged_read_until: LAST.into(),
        inputs: vec![input(LAST, 2), input(FIRST, 1)],
        origin: AnalysisOrigin::RetainedInput,
        input_read_complete: true,
        counts: Default::default(),
        output_coverage: DerivedOutputCoverageSet {
            incidents: DerivedOutputCoverage::Evaluated,
            findings: DerivedOutputCoverage::Evaluated,
            changes: DerivedOutputCoverage::Evaluated,
        },
        finding_evaluations: Default::default(),
        change_evaluations: vec![comparison(family)],
        context_issues: vec![],
        left_out: None,
    }
}

fn change(family: CatalogFamily, action: EventAction, inputs: Vec<DiagnosticEvidenceRef>) -> DerivedChange<()> {
    let table = EventTable::new("sales", "orders");
    let name = "by_status";
    let subject = table.object_subject(name);
    let description = header(family);
    DerivedChange {
        analysis_id: description.analysis_id,
        display: description.display,
        database: Some(serde_json::from_value(serde_json::json!(digest(b"db"))).unwrap()),
        change: ChangeEvent::new(family.kind(), EventSource::Scans, &subject, LAST, "Catalog changed")
            .action(action)
            .table(table)
            .object(name)
            .between(FIRST),
        inputs,
    }
}

#[test]
fn the_current_member_must_be_the_primary_and_match_the_observation_times() {
    let pair = comparison(CatalogFamily::Indexes);
    assert!(pair.is_valid_for(&[input(LAST, 2), input(FIRST, 1)]));
    assert!(!pair.is_valid_for(&[input(FIRST, 1), input(LAST, 2)]));
    let mut misplaced = pair;
    let DerivedChangeEvaluation::Catalog { current_input, .. } = &mut misplaced else { unreachable!() };
    *current_input = 2;
    assert!(!misplaced.is_valid_for(&[input(LAST, 3), input(FIRST, 1), input(LAST, 2)]));
}

#[test]
fn only_the_side_that_saw_the_object_can_supply_its_receipt() {
    use EventAction::{Changed, Created, Dropped};
    for family in [CatalogFamily::Indexes, CatalogFamily::Statistics] {
        let description = header(family);
        let agrees = |action, witnesses: &[u32]| {
            change(family, action, witnesses.iter().copied().map(receipt).collect()).fits_description(&description)
        };
        assert!(agrees(Changed, &[1, 2]));
        assert!(!agrees(Changed, &[2, 1]));
        assert!(!agrees(Changed, &[2]));
        assert!(!agrees(Created, &[1]));
        assert!(!agrees(Dropped, &[2]));
        assert_eq!(agrees(Created, &[2]), family == CatalogFamily::Indexes);
        assert_eq!(agrees(Dropped, &[1]), family == CatalogFamily::Indexes);
    }
}

#[test]
fn a_timeline_change_cannot_claim_a_different_subject_clock_or_source() {
    let family = CatalogFamily::Indexes;
    let description = header(family);
    let measured = change(family, EventAction::Changed, vec![receipt(1), receipt(2)]);
    let reject = |edit: fn(&mut DerivedChange<()>)| {
        let mut row = measured.clone();
        edit(&mut row);
        assert!(!row.fits_description(&description));
    };
    assert!(measured.fits_description(&description));
    assert!(!measured.fits_description(&header(CatalogFamily::Statistics)));
    reject(|row| row.database = None);
    reject(|row| row.change.source = EventSource::Database);
    reject(|row| row.change.after = None);
    reject(|row| row.change.at = FIRST.into());
    reject(|row| row.change.until = Some(LAST.into()));
    reject(|row| row.change.by = Some("operator".into()));
    reject(|row| row.change.mark_id = Some("marker".into()));
    reject(|row| row.change.object = Some("another_index".into()));
    reject(|row| {
        row.inputs[0].native_key = NativeRecordIdentity::WaitCounter { source: "waits".into(), wait_type: "io".into() }
    });
}

/// Otherwise the timeline shows that a replica fell behind and nobody can say of which database.
#[test]
fn a_change_of_a_replica_names_its_database_and_comes_from_scans() {
    let mut description = header(CatalogFamily::Indexes);
    description.change_evaluations = vec![DerivedChangeEvaluation::Replication {
        previous_input: 1,
        current_input: 0,
        observed_after: FIRST.into(),
        observed_until: LAST.into(),
    }];
    let subject = EventTable::new("sales", "orders").object_subject("standby");
    let change = |database, source| DerivedChange::<()> {
        analysis_id: description.analysis_id.clone(),
        display: description.display.clone(),
        database,
        change: ChangeEvent::new(EventKind::Replication, source, &subject, LAST, "It fell behind").between(FIRST),
        inputs: vec![receipt(1), receipt(2)],
    };
    let shop = || Some(serde_json::from_value(serde_json::json!(digest(b"db"))).unwrap());
    assert!(change(shop(), EventSource::Scans).reports_regression(&description));
    assert!(!change(None, EventSource::Scans).reports_regression(&description), "nobody knows the database");
    assert!(!change(shop(), EventSource::Database).reports_regression(&description), "only two scans show it");
}
