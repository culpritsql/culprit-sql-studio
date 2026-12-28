use crate::capture_fixtures::MssqlFact;
use crate::capture_fixtures::mssql_test_ext::MssqlAnswer;
use crate::capture_fixtures::output_grant::{OutputGrantCase, output_grant_original, output_grant_result};
use culprit_core::facts::EngineFact;
use culprit_core::telemetry::SourceReadAnswer;
use culprit_core::telemetry::{ExportedRecord, TelemetryRecord};
use culprit_model::plan::digest;
use culprit_protocol::DiagnosticEvidenceRef;

#[test]
fn output_grants_require_each_original_ordinal_and_one_distinct_native_identity_per_reservation() {
    let input = output_grant_original();
    let (source, mut rows) = output_grant_result(&input.focus, &input.execution, OutputGrantCase::Peer);
    let mut capture = input.original.capture.clone();
    capture.observation_id = "focused-output-grants".into();
    capture.revision.as_mut().unwrap().sequence = "91".into();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&source.target.engine()).unwrap();
    let manifest = digest(b"output-grant-result-manifest");
    let export = |row: &TelemetryRecord, ordinal| {
        let row = ExportedRecord::new_in(&source, &capture, row.clone(), owner).unwrap();
        let receipt = DiagnosticEvidenceRef::from_export(&source, &manifest, &row, ordinal).unwrap();
        (receipt, row)
    };
    let (subject, reservation) = export(&rows[0], 0);
    let (peer, companion) = export(&rows[1], 1);
    let answer = |receipt: &DiagnosticEvidenceRef, row: &ExportedRecord| {
        input.focus.answer_from_originals(
            &input.source,
            &input.original,
            &source,
            &subject.capture_ref(),
            &[(&subject, &reservation), (receipt, row)],
        )
    };
    let SourceReadAnswer::Mssql(MssqlAnswer::OutputGrantRetention(selected)) = answer(&peer, &companion).unwrap()
    else {
        panic!("expected OutputGrantRetention")
    };
    let mut selected = *selected;
    assert_eq!(selected.subject.as_ref(), Some(&subject));
    assert_eq!(selected.peers.as_slice(), std::slice::from_ref(&peer));
    let mut reused = peer;
    reused.row_ordinal = 0;
    assert!(answer(&reused, &companion).is_err());
    selected.peers[0] = reused;
    assert!(!selected.is_valid());

    // Distinct row receipts cannot turn a second actor into the same native reservation.
    let (first, rest) = rows.split_first_mut().unwrap();
    let [TelemetryRecord::Operational(point)] = rest else { panic!() };
    let TelemetryRecord::Operational(first) = first else { panic!() };
    let culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(original))) = &first.body
    else {
        panic!()
    };
    let culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))) = &mut point.body
    else {
        panic!()
    };
    grant.identity = original.identity.clone();
    point.key = grant.key().unwrap();
    let (duplicate, other) = export(&rows[1], 1);
    assert!(answer(&duplicate, &other).is_err());
    selected.peers[0] = duplicate;
    assert!(!selected.is_valid());
}
