//! A statement whose counters say that it got slower, and whether that was its own work.
use super::super::IncidentExplanations;
use crate::telemetry::{DiagnosticOriginalEvidence, DiagnosticOriginalRow};
use crate::test_support::captures::{
    ReadOnlyFixture,
    mysql_digest::{MYSQL_DIGEST_FIXTURE_BIRTH, mysql_digest_sample},
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_protocol::derived_diagnosis::participants::DerivedParticipantStatement as Statement;

/// The server counts the temporary tables that a statement writes to the disk. Nobody else makes it write more of them.
#[tokio::test]
async fn a_slower_statement_is_only_responsible_if_its_own_work_grew() {
    let roster = culprit_portable_roster::builtin_roster();
    for (tables, is_responsible) in [(24, true), (0, false)] {
        let mut captures = Vec::new();
        for (sequence, (second, calls, ms, tables)) in
            [(0, 3, 3, 0), (3, 27, 27, 0), (6, 39, 507, tables)].into_iter().enumerate()
        {
            let (source, rows) = mysql_digest_sample(second, calls, ms, tables, MYSQL_DIGEST_FIXTURE_BIRTH);
            let at = source.observation.snapshot().unwrap().observed_from.clone();
            let families = [EvidenceFamily::OperationalSamples];
            let sequence = sequence as u64 + 1;
            captures.push(ReadOnlyFixture::capture_selected(source, rows, sequence, &at, &families).await);
        }
        let originals: Vec<_> = captures.iter().map(|capture| capture.verified_original().unwrap()).collect();
        let [start, middle, end] = [0, 1, 2].map(|at| {
            let reference = originals[at].reference(0).unwrap();
            let row = DiagnosticOriginalRow { reference: &reference, record: &originals[at].records()[0].row().record };
            DiagnosticOriginalEvidence::new(originals[at].source(), originals[at].original(), &[row]).unwrap()
        });
        let before = [&middle, &start].map(|read| read.counter_frame().unwrap().clone());
        let end = end.with_counter_predecessors(None, &before).unwrap();
        let update = end.observe(None, &[], "2020-01-01T12:02:00Z").unwrap();
        let [revision] = update.revisions.as_slice() else { panic!("one incident: {:?}", update.revisions) };

        let originals: Vec<_> = originals.iter().collect();
        let answer = IncidentExplanations::new(&originals).for_episode_in(&revision.episode, &roster).unwrap();
        let [one] = answer.explanation.participants.entries.as_slice() else { panic!("only the statement") };
        match one.statements.as_slice() {
            [Statement::Responsible { .. }] => assert!(is_responsible, "{tables}"),
            [Statement::Suffered { .. }] => assert!(!is_responsible, "{tables}"),
            other => panic!("{other:?}"),
        }
    }
}
