use culprit_checks::pipeline::detect;
use culprit_model::check_evidence::{CheckEvidence, CheckStatus};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{Capability, CheckId};
use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};
use std::cell::RefCell;

fn describe(id: &&str) -> CheckInfo {
    CheckInfo {
        id: CheckId::parse(*id).unwrap(),
        title: (*id).into(),
        category: Category::Queries,
        engines: if *id == "elsewhere" { vec![POSTGRES] } else { vec![MSSQL] },
        requires: if *id == "locked" { vec![Capability::TableStats] } else { vec![] },
        description: String::new(),
    }
}

#[test]
fn one_ordered_detection_pass_retains_partial_coverage_and_skips_unavailable_checks() {
    let roster = culprit_portable_roster::builtin_subset(&[MSSQL]).unwrap();
    let mut snapshot = crate::analysis::waits::snapshot_with(MSSQL);
    snapshot.server.capabilities.clear();
    let checked = RefCell::new(Vec::new());
    let executed = RefCell::new(Vec::new());
    let result = detect(
        &["elsewhere", "locked", "unavailable", "partial", "excluded", "complete"],
        &snapshot.server,
        &roster,
        describe,
        |&id| {
            checked.borrow_mut().push(id);
            match id {
                "unavailable" => CheckEvidence::Unavailable("not collected".into()),
                "partial" => CheckEvidence::Queries { assessed: vec!["one".into()], reason: Some("missing".into()) },
                "excluded" => CheckEvidence::NotApplicable("different source".into()),
                _ => CheckEvidence::Available,
            }
        },
        |&id| {
            executed.borrow_mut().push(id);
            Ok(vec![MSSQL])
        },
    )
    .unwrap();
    assert_eq!(*checked.borrow(), ["unavailable", "partial", "excluded", "complete"]);
    assert_eq!(*executed.borrow(), ["partial", "complete"]);
    assert_eq!(result.findings, [MSSQL, MSSQL]);
    assert_eq!(result.locked.len(), 1);
    assert_eq!(result.locked[0].check.id.as_str(), "locked");
    assert_eq!(result.locked[0].missing, [Capability::TableStats]);
    assert_eq!(
        result.assessments.iter().map(|assessment| (assessment.check.as_str(), assessment.status)).collect::<Vec<_>>(),
        [
            ("locked", CheckStatus::Unavailable),
            ("unavailable", CheckStatus::Unavailable),
            ("partial", CheckStatus::InsufficientEvidence),
            ("excluded", CheckStatus::NotApplicable),
            ("complete", CheckStatus::Assessed)
        ]
    );
    assert_eq!(result.assessments[2].assessed_queries, ["one"]);
}

#[test]
fn a_foreign_finding_stops_detection_before_the_next_check() {
    let roster = culprit_portable_roster::builtin_subset(&[MSSQL]).unwrap();
    let snapshot = crate::analysis::waits::snapshot_with(MSSQL);
    let result = detect(
        &["first", "foreign", "too-late"],
        &snapshot.server,
        &roster,
        describe,
        |_| CheckEvidence::Available,
        |&id| match id {
            "first" => Ok(vec![MSSQL]),
            "foreign" => Ok(vec![POSTGRES]),
            _ => panic!("a failed owner check cannot permit a later callback"),
        },
    );
    assert!(result.is_err());
}
