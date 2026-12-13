//! Register the shared constraint-validation rule with the observed planner setting.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::untrusted_constraint::UntrustedConstraintDiagnosis;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, SnapshotBase, t};

const ID: &str = "untrusted-constraint";

pub fn untrusted_constraint_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.untrusted_constraint.info.title"),
        category: Category::Maintenance,
        engines: engines.where_supported(|s| s.untrusted_or_query_family),
        requires: vec![],
        description: t!("check.untrusted_constraint.info.description"),
    }
}

check!(
    UntrustedConstraintCheck: untrusted_constraint_info,
    kit = run,
    evidence = &[Evidence::Source(crate::source_id::CONSTRAINTS)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> UntrustedConstraintDiagnosis {
    let exclusion_on =
        base.setting("constraint_exclusion").is_some_and(|setting| crate::analysis::config::is_on(&setting.value));
    UntrustedConstraintDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), exclusion_on),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{Profile, Roster, profile::CapabilityProfile};
    use culprit_postgres_portable::PROFILE as RELATIONAL;
    use culprit_sqlite_portable::PROFILE as FILE;

    #[test]
    fn constraint_checks_follow_validation_support_independently_of_query_families() {
        static VALIDATION_ONLY: Profile = Profile {
            capabilities: &CapabilityProfile {
                check_support: FILE.capabilities.check_support,
                ..*RELATIONAL.capabilities
            },
            ..RELATIONAL
        };
        static OTHER_CHECKS_ONLY: Profile = Profile {
            capabilities: &CapabilityProfile {
                check_support: RELATIONAL.capabilities.check_support,
                ..*FILE.capabilities
            },
            ..FILE
        };
        let roster = Roster::new([&VALIDATION_ONLY, &OTHER_CHECKS_ONLY], &[]).unwrap();
        let info = untrusted_constraint_info(crate::CheckEngines::Admitted(&roster));
        assert_eq!(info.engines, vec![VALIDATION_ONLY.id.clone()]);
    }
}
