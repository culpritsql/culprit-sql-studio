//! Register the shared constraint-validation rule with the observed planner setting.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Contributed;
use culprit_checks::untrusted_constraint::UntrustedConstraintDiagnosis;
use culprit_model::finding::CheckInfo;
use culprit_model::{SnapshotBase, t};

pub fn untrusted_constraint_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_checks::untrusted_constraint::DECLARATION.info(
        engines.roster().engines(),
        t!("check.untrusted_constraint.info.title"),
        t!("check.untrusted_constraint.info.description"),
    )
}

check!(
    UntrustedConstraintCheck: untrusted_constraint_info,
    kit = run,
    evidence = &[Evidence::Source(crate::source_id::CONSTRAINTS)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> UntrustedConstraintDiagnosis {
    let exclusion_on =
        base.setting("constraint_exclusion").is_some_and(|setting| crate::analysis::config::is_on(&setting.value));
    UntrustedConstraintDiagnosis::bind(Contributed::new(
        crate::analysis::portable::scan_origin(source, base),
        exclusion_on,
    ))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}

#[cfg(test)]
mod tests {
    use super::untrusted_constraint_info;
    use culprit_model::{Profile, Roster, profile::ReportingProfile};
    use culprit_postgres_portable::PROFILE as RELATIONAL;
    use culprit_sqlite_portable::PROFILE as FILE;

    #[test]
    fn constraint_checks_follow_validation_support_independently_of_query_families() {
        static VALIDATION_ONLY: Profile = Profile {
            reporting: &ReportingProfile { query_family_grouping: None, ..*RELATIONAL.reporting },
            ..RELATIONAL
        };
        static GROUPING_ONLY: Profile = Profile {
            reporting: &ReportingProfile {
                query_family_grouping: RELATIONAL.reporting.query_family_grouping,
                ..*FILE.reporting
            },
            ..FILE
        };
        let roster = Roster::new([&VALIDATION_ONLY, &GROUPING_ONLY], &[]).unwrap();
        let info = untrusted_constraint_info(crate::CheckEngines::Admitted(&roster));
        assert_eq!(info.engines, vec![VALIDATION_ONLY.id.clone()]);
        let families = crate::analysis::checks::tuning::query_family_info(crate::CheckEngines::Admitted(&roster));
        assert_eq!(families.engines, vec![GROUPING_ONLY.id.clone()]);
    }
}
