//! Register the shared constraint-validation rule against the admitted scan.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_checks::untrusted_constraint::UntrustedConstraintDiagnosis;

check!(UntrustedConstraintCheck: culprit_checks::untrusted_constraint::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&UntrustedConstraintDiagnosis)
}

#[cfg(test)]
mod tests {
    use crate::analysis::checks::KitCheck;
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
        let info = super::UntrustedConstraintCheck.info_in(culprit_model::CheckEngines::Admitted(&roster));
        assert_eq!(info.engines, vec![VALIDATION_ONLY.id.clone()]);
        let families =
            crate::analysis::checks::tuning::QueryFamilyCheck.info_in(culprit_model::CheckEngines::Admitted(&roster));
        assert_eq!(families.engines, vec![GROUPING_ONLY.id.clone()]);
    }
}
