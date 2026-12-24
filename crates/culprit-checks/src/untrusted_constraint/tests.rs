use super::*;
use culprit_check_kit::test_support::{
    ScanFixture, findings,
    profile::{PROFILE, capabilities},
};
use culprit_model::{Profile, profile::CapabilityProfile};

static TRUSTS: Profile = Profile {
    capabilities: &CapabilityProfile {
        constraint_validation: ConstraintValidation::OptimizerTrust,
        ..capabilities(false)
    },
    ..PROFILE
};

/// What an unchecked constraint costs differs by engine: a plan that can't use it, or only rows nobody checked.
#[test]
fn an_engine_that_plans_by_constraints_says_what_a_disabled_one_costs() {
    let told = |profile, disabled| {
        let scan = ScanFixture::of(profile).table("invoices", |_| {}).with(|fields| {
            fields.constraints.push(ConstraintIssue {
                schema: "app".into(),
                table: "invoices".into(),
                name: "ck_total".into(),
                kind: ConstraintKind::Check,
                disabled,
                inheritance_child: false,
            });
        });
        let finding = findings(&scan.admit(), &UntrustedConstraintDiagnosis).remove(0);
        let untrusted = t!("check.untrusted_constraint.impact.untrusted", n = 1, count = "1");
        let switched_off = t!("check.untrusted_constraint.summary.switched_off");
        (finding.impact.label == untrusted, finding.summary.contains(&switched_off))
    };
    assert_eq!(told(&TRUSTS, true), (true, true));
    assert_eq!(told(&TRUSTS, false), (true, false));
    assert_eq!(told(&PROFILE, true), (false, false));
    assert_eq!(told(&PROFILE, false), (false, false));
}
