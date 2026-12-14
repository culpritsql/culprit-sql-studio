//! Compose native and saved plan reads for upper workspace callers.

pub use culprit_core::analysis::plan_presentation::{PlanScope, scope};
use culprit_model::{Roster, error::Result};
use culprit_plans::{CompareCatalogs, PlanDiff, PlanReadError, PlanSource};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::PlanView;
pub use culprit_portable_roster::{AnyNativePlan, ExtendedEventsBatch, PLAN_REGISTRATIONS};

pub fn read(text: &str, roster: &Roster) -> std::result::Result<Plan, PlanReadError> {
    culprit_plans::read_plan_in(text, PlanSource::Detect, true, scope(roster), |_, _| {})
}

pub fn compare(
    before: (&Plan, &str),
    after: (&Plan, &str),
    catalogs: CompareCatalogs<'_>,
    roster: &Roster,
) -> Result<PlanDiff> {
    culprit_plans::compare_in(before, after, catalogs, scope(roster))
}

/// Both trees pass structure checks before either owner is resolved.
pub fn open_pair<'p>(a: &'p Plan, b: &'p Plan, roster: &Roster) -> Result<[PlanView<'p>; 2]> {
    culprit_model::roster::collect_claims(a)?;
    culprit_model::roster::collect_claims(b)?;
    Ok([PlanView::resolve(a, roster)?, PlanView::resolve(b, roster)?])
}

/// Native log import uses exactly the operation's admitted registrations.
pub fn deadlocks(text: &str, roster: &Roster) -> Result<Vec<culprit_model::deadlock::Deadlock>> {
    culprit_plans::deadlocks::parse_in(text, None, scope(roster))
}

pub fn deadlocks_with_policy(
    text: &str,
    roster: &Roster,
) -> Result<(Vec<culprit_model::deadlock::Deadlock>, &'static culprit_model::PlanPolicy)> {
    culprit_plans::deadlocks::parse_in_with_policy(text, None, scope(roster))
}
