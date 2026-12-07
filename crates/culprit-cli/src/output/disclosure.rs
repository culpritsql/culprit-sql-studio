//! Project an admitted scan for publication without rerunning its checks.

use culprit_core::{Report, ResolvedReport, Result};
use culprit_model::disclosure::SqlDisclosure;

pub(super) fn report(source: &ResolvedReport<'_>) -> Result<Report> {
    culprit_workspace::presentation::disclosure::report(source)
}

pub(super) fn drift(source: &culprit_core::Drift) -> Result<culprit_core::Drift> {
    let roster = culprit_portable_roster::builtin_roster();
    let policy_a = SqlDisclosure::redacted(roster.require(&source.a.engine)?.grammar());
    let policy_b = SqlDisclosure::redacted(roster.require(&source.b.engine)?.grammar());
    let masker = culprit_workspace::presentation::mask::IdentityMasker::unstamped();
    let mut drift = source.clone();
    culprit_workspace::presentation::disclosure::drift(&mut drift, policy_a, policy_b, &masker, &masker, &roster)?;
    Ok(drift)
}
