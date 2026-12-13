//! Project an admitted scan for publication without rerunning its checks.

use culprit_core::{Report, ResolvedReport};
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::error::Result;
use culprit_model::reports::advice::IndexAdvice;
use culprit_workspace::presentation::mask::IdentityMasker;

pub(super) fn report(source: &ResolvedReport<'_>) -> Result<Report> {
    culprit_workspace::presentation::disclosure::report(source)
}

pub(super) fn drift(
    source: &culprit_core::Drift,
    left: &IdentityMasker<'_>,
    right: &IdentityMasker<'_>,
) -> Result<culprit_core::Drift> {
    let roster = culprit_portable_roster::builtin_roster();
    let policy_a = SqlDisclosure::redacted(roster.require(&source.a.engine)?);
    let policy_b = SqlDisclosure::redacted(roster.require(&source.b.engine)?);
    let mut drift = source.clone();
    culprit_workspace::presentation::disclosure::drift(&mut drift, policy_a, policy_b, left, right, &roster)?;
    Ok(drift)
}

pub(super) fn changes(
    source: &culprit_core::Changes,
    preview_chars: Option<usize>,
    masker: &IdentityMasker<'_>,
) -> Result<culprit_core::Changes> {
    let roster = culprit_portable_roster::builtin_roster();
    let policy = SqlDisclosure::redacted(roster.require(&source.engine)?);
    let mut projected = source.clone();
    culprit_workspace::presentation::disclosure::changes(&mut projected, policy, masker, &roster)?;
    if let Some(limit) = preview_chars {
        for query in &mut projected.queries {
            query.text = culprit_model::sql::scanner::one_line_template(&query.text, policy.grammar(), limit);
        }
    }
    Ok(projected)
}

pub(super) fn query_progress(
    source: &culprit_core::QueryProgress,
    masker: &IdentityMasker<'_>,
) -> Result<culprit_core::QueryProgress> {
    let roster = culprit_portable_roster::builtin_roster();
    let policy = SqlDisclosure::redacted(roster.require(&source.engine)?);
    let mut projected = source.clone();
    culprit_workspace::presentation::disclosure::query_progress(&mut projected, policy, masker, &roster)?;
    Ok(projected)
}

pub(super) fn index_advice(source: &IndexAdvice, report: &Report) -> Result<IndexAdvice> {
    let roster = culprit_portable_roster::builtin_roster();
    let engine =
        source.engine.as_ref().ok_or_else(|| culprit_model::error_detail::DeliveryProblem::InvalidContract.error())?;
    let policy = SqlDisclosure::redacted(roster.require(engine)?);
    let masker = IdentityMasker::for_report(report);
    let mut projected = source.clone();
    culprit_workspace::presentation::disclosure::index_advice(
        &mut projected,
        policy,
        &masker,
        &report.findings,
        &roster,
    )?;
    Ok(projected)
}
