//! Which stored analyses hold an early warning that still stands.
use super::{AdxReadStore, OBSERVATION_KIND};
use crate::query_assets::string;
use culprit_evidence::analytical::query_helpers::statuses_that_show_absence;
use culprit_model::Result;
use culprit_protocol::TelemetryStream;

/// Names them `Standing`. The query declares the parameters for the contract, the database and the window.
///
/// A warning is gone when a newer analysis ran the same check with everything it needs and didn't find it again.
pub(super) fn standing(store: &AdxReadStore) -> Result<String> {
    let analyses = format!(
        "{}\n| where ContractId == pContract and SchemaDigest == pSchema and RecoveryStoreId == pRecovery and DatabaseSelector == pDatabase and CollectedUntil <= pAsOf\n| where {OBSERVATION_KIND} == pObservation",
        store.catalog.publication().table(),
    );
    let findings = store.catalog.get(TelemetryStream::DerivedFindings)?.table();
    Ok(format!(
        include_str!("../kql/standing_warnings.kql"),
        analyses = analyses,
        findings = findings,
        conclusive = statuses_that_show_absence(false, string)?,
        conclusive_if_limited = statuses_that_show_absence(true, string)?,
    ))
}
