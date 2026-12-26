//! Which stored analyses hold an early warning that still stands.
use super::ClickHouseReadStore;
use crate::{query_assets::literal, schema::quote};
use culprit_evidence::analytical::query_helpers::statuses_that_show_absence;
use culprit_model::Result;
use culprit_protocol::TelemetryStream;

/// The query for their ranges. It takes the parameters of the search for publications, with a database and a window.
///
/// A warning is gone when a newer analysis ran the same check with everything it needs and didn't find it again.
pub(super) fn standing(store: &ClickHouseReadStore) -> Result<String> {
    let analyses = format!(
        "FROM {} WHERE ContractId={{contract:String}} AND SchemaDigest={{schema:String}} AND RecoveryStoreId={{recovery:String}} AND DatabaseSelector={{database:String}} AND CollectedUntil<=fromUnixTimestamp64Nano({{as_of:Int64}}) AND JSONExtractString(SourceDescription,'observation','kind')={{observation:String}}",
        quote(store.catalog.publication().table()),
    );
    let quoted = |status: &str| Ok(literal(status));
    Ok(format!(
        include_str!("../sql/standing_warnings.sql"),
        analyses = analyses,
        findings = quote(store.catalog.get(TelemetryStream::DerivedFindings)?.table()),
        conclusive = statuses_that_show_absence(false, quoted)?,
        conclusive_if_limited = statuses_that_show_absence(true, quoted)?,
    ))
}
