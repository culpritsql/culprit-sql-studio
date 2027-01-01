//! Which stored analyses hold an early warning that still stands.
use super::ClickHouseReadStore;
use crate::{
    query_assets::ranked_cases::{Analyses, is_made_by},
    schema::quote,
};
use culprit_evidence::analytical::{
    query_helpers::render_friendly_query,
    ranked_answers::{AnalysisRules, JUDGED_LAST_FIRST},
};
use culprit_model::Result;

const WINDOW_FROM: &str = "fromUnixTimestamp64Nano({from:Int64})";
const WINDOW_UNTIL: &str = "fromUnixTimestamp64Nano({until:Int64})";
const STORED: &str = "ContractId={contract:String} AND SchemaDigest={schema:String} AND CollectedUntil<=fromUnixTimestamp64Nano({as_of:Int64})";

/// The query for their ranges. It takes the parameters of the search for publications, with a database and a window.
///
/// A warning is gone when a newer analysis ran the same check with everything it needs and didn't find it again. Of several
/// analyses of one read, those by the reader's own `rules` come first. `databases` are the parameters with the database and
/// its servers.
pub(super) fn standing(store: &ClickHouseReadStore, rules: &AnalysisRules, databases: &str) -> Result<String> {
    let published = format!(
        "(SELECT * FROM {} WHERE {STORED} AND RecoveryStoreId={{recovery:String}} AND DatabaseSelector IN ({databases}) AND isNotNull(AnalysisId))",
        quote(store.catalog.publication().table()),
    );
    let analyses = Analyses { published: &published, is_configured: &is_made_by(rules), stored: STORED };
    let values = [
        ("$OVERRULED_FINDINGS", analyses.overruled_findings()?),
        ("$PUBLISHED", published.clone()),
        ("$STORED", STORED.into()),
        ("$DATABASES", databases.into()),
        ("$JUDGED_LAST_FIRST", JUDGED_LAST_FIRST.into()),
        ("$WINDOW_FROM", WINDOW_FROM.into()),
        ("$WINDOW_UNTIL", WINDOW_UNTIL.into()),
    ];
    render_friendly_query(include_str!("../sql/standing_warnings.sql"), &values)
}
