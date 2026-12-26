//! Which analyses answer a window of one database, the worst case first.
use super::{ClickHouseReadStore, nanos};
use crate::{client::QueryRequest, query_assets::ranked_cases::RankedCases, response::Column, schema::quote};
use culprit_evidence::analytical::{
    evidence::{PublishedResourceContent, PublishedResourceQuery},
    query_helpers::render_friendly_query,
    ranked_answers::OPEN_WITHOUT_NEWS_DAYS,
    read_store::AnalyticalReadPage,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::{Error, Result, error_detail::DeliveryProblem};
use culprit_protocol::TelemetryStream;
use std::collections::BTreeMap;

const FROM: &str = "fromUnixTimestamp64Nano({from:Int64})";
const UNTIL: &str = "fromUnixTimestamp64Nano({until:Int64})";
const AS_OF: &str = "fromUnixTimestamp64Nano({as_of:Int64})";

pub(super) async fn read(
    store: &ClickHouseReadStore,
    contract: &Contract,
    request: &PublishedResourceQuery,
    byte_limit: usize,
) -> Result<AnalyticalReadPage> {
    request.validate(contract)?;
    let (Some(database), Some(window)) = (&request.database, &request.selection.window) else {
        return Err(DeliveryProblem::InvalidContract.error());
    };
    let kind = |content: PublishedResourceContent| content.observation_kind().unwrap_or_default().to_owned();
    let after = request.selection.after.as_ref().map(|cursor| cursor.position.range_id.clone());
    let parameters = BTreeMap::from([
        ("contract".into(), contract.id()?),
        ("schema".into(), contract.schema_digest().into()),
        ("recovery".into(), request.recovery_store_id.clone()),
        ("database".into(), database.key().into()),
        ("as_of".into(), nanos(&request.selection.as_of)?),
        ("from".into(), nanos(&window.from)?),
        ("until".into(), nanos(&window.until)?),
        ("history".into(), kind(PublishedResourceContent::QueryHistory)),
        ("analysis".into(), kind(PublishedResourceContent::DerivedDiagnosis)),
        ("after_range".into(), after.unwrap_or_default()),
    ]);
    let published = format!(
        "{} WHERE ContractId={{contract:String}} AND SchemaDigest={{schema:String}} AND RecoveryStoreId={{recovery:String}} AND ResourceKind='database' AND DatabaseSelector={{database:String}} AND CollectedUntil>={FROM}-INTERVAL {OPEN_WITHOUT_NEWS_DAYS} DAY AND CollectedUntil<={AS_OF}",
        quote(store.catalog.publication().table())
    );
    // A reader sees the findings of all rules, and of an incident its newest analysis. The read itself prefers its own rules.
    let ranked = RankedCases {
        contract: "{contract:String}",
        window_from: FROM,
        window_until: UNTIL,
        as_of: AS_OF,
        reads: &format!("SELECT RangeId FROM {published}"),
        is_configured: "toBool(0)",
        counts_finding: "1",
    };
    let row_limit = request.selection.page_rows as usize + 1;
    let table = |stream| Ok::<_, Error>(quote(store.catalog.get(stream)?.table()));
    let text = render_friendly_query(
        include_str!("../sql/window_analyses.sql"),
        &[
            ("$RANKED_CASES", ranked.text()?),
            ("$PUBLISHED", published),
            ("$WINDOW_FROM", FROM.into()),
            ("$WINDOW_UNTIL", UNTIL.into()),
            ("$INCIDENTS", table(TelemetryStream::DerivedIncidents)?),
            ("$FINDINGS", table(TelemetryStream::DerivedFindings)?),
            ("$CHANGES", table(TelemetryStream::DerivedChanges)?),
            (
                "$STORED",
                format!(
                    "ContractId={{contract:String}} AND DatabaseSelector={{database:String}} AND CollectedUntil>={FROM} AND CollectedUntil<={AS_OF}"
                ),
            ),
            ("$PAGE", row_limit.to_string()),
        ],
    )?;
    let columns = [
        ("RangeId", "String"),
        ("Cases", "UInt64"),
        ("Analyses", "UInt64"),
        ("Unread", "UInt64"),
        ("CasesUntil", "UInt64"),
        ("CasesHere", "String"),
    ]
    .map(|(name, kind)| Column { name: name.into(), kind: kind.into() });
    let request = QueryRequest { text, parameters, columns: columns.into(), row_limit, byte_limit };
    let table = store.query.query(request).await?;
    Ok(AnalyticalReadPage { rows: table.rows, response_bytes: table.response_bytes })
}
