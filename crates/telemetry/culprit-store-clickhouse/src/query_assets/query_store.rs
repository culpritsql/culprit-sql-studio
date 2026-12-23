//! Every read of a Query Store interval publishes all of its counters again. These views count one read per interval,
//! by the rule of `original_projection::window::revisions`, and say what they left out.
use super::{literal, split};
use crate::{catalog::SchemaCatalog, eligibility};
use culprit_evidence::analytical::query_helpers::{QueryExample, QueryHelperBinding, render_friendly_query};
use culprit_model::Result;
use culprit_protocol::TelemetryStream;

const WINDOW_FROM: &str = "{window_from:DateTime64(9, 'UTC')}";
const WINDOW_UNTIL: &str = "{window_until:DateTime64(9, 'UTC')}";
const ASOF: &str = "{asof:DateTime64(9, 'UTC')}";

pub(super) fn commands(catalog: &SchemaCatalog, binding: &QueryHelperBinding, history: &str) -> Result<Vec<String>> {
    let n = &binding.policy.name;
    let window = format!("resource={{resource:String}},window_from={WINDOW_FROM},window_until={WINDOW_UNTIL}");
    let args = format!("{window},asof={ASOF}");
    let (contract, store) = (literal(&binding.contract_id), literal(&binding.recovery_store_id));
    // An unknown or ambiguous label selects no database.
    let resource =
        format!("(SELECT if(count()=1,any(ResourceId),'') FROM {n}Matches(resource={{resource:String}},asof={ASOF}))");
    let bounds = format!("{WINDOW_FROM}>={history} AND {WINDOW_FROM}<{WINDOW_UNTIL} AND {WINDOW_UNTIL}<={ASOF}");
    let reads = format!(
        "ContractId={contract} AND RecoveryStoreId={store} AND ResourceId={resource} AND {bounds} AND RangeKind='native-interval' AND JSONExtractString(SourceDescription,'observation','kind')='query-history'"
    );
    let rows = |stream, view: &str| -> Result<String> {
        let published = format!("{n}QueryStoreReads({args})");
        Ok(eligibility::eligible_among(catalog.get(stream)?, &format!("{n}{view}"), &published))
    };
    let text = render_friendly_query(
        include_str!("../sql/query_store.sql"),
        &[
            (
                "$PUBLISHED_READS",
                eligibility::published_where(catalog, &format!("{n}QueryStorePublished"), &reads, WINDOW_FROM),
            ),
            ("$RUNTIME_ROWS", rows(TelemetryStream::QueryRuntime, "QueryStoreRuntimeRows")?),
            ("$WAIT_ROWS", rows(TelemetryStream::QueryWaits, "QueryStoreWaitRows")?),
            ("$N", n.clone()),
            ("$CONTRACT", contract),
            ("$RESOURCE", resource),
            ("$WINDOW", bounds),
            ("$WINDOW_FROM", WINDOW_FROM.into()),
            ("$WINDOW_UNTIL", WINDOW_UNTIL.into()),
            ("$ASOF", ASOF.into()),
            ("$CURRENT_ARGS", format!("{window},asof=now64(9,'UTC')")),
            ("$ARGS", args),
        ],
    )?;
    Ok(split(&text).collect())
}

/// A total says nothing without the intervals that it leaves out, so the example prints both.
pub(super) fn executions(name: &str) -> QueryExample {
    let window = "resource={resource:String},\n    window_from={window_from:DateTime64(9, 'UTC')},window_until={window_until:DateTime64(9, 'UTC')}";
    QueryExample {
        name: "query-store-executions",
        query: format!(
            "SELECT if(IntervalsCounted=0,NULL,(SELECT sum(Executions) FROM {name}QueryStoreRuntimeDuring({window}))) AS Executions,
    countIf(RuntimeIncluded) AS IntervalsCounted,
    countIf(State='rows-missing' AND NOT RuntimeIncluded) AS RowsMissing,
    countIf(State='ambiguous') AS Ambiguous,
    countIf(State='not-published') AS NotPublished,
    countIf(State='database-not-identified') AS DatabaseNotIdentified
FROM {name}QueryStoreIntervalsDuring({window})"
        ),
    }
}
