//! One read for everything that Culprit has to say about a window: incidents and findings alike, the worst first. The first
//! view looks only at small columns, and the last reads the whole rows of the cases that are returned.
use super::{literal, split};
use crate::{catalog::SchemaCatalog, eligibility};
use culprit_evidence::analytical::{
    query_helpers::{QueryHelperBinding, render_friendly_query},
    ranked_answers::{MOST_ANSWERS, NEWEST_FIRST, OPEN_WITHOUT_NEWS_DAYS, WORST_FIRST},
};
use culprit_model::Result;
use culprit_protocol::TelemetryStream;

const WINDOW_FROM: &str = "{window_from:DateTime64(9, 'UTC')}";
const WINDOW_UNTIL: &str = "{window_until:DateTime64(9, 'UTC')}";
const ASOF: &str = "{asof:DateTime64(9, 'UTC')}";
/// Both tables have these, and they mean the same in both.
const SHARED: &str = "RangeId,BatchId,RowOrdinal,Title,Headline,Sql,SqlKind,QueryIds,PlanIds,AttributionStatus,Confidence,ConfidenceReasons,Shares,SharesOverDay,Waiting,Claims,Caveats,Participants,WaitEdges,SharedWaits,ResponsibleParts,ConnectionAlias,DatabaseName,OriginalObservedFrom,OriginalObservedUntil,InputReadComplete,ContextIssues,AnalysisId";

/// `analyzer` compares the analyzer that a JSON text names with the configured one.
pub(super) fn commands(
    catalog: &SchemaCatalog,
    binding: &QueryHelperBinding,
    history: &str,
    analyzer: impl Fn(&str) -> String,
) -> Result<Vec<String>> {
    let n = &binding.policy.name;
    let window = format!("resource={{resource:String}},window_from={WINDOW_FROM},window_until={WINDOW_UNTIL}");
    let args = format!("{window},asof={ASOF}");
    let (contract, store) = (literal(&binding.contract_id), literal(&binding.recovery_store_id));
    // An unknown or ambiguous label selects no database.
    let resource =
        format!("(SELECT if(count()=1,any(ResourceId),'') FROM {n}Matches(resource={{resource:String}},asof={ASOF}))");
    let bounds = format!("{WINDOW_FROM}>={history} AND {WINDOW_FROM}<{WINDOW_UNTIL} AND {WINDOW_UNTIL}<={ASOF}");
    let rules = format!(
        "{} AND JSONExtractString(SourceDescription,'observation','data','rules_version')={}",
        analyzer("JSONExtractRaw(SourceDescription,'observation','data','analyzer')"),
        literal(&binding.policy.rules_version)
    );
    let reads = format!(
        "ContractId={contract} AND RecoveryStoreId={store} AND ResourceId={resource} AND {bounds} AND JSONExtractString(SourceDescription,'observation','kind')='derived-diagnosis' AND {rules}"
    );
    let since = format!("greatest({history},{WINDOW_FROM}-INTERVAL {OPEN_WITHOUT_NEWS_DAYS} DAY)");
    let batches = |stream, view: &str| -> Result<String> {
        let chosen = format!("{n}AnswerChosenReads({args})");
        Ok(eligibility::complete_batches(catalog.get(stream)?, &format!("{n}{view}"), &chosen))
    };
    let text = render_friendly_query(
        include_str!("../sql/answers.sql"),
        &[
            ("$PUBLISHED_READS", eligibility::published_where(catalog, &format!("{n}AnswerReads"), &reads, &since)),
            ("$INCIDENT_BATCHES", batches(TelemetryStream::DerivedIncidents, "AnswerIncidentBatches")?),
            ("$FINDING_BATCHES", batches(TelemetryStream::DerivedFindings, "AnswerFindingBatches")?),
            ("$SHARED", SHARED.into()),
            ("$N", n.clone()),
            ("$CONTRACT", contract),
            ("$WINDOW_FROM", WINDOW_FROM.into()),
            ("$WINDOW_UNTIL", WINDOW_UNTIL.into()),
            ("$ASOF", ASOF.into()),
            ("$MOST", MOST_ANSWERS.to_string()),
            ("$WORST_FIRST", WORST_FIRST.into()),
            ("$NEWEST_FIRST", NEWEST_FIRST.into()),
            ("$CURRENT_ARGS", format!("{window},asof=now64(9,'UTC')")),
            ("$ARGS", args),
        ],
    )?;
    Ok(split(&text).collect())
}
