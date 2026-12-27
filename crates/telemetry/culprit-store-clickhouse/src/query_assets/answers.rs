//! One read for everything that Culprit has to say about a window: incidents and findings alike, the worst first. The first
//! view looks only at small columns, and the last reads the whole rows of the cases that are returned.
use super::{
    literal,
    ranked_cases::{Analyses, RankedCases},
    split,
};
use crate::{
    catalog::SchemaCatalog,
    eligibility::{self, Published},
};
use culprit_evidence::analytical::{
    query_helpers::{QueryHelperBinding, render_friendly_query},
    ranked_answers::{MOST_ANSWERS, OPEN_WITHOUT_NEWS_DAYS},
};
use culprit_model::Result;
use culprit_protocol::TelemetryStream;

const WINDOW_FROM: &str = "{window_from:DateTime64(9, 'UTC')}";
const WINDOW_UNTIL: &str = "{window_until:DateTime64(9, 'UTC')}";
const ASOF: &str = "{asof:DateTime64(9, 'UTC')}";
/// Both tables have these, and they mean the same in both.
const SHARED: &str = "RangeId,BatchId,RowOrdinal,Title,Headline,Sql,SqlKind,QueryIds,PlanIds,AttributionStatus,Confidence,ConfidenceReasons,Shares,SharesOverDay,Waiting,Claims,Caveats,Participants,WaitEdges,SharedWaits,ResponsibleParts,ConnectionAlias,DatabaseName,OriginalObservedFrom,OriginalObservedUntil,InputReadComplete,ContextIssues,AnalysisId";

/// `is_configured` says of an analysis whether the configured rules made it.
pub(super) fn commands(
    catalog: &SchemaCatalog,
    binding: &QueryHelperBinding,
    history: &str,
    is_configured: &str,
) -> Result<Vec<String>> {
    let n = &binding.policy.name;
    let window = format!("resource={{resource:String}},window_from={WINDOW_FROM},window_until={WINDOW_UNTIL}");
    let args = format!("{window},asof={ASOF}");
    let (contract, store) = (literal(&binding.contract_id), literal(&binding.recovery_store_id));
    // An unknown or ambiguous label selects no database.
    let resource =
        format!("(SELECT if(count()=1,any(ResourceId),'') FROM {n}Matches(resource={{resource:String}},asof={ASOF}))");
    let bounds = format!("{WINDOW_FROM}>={history} AND {WINDOW_FROM}<{WINDOW_UNTIL} AND {WINDOW_UNTIL}<={ASOF}");
    let archive = format!("ContractId={contract} AND RecoveryStoreId={store} AND ResourceId={resource}");
    let reads = format!("{bounds} AND JSONExtractString(SourceDescription,'observation','kind')='derived-diagnosis'");
    let since = format!("greatest({history},{WINDOW_FROM}-INTERVAL {OPEN_WITHOUT_NEWS_DAYS} DAY)");
    let chosen = Published::by_view(format!("{n}AnswerChosenReads({args})"));
    let batches = |stream, view: &str| -> Result<String> {
        Ok(eligibility::complete_batches(catalog.get(stream)?, &format!("{n}{view}"), &chosen))
    };
    let analyses = Analyses {
        published: &format!("{n}AnswerReads({args})"),
        is_configured,
        stored: &format!("ContractId={contract} AND CollectedUntil<={ASOF}"),
    };
    let ranked = RankedCases { analyses, window_from: WINDOW_FROM, window_until: WINDOW_UNTIL };
    let text = render_friendly_query(
        include_str!("../sql/answers.sql"),
        &[
            (
                "$PUBLISHED_READS",
                eligibility::published_where(catalog, &format!("{n}AnswerReads"), &archive, &reads, &since),
            ),
            ("$INCIDENT_BATCHES", batches(TelemetryStream::DerivedIncidents, "AnswerIncidentBatches")?),
            ("$FINDING_BATCHES", batches(TelemetryStream::DerivedFindings, "AnswerFindingBatches")?),
            ("$RANKED_CASES", ranked.text()?),
            ("$SHARED", SHARED.into()),
            ("$N", n.clone()),
            ("$MOST", MOST_ANSWERS.to_string()),
            ("$CURRENT_ARGS", format!("{window},asof=now64(9,'UTC')")),
            ("$ARGS", args),
        ],
    )?;
    Ok(split(&text).collect())
}
