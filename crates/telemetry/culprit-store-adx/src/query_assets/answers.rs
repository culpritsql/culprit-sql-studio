//! One read for everything that Culprit has to say about a window: incidents and findings alike, the worst first. The first
//! step looks only at small columns, and the second reads the whole rows of the cases that are returned.
use super::{split, string};
use crate::{catalog::SchemaCatalog, eligibility};
use culprit_evidence::analytical::{
    query_helpers::{QueryHelperBinding, render_friendly_query},
    ranked_answers::{MOST_ANSWERS, NEWEST_FIRST, OPEN_WITHOUT_NEWS_DAYS, WORST_FIRST},
};
use culprit_model::Result;
use culprit_protocol::TelemetryStream;

const PARAMETERS: &str = "resource:string,window_from:datetime,window_until:datetime,asof:datetime";
const ARGS: &str = "resource,window_from,window_until,asof";
/// Both tables have these, and they mean the same in both.
const SHARED: &str = "RangeId,BatchId,RowOrdinal,Title,Headline,Sql,SqlKind,QueryIds,PlanIds,AttributionStatus,Confidence,ConfidenceReasons,Shares,SharesOverDay,Waiting,Claims,Caveats,Participants,WaitEdges,SharedWaits,ResponsibleParts,ConnectionAlias,DatabaseName,OriginalObservedFrom,OriginalObservedUntil,InputReadComplete,ContextIssues,AnalysisId";

pub(super) fn commands(
    catalog: &SchemaCatalog,
    binding: &QueryHelperBinding,
    header_analyzer: String,
) -> Result<Vec<String>> {
    let n = &binding.policy.name;
    let contract = string(&binding.contract_id)?;
    let rows = |stream, function: &str| -> Result<String> {
        let command = eligibility::eligible_among(
            catalog.get(stream)?,
            &format!("{n}{function}(Chosen:(RangeId:string),{PARAMETERS})"),
            &format!("{n}AnswerReads({ARGS}) | where RangeId in (Chosen)"),
            &format!("ContractId == {contract} and CollectedUntil <= asof"),
        );
        Ok(command.trim_end().into())
    };
    let text = render_friendly_query(
        include_str!("../kql/answers.kql"),
        &[
            ("$INCIDENT_ROWS", rows(TelemetryStream::DerivedIncidents, "AnswerIncidentRows")?),
            ("$FINDING_ROWS", rows(TelemetryStream::DerivedFindings, "AnswerFindingRows")?),
            ("$SHARED", SHARED.into()),
            ("$N", n.clone()),
            ("$CONTRACT", contract.clone()),
            ("$STORE", string(&binding.recovery_store_id)?),
            ("$FROM", format!("datetime({})", binding.policy.history_from)),
            ("$HEADER_ANALYZER_MATCH", header_analyzer),
            ("$RULES", string(&binding.policy.rules_version)?),
            ("$PARAMETERS", PARAMETERS.into()),
            ("$ARGS", ARGS.into()),
            ("$MOST", MOST_ANSWERS.to_string()),
            ("$WORST_FIRST", WORST_FIRST.into()),
            ("$NEWEST_FIRST", NEWEST_FIRST.into()),
            ("$OPEN_FOR", format!("{OPEN_WITHOUT_NEWS_DAYS}d")),
        ],
    )?;
    Ok(split(&text).collect())
}
