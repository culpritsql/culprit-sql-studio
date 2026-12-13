//! A reservation peer can supply statement evidence, never blame for an output wait.
use super::super::{Explanation, Result, Roster};
use crate::retained_synthesis::checks_synthesis::IncidentReferences;
use crate::retained_synthesis::checks_synthesis::explanations::{
    mssql::{bind_grants, grant_rows},
    source,
};
use culprit_model::engine_access::EngineAccess;
use culprit_mssql::{request_work::memory::incident, source_read::output_grant::OutputGrantRetentionAnswer};

pub fn append(
    originals: &IncidentReferences<'_>,
    answer: &OutputGrantRetentionAnswer,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    let Some(original) = originals.capture(&answer.result)? else {
        explanation.limitations.push(culprit_model::message!("view.output_grant_retention.limit.read"));
        return Ok(());
    };
    let read = crate::retained_synthesis::original_projection::operational_read(original)?;
    let coverage = source(&read, &read.description.source)?;
    let engine = EngineAccess::admitted(roster.require(&read.description.target.engine())?);
    let report = culprit_core::analysis::output_grant_retention::explain(answer, &read, Some(&coverage), engine)?;
    let incident = incident::output_wait(report, grant_rows(original)?)?;
    explanation.merge_followup(bind_grants(original, incident)?);
    Ok(())
}
