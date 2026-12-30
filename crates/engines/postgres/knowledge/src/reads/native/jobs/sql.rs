use super::*;
use crate::instance::{MetadataCatalogs, instance_sql, metadata_sql};
use crate::reads::recipes::{Registration, statements::DATABASE_OID};
use crate::timescale::jobs::{self, RunView};
use culprit_model::UtcInstant;
use discovery::View;

/// A database without TimescaleDB answers only the first three.
pub(in crate::reads) fn statements(_: &Registration, version: u32) -> Result<Vec<String>> {
    const AT: &str = "2000-01-01T00:00:00.000001Z";
    let (_, discovery, _) = jobs::discovery::discovery_sql(&DATABASE_OID.to_string(), AT)?;
    let known = jobs::known_columns();
    let mut statements = vec![metadata_sql(MetadataCatalogs::Activity), instance_sql(version)?, discovery];
    for statistics in [None, Some(&known)] {
        statements.push(jobs::states(&known, statistics, MAX_JOB_STATE_ROWS + 1));
    }
    let at = UtcInstant::parse(AT)?;
    for view in [RunView::History, RunView::Errors] {
        statements.push(jobs::runs(view, &known, &at, &at, MAX_JOB_RUN_ROWS + 1));
    }
    let aggregates = MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS + 1;
    for granular in [false, true] {
        statements.push(jobs::continuous_aggregate_sql(granular, aggregates));
        statements.push(jobs::continuous_aggregate_materialization_sql(granular, aggregates));
    }
    Ok(statements)
}

pub(super) fn states(jobs: &View, statistics: Option<&View>, limit: u32) -> String {
    jobs::states(&jobs.columns, statistics.map(|view| &view.columns), limit)
}

pub(super) fn runs(view: &View, window: &TimescaleJobRunWindow, limit: u32) -> Result<String> {
    let kind = match view.capability.kind {
        TimescaleJobViewKind::History => RunView::History,
        TimescaleJobViewKind::Errors => RunView::Errors,
        _ => return Err(invalid()),
    };
    Ok(jobs::runs(kind, &view.columns, &UtcInstant::parse(&window.from)?, &UtcInstant::parse(&window.until)?, limit))
}
