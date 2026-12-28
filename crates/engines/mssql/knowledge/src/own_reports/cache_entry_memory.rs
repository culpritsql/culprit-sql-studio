//! Saved whole-entry plan-cache memory report and optional baseline comparison.
use super::MssqlReport;
use crate::{
    facts::{MssqlFact, snapshot::FactIn},
    plan_cache::memory::report::{self as owner, CacheEntryMemoryReport, CacheEntryMemoryRow, CacheEntryPopulation},
};
use culprit_model::{Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    own_rows::{HostRow, RequestIn, StoredRow},
    saved_report::{OwnCompanions, OwnRead},
};
use serde_json::Value;

pub(super) fn saved<Source, Row>(
    read: &OwnRead<'_, FactIn<Row>, Source>,
    companions: &OwnCompanions<'_, FactIn<Row>, Source, RequestIn<Row>>,
) -> Result<MssqlReport>
where
    Row: HostRow<Source = Source>,
{
    let current = population(read)?;
    let baseline = companions.baseline()?;
    let previous = match baseline.as_ref() {
        Some(baseline) if baseline.capture.capture == read.capture.capture => {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Some(baseline) => Some(population(baseline)?),
        None => None,
    };
    let report = current.explain(previous.as_ref())?;
    Ok(MssqlReport::CacheEntryMemory(Box::new(report)))
}

fn population<'a, Source, Row>(read: &'a OwnRead<'a, FactIn<Row>, Source>) -> Result<CacheEntryPopulation<'a>>
where
    Row: HostRow<Source = Source>,
{
    if read.execution.is_some() {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    let Some(MssqlFact::CacheEntryMemoryScope { focus }) = read.scope else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    let outcome = read.only_outcome()?;
    owner::validate_header(&read.context, read.rows.len())?;
    let rows = read
        .rows
        .iter()
        .map(|row| {
            let MssqlFact::MssqlCacheEntryMemory(entry) = row.own()? else {
                return Err(locate_error!(owner::invalid()));
            };
            if !StoredRow::is_valid(row) || !row.sample.is_plain() {
                return Err(locate_error!(owner::invalid()));
            }
            Ok(CacheEntryMemoryRow { source: row.sample.source.as_str(), key: row.sample.key, entry: entry.as_ref() })
        })
        .collect::<Result<Vec<_>>>()?;
    CacheEntryPopulation::captured(read.context.clone(), focus, &rows, outcome, read.is_complete())
}

pub fn text(report: &CacheEntryMemoryReport) -> String {
    crate::presentation::cache_entry_memory(report)
}

pub fn shown(report: &CacheEntryMemoryReport, _: SqlDisclosure) -> Value {
    serde_json::to_value(report).unwrap_or(Value::Null)
}
