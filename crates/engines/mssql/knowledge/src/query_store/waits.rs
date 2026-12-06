//! Query Store wait names and IDs govern both measured waits and exported capture metadata.
use super::population::Population;
use crate::row::{NativeRow, integer, invalid_data, text};
use culprit_model::{
    Result,
    waits::{QueryWaitCoverage, WaitClass, WaitStat},
};
use culprit_protocol::wait_semantics::{
    NativeWaitMeaning, QueryWaitSemantics, WaitCaptureCoverage, WaitCaptureState, WaitDisposition,
};
use std::collections::{BTreeMap, BTreeSet};

struct Category {
    id: u8,
    native_name: &'static str,
    disposition: WaitDisposition,
}

// The native catalog's documented IDs, names and analytical policy have one owner for scans and exported metadata.
// https://learn.microsoft.com/sql/relational-databases/system-catalog-views/sys-query-store-wait-stats-transact-sql
// Query Store observes waits during execution, not compilation. Its Compilation category cannot establish the
// amount of time a statement spent compiling or identify the owner of a compilation-memory reservation.
const CATEGORIES: &[Category] = &[
    Category { id: 0, native_name: "Unknown", disposition: WaitDisposition::Unknown },
    Category { id: 1, native_name: "CPU", disposition: WaitDisposition::Analyze(WaitClass::Cpu) },
    Category { id: 2, native_name: "Worker Thread", disposition: WaitDisposition::Analyze(WaitClass::Workers) },
    Category { id: 3, native_name: "Lock", disposition: WaitDisposition::Analyze(WaitClass::Lock) },
    Category { id: 4, native_name: "Latch", disposition: WaitDisposition::Analyze(WaitClass::Latch) },
    Category { id: 5, native_name: "Buffer Latch", disposition: WaitDisposition::Analyze(WaitClass::Latch) },
    Category { id: 6, native_name: "Buffer IO", disposition: WaitDisposition::Analyze(WaitClass::Io) },
    Category { id: 7, native_name: "Compilation", disposition: WaitDisposition::Analyze(WaitClass::Compilation) },
    Category { id: 8, native_name: "SQL CLR", disposition: WaitDisposition::Analyze(WaitClass::Other) },
    Category { id: 9, native_name: "Mirroring", disposition: WaitDisposition::Analyze(WaitClass::Other) },
    Category { id: 10, native_name: "Transaction", disposition: WaitDisposition::Analyze(WaitClass::Other) },
    Category { id: 11, native_name: "Idle", disposition: WaitDisposition::Ignore },
    Category { id: 12, native_name: "Preemptive", disposition: WaitDisposition::Analyze(WaitClass::Other) },
    Category { id: 13, native_name: "Service Broker", disposition: WaitDisposition::Ignore },
    Category { id: 14, native_name: "Tran Log IO", disposition: WaitDisposition::Analyze(WaitClass::Log) },
    Category { id: 15, native_name: "Network IO", disposition: WaitDisposition::Analyze(WaitClass::Network) },
    Category { id: 16, native_name: "Parallelism", disposition: WaitDisposition::Analyze(WaitClass::Parallelism) },
    Category { id: 17, native_name: "Memory", disposition: WaitDisposition::Analyze(WaitClass::Memory) },
    Category { id: 18, native_name: "User Wait", disposition: WaitDisposition::Ignore },
    Category { id: 19, native_name: "Tracing", disposition: WaitDisposition::Ignore },
    Category { id: 20, native_name: "Full Text Search", disposition: WaitDisposition::Analyze(WaitClass::Other) },
    Category { id: 21, native_name: "Other Disk IO", disposition: WaitDisposition::Analyze(WaitClass::Io) },
    Category { id: 22, native_name: "Replication", disposition: WaitDisposition::Analyze(WaitClass::Other) },
    Category {
        id: 23,
        native_name: "Log Rate Governor",
        disposition: WaitDisposition::Analyze(WaitClass::LogGovernance),
    },
];

pub fn semantics(capture: WaitCaptureState) -> QueryWaitSemantics {
    QueryWaitSemantics {
        capture,
        coverage: WaitCaptureCoverage::Unverified,
        categories: CATEGORIES
            .iter()
            .map(|category| {
                (
                    category.id.to_string(),
                    NativeWaitMeaning { native_name: category.native_name.into(), disposition: category.disposition },
                )
            })
            .collect(),
    }
}

#[derive(Clone, Debug)]
pub struct Summary {
    pub population: Population,
    pub plan_id: Option<String>,
    pub category_id: u8,
    pub category: String,
    pub total_ms: u64,
}
impl Summary {
    pub fn decode(row: &NativeRow, by_plan: bool) -> Result<Self> {
        Ok(Self {
            population: Population::from_row(row)?,
            plan_id: if by_plan { Some(integer(row, "plan_id")?.to_string()) } else { None },
            category_id: integer(row, "wait_category")?.try_into().map_err(|_| invalid_data())?,
            category: text(row, "wait_category_desc")?,
            total_ms: integer(row, "wait_ms")?.try_into().map_err(|_| invalid_data())?,
        })
    }
}
pub struct Folded {
    pub values: Vec<WaitStat>,
    pub unknown_categories: BTreeSet<String>,
}

pub fn fold<'a>(items: impl IntoIterator<Item = &'a Summary>) -> Folded {
    let mut by_category: BTreeMap<WaitClass, (f64, BTreeMap<String, f64>)> = BTreeMap::new();
    let mut unknown_categories = BTreeSet::new();
    for item in items {
        let meaning =
            CATEGORIES.iter().find(|category| category.id == item.category_id && category.native_name == item.category);
        let class = match meaning.map(|category| category.disposition) {
            Some(WaitDisposition::Analyze(class)) => class,
            Some(WaitDisposition::Ignore) => continue,
            Some(WaitDisposition::Unknown) | None => {
                unknown_categories.insert(format!("{}:{}", item.category_id, item.category));
                continue;
            }
        };
        if item.total_ms == 0 {
            continue;
        }
        let entry = by_category.entry(class).or_default();
        entry.0 += item.total_ms as f64;
        *entry.1.entry(item.category.clone()).or_default() += item.total_ms as f64;
    }
    let mut values = by_category
        .into_iter()
        .map(|(category, (wait_ms, sources))| WaitStat {
            mechanism: None,
            category: Some(category),
            wait_type: sources.into_iter().max_by(|a, b| a.1.total_cmp(&b.1)).map(|(source, _)| source),
            wait_ms: Some(wait_ms),
            tasks: None,
        })
        .collect::<Vec<_>>();
    values.sort_by(|a, b| {
        culprit_model::waits::compare_wait_duration(b.wait_ms, a.wait_ms)
            .then_with(|| a.category.map(WaitClass::category).cmp(&b.category.map(WaitClass::category)))
    });
    Folded { values, unknown_categories }
}

pub fn coverage(complete: bool) -> QueryWaitCoverage {
    let classes = CATEGORIES
        .iter()
        .filter_map(|category| match category.disposition {
            WaitDisposition::Analyze(class) => Some(class),
            WaitDisposition::Ignore | WaitDisposition::Unknown => None,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    QueryWaitCoverage { classes, complete }
}

pub fn capture_state(row: &NativeRow) -> Result<WaitCaptureState> {
    Ok(match super::WaitCapture::decode(row)? {
        super::WaitCapture::Enabled => WaitCaptureState::Enabled,
        super::WaitCapture::Disabled => WaitCaptureState::Disabled,
    })
}

#[cfg(test)]
mod tests;
