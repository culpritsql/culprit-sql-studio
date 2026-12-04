use std::sync::LazyLock;

use super::kit;
use crate::checks::signals::*;
use crate::evidence::{Observation, Requirement as Evidence};
use culprit_check_kit::{CheckDecl, Decision, Verdict, Words, evidence::Requirement};
use culprit_core::FileScope;
use culprit_core::operations::SpaceUsage;
use culprit_model::finding::Actionability;
use culprit_model::t;

const CAPACITY_WARNING_PERCENT: u32 = 90;
const CAPACITY_ATTENTION_PERCENT: u32 = 95;

const ID: &str = "storage-capacity";

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl = kit::declaration(
        ID,
        Category::Configuration,
        &[],
        &[Requirement::Observed(|scan| {
            let sources = &scan.base().fields().sources;
            [
                culprit_core::source_id::LOG_CAPACITY,
                culprit_core::source_id::FILE_CAPACITY,
                culprit_core::source_id::TEMP_CAPACITY,
            ]
            .iter()
            .all(|name| {
                culprit_model::coverage::source_outcome(sources, name).is_some_and(|source| {
                    matches!(source.state, culprit_model::SourceState::Collected | culprit_model::SourceState::Empty)
                })
            })
        })],
    );
    decl.dashboard_slot = Some(culprit_model::finding::DashboardSignalSlot::OperationalHealth);
    decl
});

kit::native_diagnosis!(
    StorageCapacityCheck, case<'native> = FullSpace<'native>, declaration = DECLARATION,
    decide = |input| full_spaces(input.snapshot).into_iter().map(decision).collect(),
    verdict = verdict, word = words,
);

pub fn storage_capacity_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.storage_capacity.info.title"),
        category: Category::Configuration,
        engines: vec![culprit_core::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.storage_capacity.info.description"),
    }
}

check!(
    StorageCapacityCheck: storage_capacity_info,
    decide = full_spaces,
    render = storage_capacity_finding,
    case<'s> = FullSpace<'s>,
    evidence = &[Evidence::Observed(
        Observation::Spaces,
        &[
            culprit_core::source_id::LOG_CAPACITY,
            culprit_core::source_id::FILE_CAPACITY,
            culprit_core::source_id::TEMP_CAPACITY,
        ],
    )],
);

/// What bounds a space's capacity, as its title names it.
#[derive(Clone, Copy)]
pub enum Allocation {
    /// The files can't grow past it (growth off, or a max size at the current size).
    Available,
    /// A max size above the current allocation.
    Configured,
    /// Room to grow with no max size: what is allocated now.
    Allocated,
}

/// A file or log allocation 90% or more occupied, measured when the scan ran.
pub struct FullSpace<'s> {
    space: &'s SpaceUsage,
    used: f64,
    capacity: f64,
    free: f64,
    share: f64,
    allocation: Allocation,
    /// Shared by the whole instance (tempdb): not this database's to grade.
    shared: bool,
    /// Why the log can't be reused, when SQL Server reports a reason.
    reuse: Option<&'s str>,
    actionable: bool,
}

struct Occupancy {
    used: f64,
    capacity: f64,
    free: f64,
    share: f64,
    constrained: bool,
    attention: bool,
    allocation: Allocation,
}

fn allocation(constrained: bool, can_allocate_more: bool) -> Allocation {
    if constrained {
        Allocation::Available
    } else if can_allocate_more {
        Allocation::Configured
    } else {
        Allocation::Allocated
    }
}

fn exact_occupancy(space: &culprit_core::telemetry::OperationalSpace) -> Option<Occupancy> {
    let total = space.total_bytes.as_deref()?.parse::<u64>().ok()?;
    let used = space.used_bytes.as_deref()?.parse::<u64>().ok()?;
    if total == 0 || used > total {
        return None;
    }
    let limit = space.limit_bytes.as_deref().map(str::parse::<u64>).transpose().ok()?;
    let hard = space.growth_enabled == Some(false);
    let capacity = if hard { total } else { limit.filter(|limit| *limit >= total).unwrap_or(total) };
    let at_least = |percent: u32| u128::from(used) * 100 >= u128::from(capacity) * u128::from(percent);
    if !at_least(CAPACITY_WARNING_PERCENT) {
        return None;
    }
    let constrained = hard || limit.is_some_and(|limit| limit <= total);
    Some(Occupancy {
        used: used as f64,
        capacity: capacity as f64,
        free: (capacity - used) as f64,
        share: used as f64 / capacity as f64,
        constrained,
        attention: at_least(CAPACITY_ATTENTION_PERCENT),
        allocation: allocation(constrained, capacity > total),
    })
}

fn chart_occupancy(space: &SpaceUsage) -> Option<Occupancy> {
    if !space.total_bytes.is_finite()
        || !space.used_bytes.is_finite()
        || space.total_bytes <= 0.0
        || space.used_bytes < 0.0
        || space.used_bytes > space.total_bytes
    {
        return None;
    }
    let hard = space.growth_enabled == Some(false);
    let capacity = if hard {
        space.total_bytes
    } else {
        space.limit_bytes.filter(|limit| *limit >= space.total_bytes).unwrap_or(space.total_bytes)
    };
    let share = space.used_bytes / capacity;
    if share < f64::from(CAPACITY_WARNING_PERCENT) / 100.0 {
        return None;
    }
    let constrained = hard || space.limit_bytes.is_some_and(|limit| limit <= space.total_bytes);
    Some(Occupancy {
        used: space.used_bytes,
        capacity,
        free: (capacity - space.used_bytes).max(0.0),
        share,
        constrained,
        attention: share >= f64::from(CAPACITY_ATTENTION_PERCENT) / 100.0,
        allocation: allocation(constrained, capacity > space.total_bytes),
    })
}

fn full_spaces(s: &Snapshot) -> Vec<FullSpace<'_>> {
    let Ok(evidence) = crate::storage::AllocationEvidence::from_snapshot(s) else { return Vec::new() };
    s.spaces()
        .filter_map(|space| {
            let (occupied, reuse_wait) = if let Some(native) = evidence.space(space) {
                (exact_occupancy(native)?, native.reuse_wait.as_deref())
            } else {
                (chart_occupancy(space)?, space.reuse_wait.as_deref())
            };
            let shared = space.scope == FileScope::Server;
            let reuse = reuse_wait.filter(|wait| *wait != "NOTHING");
            // A nearly occupied log with autogrowth room is ordinary operation, not a full-disk diagnosis.
            let actionable = !shared
                && occupied.constrained
                && occupied.attention
                && (space.kind != FileKind::Log || reuse.is_some());
            Some(FullSpace {
                space,
                used: occupied.used,
                capacity: occupied.capacity,
                free: occupied.free,
                share: occupied.share,
                allocation: occupied.allocation,
                shared,
                reuse,
                actionable,
            })
        })
        .collect()
}

fn verdict(full: &FullSpace<'_>) -> Verdict {
    Verdict {
        actionability: if full.actionable { Actionability::NeedsAttention } else { Actionability::Information },
        ..kit::verdict(
            Category::Configuration,
            if full.actionable { Severity::Medium } else { Severity::Low },
            Confidence::High,
        )
    }
}

fn metrics(full: &FullSpace<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    vec![
        kit::metric(culprit_core::key!("check.storage_capacity.metric.used"), full.used, Unit::Bytes),
        kit::metric(culprit_core::key!("check.storage_capacity.metric.allocation"), full.capacity, Unit::Bytes),
        kit::metric(culprit_core::key!("check.storage_capacity.metric.free"), full.free, Unit::Bytes),
    ]
}

fn decision(full: FullSpace<'_>) -> Decision<FullSpace<'_>> {
    let name = &full.space.name;
    let key = culprit_core::redact::shareable_name(name);
    let mut decision = kit::decision(full, key, SubjectKind::Database, name);
    decision.evidence.metrics = metrics(&decision.case);
    decision.evidence.metrics.extend(
        decision.case.space.parts.iter().filter(|part| part.bytes.is_finite() && part.bytes >= 0.0).map(|part| {
            culprit_check_kit::MetricEvidence {
                key: None,
                value: culprit_check_kit::MetricValue::Number { value: part.bytes, unit: Unit::Bytes },
            }
        }),
    );
    decision
}

fn storage_capacity_finding(_: &Snapshot, full: FullSpace<'_>) -> Finding {
    let words = words(&full);
    let verdict = verdict(&full);
    kit::legacy(&DECLARATION, decision(full), verdict, words)
}

fn words(full: &FullSpace<'_>) -> Words {
    let space = full.space;
    let mut f = Words::default();
    f.metric_labels = kit::metric_labels(&metrics(full));
    f.metric_labels.extend(
        space.parts.iter().filter(|part| part.bytes.is_finite() && part.bytes >= 0.0).map(|part| part.name.clone()),
    );
    let (name, used, capacity) = (&space.name, format::bytes(full.used), format::bytes(full.capacity));
    f.title = match full.allocation {
        Allocation::Available => {
            t!("check.storage_capacity.title.available", name = name, used = used, capacity = capacity)
        }
        Allocation::Configured => {
            t!("check.storage_capacity.title.configured", name = name, used = used, capacity = capacity)
        }
        Allocation::Allocated => {
            t!("check.storage_capacity.title.allocated", name = name, used = used, capacity = capacity)
        }
    };
    let free = full.free;
    let mut summary = vec![t!("check.storage_capacity.summary.measured", free = format::bytes(free))];
    if full.shared {
        summary.push(t!("check.storage_capacity.summary.shared"));
    }
    summary.push(match full.allocation {
        Allocation::Available => t!("check.storage_capacity.summary.constrained"),
        Allocation::Configured | Allocation::Allocated => t!("check.storage_capacity.summary.can_grow"),
    });
    if let Some(reason) = full.reuse {
        summary.push(t!("check.storage_capacity.summary.reuse", reason = reason));
    }
    // Two spaces before the last sentence, as this summary has always read.
    f.summary = format!("{} {}", summary.join(" "), t!("check.storage_capacity.summary.not_measured"));
    f.impact_label = t!("check.storage_capacity.impact", share = format::percent(full.share));
    f.fix = Some(Fix {
        summary: if space.kind == FileKind::Log {
            t!("check.storage_capacity.fix.log")
        } else if full.shared {
            t!("check.storage_capacity.fix.shared")
        } else {
            t!("check.storage_capacity.fix.data")
        },
        sql: None,
        cost: None,
    });
    f.verify = vec![t!("check.storage_capacity.verify")];
    f
}

#[cfg(test)]
mod tests;
