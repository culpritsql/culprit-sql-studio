//! One exact occupancy policy for all checks consuming qualified file and log allocations.

use culprit_model::file_kind::FileKind;
use culprit_model::resources::FileScope;
use culprit_model::{Counter, EngineOwners};

pub use culprit_model::coverage::sources::{
    FILE_CAPACITY as FILE_CAPACITY_SOURCE, LOG_CAPACITY as LOG_CAPACITY_SOURCE, TEMP_CAPACITY as TEMP_CAPACITY_SOURCE,
};
pub const CAPACITY_SOURCES: [&str; 3] = [LOG_CAPACITY_SOURCE, FILE_CAPACITY_SOURCE, TEMP_CAPACITY_SOURCE];

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct AllocationReading {
    pub origin: Option<culprit_model::resources::StoragePointRef>,
    pub name: String,
    pub subject_key: String,
    pub kind: FileKind,
    pub scope: FileScope,
    pub parts: Vec<(String, f64)>,
    pub reading: AllocationMeasurement,
    pub reuse_wait: Option<String>,
}

impl AllocationReading {
    pub(super) fn facts(&self) -> culprit_model::finding::FindingFacts {
        culprit_model::finding::FindingFacts { storage_point: self.origin.clone(), ..Default::default() }
    }
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum AllocationMeasurement {
    Exact(AllocationBytes<Counter>),
    Chart(AllocationBytes<f64>),
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct AllocationBytes<N> {
    pub total_bytes: N,
    pub used_bytes: N,
    pub limit_bytes: Option<N>,
    pub growth_enabled: Option<bool>,
}

impl AllocationMeasurement {
    /// What is used of what these files can hold. `None` if they can grow until the disk is full, because nobody knows
    /// how large that is.
    pub(super) fn of_room(&self) -> Option<(f64, f64)> {
        let (total, used, limit, grows) = match self {
            Self::Exact(bytes) => (
                bytes.total_bytes.get() as f64,
                bytes.used_bytes.get() as f64,
                bytes.limit_bytes.map(|limit| limit.get() as f64),
                bytes.growth_enabled,
            ),
            Self::Chart(bytes) => (bytes.total_bytes, bytes.used_bytes, bytes.limit_bytes, bytes.growth_enabled),
        };
        let room = if grows == Some(false) { total } else { limit?.max(total) };
        (used <= total).then_some((used, room))
    }

    pub(super) fn qualify(&self, warning: u32, attention: u32) -> Option<Occupancy> {
        match self {
            Self::Exact(bytes) => exact_occupancy(bytes, warning, attention),
            Self::Chart(bytes) => chart_occupancy(bytes, warning, attention),
        }
    }
}

/// What bounds a space's capacity, as its title names it.
#[derive(Clone, Copy)]
pub(super) enum Allocation {
    /// The files can't grow past it (growth off, or a max size at the current size).
    Available,
    /// A max size above the current allocation.
    Configured,
    /// Room to grow with no max size: what is allocated now.
    Allocated,
}

pub(super) struct Occupancy {
    pub(super) used: f64,
    pub(super) capacity: f64,
    pub(super) free: f64,
    pub(super) share: f64,
    pub(super) constrained: bool,
    pub(super) attention: bool,
    pub(super) allocation: Allocation,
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

fn exact_occupancy(space: &AllocationBytes<Counter>, warning: u32, attention: u32) -> Option<Occupancy> {
    let (total, used) = (space.total_bytes.get(), space.used_bytes.get());
    if total == 0 || used > total {
        return None;
    }
    let limit = space.limit_bytes.map(Counter::get);
    let hard = space.growth_enabled == Some(false);
    let capacity = if hard { total } else { limit.filter(|limit| *limit >= total).unwrap_or(total) };
    let at_least = |percent: u32| u128::from(used) * 100 >= u128::from(capacity) * u128::from(percent);
    if !at_least(warning) {
        return None;
    }
    let constrained = hard || limit.is_some_and(|limit| limit <= total);
    Some(Occupancy {
        used: used as f64,
        capacity: capacity as f64,
        free: (capacity - used) as f64,
        share: used as f64 / capacity as f64,
        constrained,
        attention: at_least(attention),
        allocation: allocation(constrained, capacity > total),
    })
}

fn chart_occupancy(space: &AllocationBytes<f64>, warning: u32, attention: u32) -> Option<Occupancy> {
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
    if share < f64::from(warning) / 100.0 {
        return None;
    }
    let constrained = hard || space.limit_bytes.is_some_and(|limit| limit <= space.total_bytes);
    Some(Occupancy {
        used: space.used_bytes,
        capacity,
        free: (capacity - space.used_bytes).max(0.0),
        share,
        constrained,
        attention: share >= f64::from(attention) / 100.0,
        allocation: allocation(constrained, capacity > space.total_bytes),
    })
}
