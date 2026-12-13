//! Exact wait-counter rows and source coverage from one retained acquisition.
use super::WaitCounterObservation;
use crate::{CollectionBudget, ObservationReadContext};
use culprit_model::{SourceState, StateSourceCoverage};
use std::collections::{BTreeMap, BTreeSet};

const MAX_WAIT_COUNTER_SOURCES: usize = 128;

pub const MAX_WAIT_COUNTER_OBSERVATIONS: usize = CollectionBudget::upper_limits().max_snapshot_rows as usize;

/// Structural membership and capture completeness are independent of engine mechanisms and pool authority.
pub struct WaitCounterRead<'a> {
    context: Option<&'a ObservationReadContext>,
    sources: &'a [StateSourceCoverage],
    observations: &'a [WaitCounterObservation],
    read_complete: bool,
    native_rows: u32,
}

impl<'a> WaitCounterRead<'a> {
    pub fn checked(
        context: Option<&'a ObservationReadContext>,
        sources: &'a [StateSourceCoverage],
        observations: &'a [WaitCounterObservation],
        read_complete: bool,
    ) -> Option<Self> {
        if context.is_some_and(|context| !context.is_valid())
            || sources.is_empty()
            || sources.len() > MAX_WAIT_COUNTER_SOURCES
            || observations.len() > MAX_WAIT_COUNTER_OBSERVATIONS
        {
            return None;
        }
        let mut coverage_by_source = BTreeMap::new();
        let mut native_rows = 0u64;
        for coverage in sources {
            if !coverage.is_valid() || coverage_by_source.insert(coverage.source.as_str(), (coverage, 0usize)).is_some()
            {
                return None;
            }
            native_rows += u64::from(coverage.records);
            if context.and_then(ObservationReadContext::native).is_some_and(|context| !context.partition.is_qualified())
                && coverage.complete_scope
            {
                return None;
            }
        }
        if native_rows > MAX_WAIT_COUNTER_OBSERVATIONS as u64 {
            return None;
        }
        let mut keys = BTreeSet::new();
        for row in observations {
            let (coverage, retained) = coverage_by_source.get_mut(row.source.as_str())?;
            // This is exactly NativeRecordIdentity::WaitCounter. Scope/reset changes cannot create a second row.
            if !row.is_valid()
                || !keys.insert((&row.source, &row.wait_type))
                || !matches!(coverage.state, SourceState::Collected | SourceState::Partial)
            {
                return None;
            }
            *retained += 1;
        }
        if !coverage_by_source.values().all(|(coverage, retained)| {
            *retained <= coverage.records as usize && (!read_complete || *retained == coverage.records as usize)
        }) {
            return None;
        }
        Some(Self { context, sources, observations, read_complete, native_rows: native_rows as u32 })
    }

    pub fn context(&self) -> Option<&'a ObservationReadContext> {
        self.context
    }

    pub fn sources(&self) -> &'a [StateSourceCoverage] {
        self.sources
    }

    pub fn observations(&self) -> &'a [WaitCounterObservation] {
        self.observations
    }

    pub fn read_complete(&self) -> bool {
        self.read_complete
    }

    pub fn native_rows(&self) -> u32 {
        self.native_rows
    }
}
