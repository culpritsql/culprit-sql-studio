//! Shared YugabyteDB cluster waits source selection (`NodeResources`, `TerminationHistory`, and activity gaps).

use culprit_yugabyte_portable::reports::{NodeResources, TerminationHistory};

pub enum ClusterWaitsSource<'a, T> {
    Measured(&'a T),
    Unavailable(String),
    Missing,
}

impl<'a, T> ClusterWaitsSource<'a, T> {
    pub fn select(value: Option<&'a T>, problem: Option<String>) -> Self {
        match (value, problem) {
            (Some(value), _) => Self::Measured(value),
            (None, Some(reason)) => Self::Unavailable(reason),
            (None, None) => Self::Missing,
        }
    }
}

pub struct ClusterWaitsData<'a> {
    pub nodes: ClusterWaitsSource<'a, NodeResources>,
    pub terminations: ClusterWaitsSource<'a, TerminationHistory>,
    pub activity_unavailable: Option<String>,
}

impl ClusterWaitsData<'_> {
    pub const fn empty() -> Self {
        Self {
            nodes: ClusterWaitsSource::Missing,
            terminations: ClusterWaitsSource::Missing,
            activity_unavailable: None,
        }
    }
}
