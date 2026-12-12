//! In-memory decisions for a plan. The saved plan continues to carry its existing presentation.

use crate::{PlanRuleId, Severity};

use super::{InsightArea, PlanIndexHint, PlanWarning};

/// What the rule's weight represents, independent of whether the plan can state a cost share.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PlanRuleWeight {
    CostFraction(f64),
    Fixed(f64),
}

/// Supplying a candidate statement does not authorize applying it to a live catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanRemedy {
    Investigate,
    CandidateSql(crate::AdviceSql),
    TableMissing { table: String },
    ScanContextOnly,
}

/// Rule results that a check can rank, correlate, and qualify before it chooses wording.
#[derive(Clone, Debug, PartialEq)]
pub struct PlanRuleEvidence {
    pub rule: PlanRuleId,
    pub area: InsightArea,
    pub severity: Severity,
    pub weight: PlanRuleWeight,
    /// Absent when a plan cannot state a share, even if the rule has a ranking weight.
    pub stated_share: Option<f64>,
    pub nodes: Vec<u32>,
    pub index_hint: Option<PlanIndexHint>,
    pub remedy: PlanRemedy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanPurpose {
    Statement,
    SchemaChange,
    StatisticsMaintenance,
}

/// A statement-wide warning has no node. A node warning never borrows another node's facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanWarningSite {
    pub warning: PlanWarning,
    pub node: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlanSpillEvidence {
    pub node: u32,
    pub exchange: bool,
    /// Unknown stays absent. A measured zero is retained.
    pub written_bytes: Option<f64>,
}
