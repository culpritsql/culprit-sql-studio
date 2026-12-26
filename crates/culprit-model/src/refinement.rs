//! Why analysis changed a detector's finding. Decisions describe evidence and policy, independently of rendered prose.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct RefinementDecision {
    pub rule: String,
    /// The detector finding this rule changed, including a finding absorbed into another.
    pub finding: String,
    pub outcome: RefinementOutcome,
    pub queries: Vec<String>,
    pub tables: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum RefinementOutcome {
    Historical { basis: HistoryBasis, last_seen: Option<String>, quiet_seconds: Option<f64> },
    Quiet { last_seen: String, seconds: f64 },
    LastExecution { last_seen: Option<String> },
    InsufficientEvidence { missing_queries: Vec<String> },
    FixWithheld { basis: FixWithholdingBasis },
    HistoricalVerification,
    Absorbed { into: String },
    EvidenceTransferred { into: String, queries: Vec<String> },
    ColumnsCovered { by: Vec<String>, columns: Vec<String> },
    Covered { by: Vec<String> },
    BeforeFix { first: BeforeFix },
    Presentation { aspect: PresentationAspect },
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum HistoryBasis {
    SourceMarked,
    SingleExecution,
    SingleLoggedExecution,
    Stopped,
    TablesAbsent,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum FixWithholdingBasis {
    StatementsStopped,
    InsufficientMeasuredWork,
}

/// What a person does before the fix.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum BeforeFix {
    /// Until it ends, the server refuses the fix.
    EndIndexOperation,
    /// The list of indexes doesn't show one that somebody is building.
    LookForBuild,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum PresentationAspect {
    AbsoluteCost,
    ObservedActivity,
    DatabaseNaming,
    RepeatedCaveats,
}

#[cfg(test)]
mod tests {
    use super::{PresentationAspect, RefinementDecision, RefinementOutcome};

    #[test]
    fn a_decision_requires_a_finding_even_when_only_presentation_changed() {
        let mut decision = serde_json::to_value(RefinementDecision {
            rule: "database-names".into(),
            finding: "big-table:public.orders".into(),
            outcome: RefinementOutcome::Presentation { aspect: PresentationAspect::DatabaseNaming },
            queries: vec![],
            tables: vec!["public.orders".into()],
        })
        .unwrap();
        assert!(serde_json::from_value::<RefinementDecision>(decision.clone()).is_ok());
        decision["finding"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<RefinementDecision>(decision.clone()).is_err());
        decision.as_object_mut().unwrap().remove("finding");
        assert!(serde_json::from_value::<RefinementDecision>(decision).is_err());
    }
}
