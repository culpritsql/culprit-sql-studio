//! SQL Server Query Store and automatic tuning presentation models.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// SQL Server's own tuning state from Query Store and automatic tuning.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct TuningAdvice {
    /// Native runtime population of recommendations and global plan-forcing facts. A database target, primary role,
    /// or matching query ID alone does not qualify this relation. Query hints retain their own independent scope.
    pub plan_scope: QueryStoreScope,
    pub automatic_tuning: Vec<AutomaticTuningOption>,
    pub recommendations: Vec<TuningRecommendation>,
    /// Plans forced in Query Store, with how often forcing failed.
    pub forced_plans: Vec<ForcedPlan>,
    /// Query Store hints (SQL Server 2022+, Azure SQL).
    pub hints: Vec<QueryHint>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct AutomaticTuningOption {
    /// e.g. FORCE_LAST_GOOD_PLAN.
    pub name: String,
    pub desired: String,
    pub actual: String,
    /// Why the actual state differs from the desired one, when it does.
    pub reason: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct TuningRecommendation {
    pub name: String,
    /// FORCE_LAST_GOOD_PLAN for plan-choice regressions; CreateIndex and DropIndex on Azure SQL Database.
    pub kind: String,
    pub reason: Option<String>,
    /// Active, Verifying, Success, Reverted, Expired…
    pub state: Option<String>,
    pub query_id: Option<String>,
    pub regressed_plan_id: Option<String>,
    pub recommended_plan_id: Option<String>,
    /// SQL Server's estimate of how much faster the recommended plan is, 0–1.
    pub estimated_gain: Option<f64>,
    pub error_prone: bool,
    /// The T-SQL SQL Server would run to apply it.
    pub script: Option<String>,
    pub valid_since: Option<String>,
    /// When the query last ran, by Query Store (UTC). A recommendation outlives the query a deploy replaced.
    pub last_execution: Option<String>,
    /// SQL Server's estimate of its value, 0–100.
    pub score: Option<f64>,
    /// When SQL Server applied it itself (UTC): automatic tuning forced the plan, or created the index.
    pub applied_at: Option<String>,
    /// The index a CreateIndex or DropIndex recommendation is about.
    pub index: Option<RecommendedIndex>,
}

/// An index Azure SQL Database recommends creating or dropping.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct RecommendedIndex {
    pub schema: String,
    pub table: String,
    pub name: Option<String>,
    /// Key columns, as the recommendation lists them.
    pub columns: Vec<String>,
    pub include: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ForcedPlan {
    pub query_id: String,
    pub plan_id: String,
    pub failures: f64,
    pub last_failure_reason: Option<String>,
    pub last_execution: Option<String>,
    /// MANUAL (someone ran sp_query_store_force_plan) or AUTO (automatic plan correction), where the server says.
    pub forcing: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct QueryHint {
    pub hint_id: String,
    pub query_id: String,
    pub scope: QueryStoreScope,
    pub hint: String,
    pub failures: f64,
    pub last_failure_reason: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum QueryStoreScope {
    /// The source positively established an unpartitioned native Query Store layout.
    Local,
    ReplicaGroup {
        id: String,
    },
    #[default]
    Unknown,
}

impl QueryStoreScope {
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Local | Self::Unknown => true,
            Self::ReplicaGroup { id } => id.parse::<u64>().is_ok_and(|value| value.to_string() == *id),
        }
    }
}

#[cfg(test)]
mod query_store_scope_tests {
    use super::*;

    #[test]
    fn unknown_is_the_default_plan_authority_and_shared_hint_wire_scope_is_explicit() {
        assert_eq!(TuningAdvice::default().plan_scope, QueryStoreScope::Unknown);
        assert_eq!(QueryHint::default().scope, QueryStoreScope::Unknown);
        let scope = QueryStoreScope::ReplicaGroup { id: "7".into() };
        assert_eq!(serde_json::to_value(&scope).unwrap(), serde_json::json!({ "kind": "replica-group", "id": "7" }));
        assert!(scope.is_valid());
    }

    #[test]
    fn native_scope_ids_cannot_turn_into_unqualified_or_executable_fragments() {
        for id in ["", "-1", "07", "+7", "7; EXEC other", "18446744073709551616"] {
            assert!(!QueryStoreScope::ReplicaGroup { id: id.into() }.is_valid());
        }
        assert!(QueryStoreScope::Local.is_valid());
        assert!(QueryStoreScope::Unknown.is_valid());
    }
}
