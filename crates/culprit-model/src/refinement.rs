//! Why analysis changed a detector's finding. Decisions describe evidence and policy, independently of rendered prose.
use crate::catalog::{READ_ONLY_SETTING, REPLICA_SETTING, Setting};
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
    Historical {
        basis: HistoryBasis,
        last_seen: Option<String>,
        quiet_seconds: Option<f64>,
    },
    Quiet {
        last_seen: String,
        seconds: f64,
    },
    LastExecution {
        last_seen: Option<String>,
    },
    InsufficientEvidence {
        missing_queries: Vec<String>,
    },
    FixWithheld {
        basis: FixWithholdingBasis,
    },
    HistoricalVerification,
    Absorbed {
        into: String,
    },
    EvidenceTransferred {
        into: String,
        queries: Vec<String>,
    },
    ColumnsCovered {
        by: Vec<String>,
        columns: Vec<String>,
    },
    Covered {
        by: Vec<String>,
    },
    BeforeFix {
        first: BeforeFix,
    },
    /// The fix can't run where the scan was.
    FixElsewhere {
        place: WhereToChange,
    },
    Presentation {
        aspect: PresentationAspect,
    },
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

/// Where a change has to happen when nobody can make it over the connection that was read.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum WhereToChange {
    /// The scan read a replica.
    Primary,
    /// The database first has to be made writable.
    WritableDatabase,
}

impl WhereToChange {
    pub fn of(settings: &[Setting]) -> Option<Self> {
        let recorded = |name| settings.iter().any(|setting| setting.name == name);
        if recorded(REPLICA_SETTING) {
            Some(Self::Primary)
        } else {
            recorded(READ_ONLY_SETTING).then_some(Self::WritableDatabase)
        }
    }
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
    use super::{
        PresentationAspect, READ_ONLY_SETTING, REPLICA_SETTING, RefinementDecision, RefinementOutcome, Setting,
        WhereToChange,
    };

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

    /// On a replica somebody has to go to the primary. A database that is only set to read-only has no other place, so it has
    /// to be made writable first.
    #[test]
    fn a_fix_says_where_it_works_if_it_does_not_work_here() {
        let recorded = |names: &[&str]| {
            let setting = |name: &&str| Setting {
                name: (*name).into(),
                value: "on".into(),
                default_value: None,
                scope: "database".into(),
            };
            WhereToChange::of(&names.iter().map(setting).collect::<Vec<_>>())
        };
        assert_eq!(recorded(&[]), None);
        assert_eq!(recorded(&["max_connections"]), None);
        assert_eq!(recorded(&["max_connections", REPLICA_SETTING]), Some(WhereToChange::Primary));
        assert_eq!(recorded(&["max_connections", READ_ONLY_SETTING]), Some(WhereToChange::WritableDatabase));
        assert_eq!(recorded(&[READ_ONLY_SETTING, REPLICA_SETTING]), Some(WhereToChange::Primary));
    }
}
