use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MAX_MAINTENANCE_STATEMENT_BYTES: usize = 64 * 1024;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum MaintenanceKind {
    IndexCreate,
    IndexReplace,
    IndexRebuild,
    IndexReorganize,
    IndexReindex,
    Cluster,
    Vacuum,
    Statistics,
    TableOptimize,
    TableRepair,
}

impl MaintenanceKind {
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::IndexCreate => "view.maintenance.kind.index_create",
            Self::IndexReplace => "view.maintenance.kind.index_replace",
            Self::IndexRebuild => "view.maintenance.kind.index_rebuild",
            Self::IndexReorganize => "view.maintenance.kind.index_reorganize",
            Self::IndexReindex => "view.maintenance.kind.index_reindex",
            Self::Cluster => "view.maintenance.kind.cluster",
            Self::Vacuum => "view.maintenance.kind.vacuum",
            Self::Statistics => "view.maintenance.kind.statistics",
            Self::TableOptimize => "view.maintenance.kind.table_optimize",
            Self::TableRepair => "view.maintenance.kind.table_repair",
        }
    }

    #[cfg(not(culprit_browser_catalog))]
    pub fn label(self) -> String {
        match self {
            Self::IndexCreate => crate::t!("view.maintenance.kind.index_create"),
            Self::IndexReplace => crate::t!("view.maintenance.kind.index_replace"),
            Self::IndexRebuild => crate::t!("view.maintenance.kind.index_rebuild"),
            Self::IndexReorganize => crate::t!("view.maintenance.kind.index_reorganize"),
            Self::IndexReindex => crate::t!("view.maintenance.kind.index_reindex"),
            Self::Cluster => crate::t!("view.maintenance.kind.cluster"),
            Self::Vacuum => crate::t!("view.maintenance.kind.vacuum"),
            Self::Statistics => crate::t!("view.maintenance.kind.statistics"),
            Self::TableOptimize => crate::t!("view.maintenance.kind.table_optimize"),
            Self::TableRepair => crate::t!("view.maintenance.kind.table_repair"),
        }
    }
}

/// Typed maintenance classification derived once at ingress from the original statement text
/// before S5 cuts maintenance statements. Carries only a closed enum, never SQL text or relation names.
#[derive(Serialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum StatementMaintenance {
    Maintenance { kind: MaintenanceKind },
    OtherStatement,
    InvalidStatement,
    StatementTooLarge,
}

impl<'de> Deserialize<'de> for StatementMaintenance {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Unit variants of an internally tagged enum ignore unknown fields. Struct variants do not,
        // so the wire shape uses those and maps back onto the unit variants (R50a-M2).
        #[derive(Deserialize)]
        #[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
        enum Wire {
            Maintenance { kind: MaintenanceKind },
            OtherStatement {},
            InvalidStatement {},
            StatementTooLarge {},
        }
        Ok(match Wire::deserialize(deserializer)? {
            Wire::Maintenance { kind } => Self::Maintenance { kind },
            Wire::OtherStatement {} => Self::OtherStatement,
            Wire::InvalidStatement {} => Self::InvalidStatement,
            Wire::StatementTooLarge {} => Self::StatementTooLarge,
        })
    }
}

impl StatementMaintenance {
    #[cfg(not(culprit_browser_catalog))]
    pub fn classify_for_grammar(raw: &str, grammar: &crate::GrammarProfile) -> Self {
        if raw.len() > MAX_MAINTENANCE_STATEMENT_BYTES {
            return Self::StatementTooLarge;
        }
        match crate::sql::maintenance_statement_for_grammar(raw, grammar) {
            Ok(Some(kind)) => Self::Maintenance { kind },
            Ok(None) => Self::OtherStatement,
            Err(_) => Self::InvalidStatement,
        }
    }

    pub const fn maintenance_kind(self) -> Option<MaintenanceKind> {
        match self {
            Self::Maintenance { kind } => Some(kind),
            Self::OtherStatement | Self::InvalidStatement | Self::StatementTooLarge => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MaintenanceKind, StatementMaintenance};

    /// R50a-M2: a saved maintenance fact refuses a field the wire enum does not declare.
    #[test]
    fn statement_maintenance_refuses_an_unknown_field() {
        let kept = serde_json::json!({"state": "maintenance", "kind": "vacuum"});
        let decoded: StatementMaintenance = serde_json::from_value(kept).expect("known fields");
        assert_eq!(decoded, StatementMaintenance::Maintenance { kind: MaintenanceKind::Vacuum });

        for (label, value) in [
            ("maintenance", serde_json::json!({"state": "maintenance", "kind": "vacuum", "smuggled": "CANARY"})),
            ("other-statement", serde_json::json!({"state": "other-statement", "smuggled": "CANARY"})),
        ] {
            let err = serde_json::from_value::<StatementMaintenance>(value).expect_err(label);
            assert!(err.to_string().contains("unknown field"), "{label}: {err}");
        }
    }
}
