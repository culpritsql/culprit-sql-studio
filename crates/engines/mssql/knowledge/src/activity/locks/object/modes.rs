//! Documented schema/common object-lock compatibility. An object lock never proves escalation.
use super::{Deserialize, Serialize, TS, text};
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", content = "native", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum MssqlObjectLockMode {
    SchemaStability,
    SchemaModification,
    Other(String),
    Unknown(String),
}
impl MssqlObjectLockMode {
    pub fn from_native(mode: &str) -> Self {
        match mode {
            "Sch-S" => Self::SchemaStability,
            "Sch-M" => Self::SchemaModification,
            "S" | "U" | "X" | "IS" | "IU" | "IX" | "SIU" | "SIX" | "UIX" | "BU" | "RangeS-S" | "RangeS-U"
            | "RangeI-N" | "RangeI-S" | "RangeI-U" | "RangeI-X" | "RangeX-S" | "RangeX-U" | "RangeX-X" => {
                Self::Other(mode.into())
            }
            _ => Self::Unknown(mode.into()),
        }
    }
    /// The mode that a request with this wait type asked for, such as LCK_M_X, LCK_M_RIn_NL or LCK_M_S_XACT_READ.
    pub fn of_wait(wait_type: &str) -> Option<Self> {
        let asked = wait_type.strip_prefix("LCK_M_")?;
        let asked = asked.strip_suffix("_LOW_PRIORITY").or(asked.strip_suffix("_ABORT_BLOCKERS")).unwrap_or(asked);
        let native = match asked {
            "SCH_S" => "Sch-S",
            "SCH_M" => "Sch-M",
            "RS_S" => "RangeS-S",
            "RS_U" => "RangeS-U",
            "RIn_NL" => "RangeI-N",
            "RIn_S" => "RangeI-S",
            "RIn_U" => "RangeI-U",
            "RIn_X" => "RangeI-X",
            "RX_S" => "RangeX-S",
            "RX_U" => "RangeX-U",
            "RX_X" => "RangeX-X",
            "S_XACT" | "S_XACT_READ" | "S_XACT_MODIFY" => "S",
            mode => mode,
        };
        Some(Self::from_native(native)).filter(|mode| !matches!(mode, Self::Unknown(_)))
    }
    pub fn native(&self) -> &str {
        match self {
            Self::SchemaStability => "Sch-S",
            Self::SchemaModification => "Sch-M",
            Self::Other(mode) | Self::Unknown(mode) => mode,
        }
    }
    pub fn is_valid(&self) -> bool {
        text(self.native(), 60, false)
            && match self {
                Self::Other(mode) => matches!(Self::from_native(mode), Self::Other(_)),
                Self::Unknown(mode) => matches!(Self::from_native(mode), Self::Unknown(_)),
                _ => true,
            }
    }
    pub fn conflicts_with(&self, other: &Self) -> Option<bool> {
        match (self, other) {
            (Self::Unknown(_), _) | (_, Self::Unknown(_)) => None,
            (Self::SchemaModification, _) | (_, Self::SchemaModification) => Some(true),
            (Self::SchemaStability, _) | (_, Self::SchemaStability) => Some(false),
            (Self::Other(requested), Self::Other(granted)) => {
                ordinary_modes_conflict(requested, granted).or_else(|| key_range_modes_conflict(requested, granted))
            }
        }
    }
}

// Microsoft's common-mode compatibility table. Modes that it doesn't have keep unknown conflict semantics.
// https://learn.microsoft.com/sql/relational-databases/sql-server-transaction-locking-and-row-versioning-guide#lock-compatibility
fn ordinary_modes_conflict(requested: &str, granted: &str) -> Option<bool> {
    const MODES: [&str; 6] = ["IS", "S", "U", "IX", "SIX", "X"];
    if !MODES.contains(&requested) || !MODES.contains(&granted) {
        return None;
    }
    let compatible = match requested {
        "IS" => matches!(granted, "IS" | "S" | "U" | "IX" | "SIX"),
        "S" => matches!(granted, "IS" | "S" | "U"),
        "U" => matches!(granted, "IS" | "S"),
        "IX" => matches!(granted, "IS" | "IX"),
        "SIX" => granted == "IS",
        _ => false, // X conflicts with every common mode.
    };
    Some(!compatible)
}

// Microsoft's table for the locks on index keys. It lacks the modes that come from converting an insert lock.
// https://learn.microsoft.com/sql/relational-databases/sql-server-transaction-locking-and-row-versioning-guide#key-range-lock-modes
fn key_range_modes_conflict(requested: &str, granted: &str) -> Option<bool> {
    const MODES: [&str; 7] = ["S", "U", "X", "RangeS-S", "RangeS-U", "RangeI-N", "RangeX-X"];
    if !MODES.contains(&requested) || !MODES.contains(&granted) {
        return None;
    }
    let compatible = match requested {
        "S" => matches!(granted, "S" | "U" | "RangeS-S" | "RangeS-U" | "RangeI-N"),
        "U" => matches!(granted, "S" | "RangeS-S" | "RangeI-N"),
        "X" => granted == "RangeI-N",
        "RangeS-S" => matches!(granted, "S" | "U" | "RangeS-S" | "RangeS-U"),
        "RangeS-U" => matches!(granted, "S" | "RangeS-S"),
        "RangeI-N" => matches!(granted, "S" | "U" | "X" | "RangeI-N"),
        _ => false, // RangeX-X conflicts with every one of them.
    };
    Some(!compatible)
}

#[cfg(test)]
mod tests {
    use super::MssqlObjectLockMode;

    #[test]
    fn documented_schema_and_common_mode_conflicts_are_symmetric_and_unknowns_stay_unknown() {
        let modes = ["IS", "S", "U", "IX", "SIX", "X"];
        let compatible = [
            [true, true, true, true, true, false],
            [true, true, true, false, false, false],
            [true, true, false, false, false, false],
            [true, false, false, true, false, false],
            [true, false, false, false, false, false],
            [false, false, false, false, false, false],
        ];
        for (row, requested) in modes.iter().enumerate() {
            let requested = MssqlObjectLockMode::from_native(requested);
            for (column, granted) in modes.iter().enumerate() {
                let granted = MssqlObjectLockMode::from_native(granted);
                assert_eq!(requested.conflicts_with(&granted), Some(!compatible[row][column]));
                assert_eq!(requested.conflicts_with(&granted), granted.conflicts_with(&requested));
            }
            for (schema, conflict) in [("Sch-M", true), ("Sch-S", false)] {
                let schema = MssqlObjectLockMode::from_native(schema);
                assert_eq!(requested.conflicts_with(&schema), Some(conflict));
                assert_eq!(schema.conflicts_with(&requested), Some(conflict));
            }
        }
        let intent = MssqlObjectLockMode::from_native("IS");
        for native in ["IU", "BU", "RangeS-S", "RangeI-X", "unrecognized"] {
            let other = MssqlObjectLockMode::from_native(native);
            assert_eq!(intent.conflicts_with(&other), None);
            assert_eq!(other.conflicts_with(&intent), None);
        }
        for schema in ["Sch-M", "Sch-S"] {
            assert_eq!(
                MssqlObjectLockMode::from_native(schema)
                    .conflicts_with(&MssqlObjectLockMode::from_native("unrecognized")),
                None
            );
        }
    }

    /// The rows are Microsoft's table for the locks on index keys, one column per mode in the same order.
    #[test]
    fn documented_key_range_conflicts_are_symmetric() {
        let modes = ["S", "U", "X", "RangeS-S", "RangeS-U", "RangeI-N", "RangeX-X"];
        let compatible = [
            [true, true, false, true, true, true, false],
            [true, false, false, true, false, true, false],
            [false, false, false, false, false, true, false],
            [true, true, false, true, true, false, false],
            [true, false, false, true, false, false, false],
            [true, true, true, false, false, true, false],
            [false, false, false, false, false, false, false],
        ];
        for (requested, row) in modes.iter().zip(compatible) {
            let requested = MssqlObjectLockMode::from_native(requested);
            for (granted, compatible) in modes.iter().zip(row) {
                let granted = MssqlObjectLockMode::from_native(granted);
                assert_eq!(requested.conflicts_with(&granted), Some(!compatible), "{requested:?} {granted:?}");
                assert_eq!(requested.conflicts_with(&granted), granted.conflicts_with(&requested));
            }
        }
    }

    #[test]
    fn a_wait_type_names_the_mode_that_the_request_asked_for() {
        for (wait, mode) in [
            ("LCK_M_X", "X"),
            ("LCK_M_SCH_M", "Sch-M"),
            ("LCK_M_SCH_M_LOW_PRIORITY", "Sch-M"),
            ("LCK_M_IX_ABORT_BLOCKERS", "IX"),
            ("LCK_M_RS_U", "RangeS-U"),
            ("LCK_M_RIn_NL", "RangeI-N"),
            ("LCK_M_RX_X", "RangeX-X"),
            ("LCK_M_S_XACT_READ", "S"),
        ] {
            assert_eq!(
                MssqlObjectLockMode::of_wait(wait).as_ref().map(MssqlObjectLockMode::native),
                Some(mode),
                "{wait}"
            );
        }
        for wait in ["LCK_M_NEW", "LCK_M_", "PAGELATCH_X", "WAITFOR"] {
            assert_eq!(MssqlObjectLockMode::of_wait(wait), None, "{wait}");
        }
    }
}
