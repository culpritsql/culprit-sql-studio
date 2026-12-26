//! Which lock modes exist, and which of them two sessions can't have on the same resource. An object lock never proves
//! escalation.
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
    /// The pairs of modes that two sessions can hold on one object at the same time, as rows of a statement.
    pub fn compatible_pairs() -> String {
        let compatible = MODES.iter().flat_map(|requested| {
            let held = MODES.iter().filter(move |granted| conflict(requested, granted) == Some(false));
            held.map(move |granted| format!("(N'{requested}',N'{granted}')"))
        });
        compatible.collect::<Vec<_>>().join(",")
    }
    /// `None` for a mode that isn't in Microsoft's table, and for two modes that no resource can have together.
    pub fn conflicts_with(&self, other: &Self) -> Option<bool> {
        conflict(self.native(), other.native())
    }
}

/// The modes of a whole object or a page come first, and then those that only a key of an index can have. A key can also
/// have S, U and X.
const MODES: [&str; 21] = [
    "Sch-S", "Sch-M", "S", "U", "X", "IS", "IU", "IX", "SIU", "SIX", "UIX", "BU", "RangeS-S", "RangeS-U", "RangeI-N",
    "RangeI-S", "RangeI-U", "RangeI-X", "RangeX-S", "RangeX-U", "RangeX-X",
];

/// Microsoft's matrix of all lock modes: the requested mode in the row and the granted one in the column, both in the order
/// of [`MODES`]. As there, C is a conflict, N is none, and I is a pair that no resource can have.
/// https://learn.microsoft.com/sql/relational-databases/sql-server-transaction-locking-and-row-versioning-guide#lock-compatibility
const MATRIX: [&[u8; 21]; 21] = [
    b"NCNNNNNNNNNNIIIIIIIII",
    b"CCCCCCCCCCCCIIIIIIIII",
    b"NCNNCNNCNCCCNNNNNCNNC",
    b"NCNCCNCCCCCCNCNNCCNCC",
    b"NCCCCCCCCCCCCCNCCCCCC",
    b"NCNNCNNNNNNCIIIIIIIII",
    b"NCNCCNNNNNCCIIIIIIIII",
    b"NCCCCNNNCCCCIIIIIIIII",
    b"NCNCCNNCNCCCIIIIIIIII",
    b"NCCCCNNCCCCCIIIIIIIII",
    b"NCCCCNCCCCCCIIIIIIIII",
    b"NCCCCCCCCCCNIIIIIIIII",
    b"IINNCIIIIIIINNCCCCCCC",
    b"IINCCIIIIIIINCCCCCCCC",
    b"IINNNIIIIIIICCNNNNCCC",
    b"IINNCIIIIIIICCNNNCCCC",
    b"IINCCIIIIIIICCNNCCCCC",
    b"IICCCIIIIIIICCNCCCCCC",
    b"IINNCIIIIIIICCCCCCCCC",
    b"IINCCIIIIIIICCCCCCCCC",
    b"IICCCIIIIIIICCCCCCCCC",
];

fn conflict(requested: &str, granted: &str) -> Option<bool> {
    let place = |mode: &str| MODES.iter().position(|known| *known == mode);
    match MATRIX[place(requested)?][place(granted)?] {
        b'C' => Some(true),
        b'N' => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{MODES, MssqlObjectLockMode, conflict};
    use std::collections::BTreeSet;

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
        for native in ["RangeS-S", "RangeI-X", "unrecognized"] {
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

    /// Whoever holds a lock and whoever asks for one can change places.
    #[test]
    fn the_matrix_is_symmetric_and_every_two_locks_of_an_object_are_in_it() {
        for (row, requested) in MODES.iter().enumerate() {
            assert!(!matches!(MssqlObjectLockMode::from_native(requested), MssqlObjectLockMode::Unknown(_)));
            for (column, granted) in MODES.iter().enumerate() {
                let conflicts = conflict(requested, granted);
                assert_eq!(conflicts, conflict(granted, requested), "{requested} {granted}");
                let on_a_key = |mode: &str| mode.starts_with("Range") || matches!(mode, "S" | "U" | "X");
                let can_meet = row.max(column) < 12 || on_a_key(requested) && on_a_key(granted);
                assert_eq!(conflicts.is_some(), can_meet, "{requested} {granted}");
            }
        }
    }

    /// `dev/mssql/lock-trials.py` wrote down what each release did.
    #[test]
    fn the_matrix_says_what_servers_did() {
        for tried in [include_str!("tried/2022.txt"), include_str!("tried/2025.txt")] {
            let mut pairs = BTreeSet::new();
            for line in tried.lines().filter(|line| !line.starts_with('#')) {
                let [_, granted, requested, outcome] = line.split(' ').collect::<Vec<_>>()[..] else {
                    panic!("{line}")
                };
                assert_eq!(conflict(requested, granted), Some(outcome == "waits"), "{line}");
                pairs.extend([[requested, granted], [granted, requested]]);
            }
            let known = MODES
                .iter()
                .enumerate()
                .flat_map(|(place, one)| MODES.iter().skip(place).map(move |other| [*one, *other]));
            let never_tried = known
                .filter(|[one, other]| conflict(one, other).is_some())
                .filter(|pair| !pairs.contains(pair) && !pair.iter().any(|mode| NEVER_SEEN.contains(mode)));
            assert_eq!(never_tried.collect::<Vec<_>>(), NEVER_TRIED);
            assert!(NEVER_SEEN.iter().all(|mode| !tried.contains(*mode)));
        }
    }

    /// Microsoft says that a lock gets one of these modes for a moment, while an insert converts it. No trial saw one.
    const NEVER_SEEN: [&str; 5] = ["RangeI-S", "RangeI-U", "RangeI-X", "RangeX-S", "RangeX-U"];

    /// No statement of the trials brings these two together on one resource. Whoever asks for the second one already waits
    /// with a weaker lock, or has given it back.
    const NEVER_TRIED: [[&str; 2]; 19] = [
        ["Sch-S", "U"],
        ["Sch-S", "IU"],
        ["Sch-S", "SIU"],
        ["Sch-S", "UIX"],
        ["Sch-M", "Sch-M"],
        ["Sch-M", "U"],
        ["Sch-M", "IU"],
        ["Sch-M", "SIU"],
        ["Sch-M", "UIX"],
        ["U", "BU"],
        ["IU", "BU"],
        ["SIU", "SIX"],
        ["SIU", "UIX"],
        ["SIU", "BU"],
        ["SIX", "SIX"],
        ["SIX", "UIX"],
        ["UIX", "UIX"],
        ["UIX", "BU"],
        ["RangeI-N", "RangeI-N"],
    ];

    #[test]
    fn a_statement_gets_only_the_pairs_that_fit_together() {
        let pairs = MssqlObjectLockMode::compatible_pairs();
        for pair in ["(N'Sch-S',N'X')", "(N'X',N'Sch-S')", "(N'BU',N'BU')", "(N'IX',N'IU')", "(N'S',N'SIU')"] {
            assert!(pairs.contains(pair), "{pair}");
        }
        for pair in ["(N'Sch-S',N'Sch-M')", "(N'Sch-M',N'Sch-M')", "(N'S',N'IX')", "(N'U',N'U')", "(N'BU',N'IS')"] {
            assert!(!pairs.contains(pair), "{pair}");
        }
        for pair in pairs.trim_matches(['(', ')']).split("),(") {
            let [requested, granted] = pair.split(',').collect::<Vec<_>>()[..] else { panic!("{pair}") };
            let mode = |text: &str| text.trim_start_matches("N'").trim_end_matches('\'').to_owned();
            assert_eq!(conflict(&mode(requested), &mode(granted)), Some(false), "{pair}");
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
