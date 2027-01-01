//! Integer allocation capacity shared by scan, retained catalog and incident interpretation.

use crate::{
    diagnostic_incident::MysqlDiagnosticIncident,
    incidents::{ALLOCATOR_SOURCE, MysqlIncidentFamily},
};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_model::{
    ids::valid_evidence_key as valid_key,
    resources::{LowSequenceHeadroom, SequenceCapacity},
};
use culprit_protocol::{
    NativeRecordIdentity,
    derived_diagnosis::responsibility::Responsibility,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::{Asks, First, Opener},
};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU16;
use ts_rs::TS;

/// The integer types with their bounds, signed and unsigned.
type Bounds = (&'static str, &'static str);
const INTEGERS: [(&str, Bounds, Bounds); 5] = [
    ("tinyint", ("-128", "127"), ("0", "255")),
    ("smallint", ("-32768", "32767"), ("0", "65535")),
    ("mediumint", ("-8388608", "8388607"), ("0", "16777215")),
    ("int", ("-2147483648", "2147483647"), ("0", "4294967295")),
    ("bigint", ("-9223372036854775808", "9223372036854775807"), ("0", "18446744073709551615")),
];

/// Exact integer bounds `(min, max)` for MySQL/MariaDB `AUTO_INCREMENT` integer column types.
pub fn integer_bounds(column_type: &str) -> Option<(&'static str, &'static str)> {
    let ty = column_type.to_ascii_lowercase();
    let base = ty.split(['(', ' ']).next()?;
    let base = if base == "integer" { "int" } else { base };
    let (_, signed, unsigned) = INTEGERS.iter().find(|(name, ..)| *name == base)?;
    Some(if ty.contains("unsigned") { *unsigned } else { *signed })
}

/// Which part of its numbers a column has used, for the order of a list. The server has no number for another type.
pub(crate) fn used_part(next_value: &str, column_type: &str) -> String {
    let largest: String = INTEGERS
        .iter()
        .map(|(name, (_, signed), (_, unsigned))| {
            format!(
                " WHEN {column_type} LIKE '{name}%unsigned%' THEN {unsigned}E0 WHEN {column_type} LIKE '{name}%' THEN {signed}E0"
            )
        })
        .collect();
    format!("{next_value}/CASE{largest} END")
}

/// Projects a MySQL/MariaDB `AUTO_INCREMENT` observation into a `SequenceCapacity`.
pub fn capacity(
    name: String,
    table: Option<String>,
    column_type: &str,
    current: String,
    increment: String,
) -> Option<SequenceCapacity> {
    let (minimum, maximum) = integer_bounds(column_type)?;
    Some(SequenceCapacity {
        name,
        table,
        current,
        increment,
        minimum: minimum.into(),
        maximum: maximum.into(),
        cycles: false,
        allocated: true,
    })
}

/// A column has nearly no numbers left for new rows.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct LastNumbers {
    pub column: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub remaining_steps: Option<NonZeroU16>,
}

impl DeclaredCase for LastNumbers {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Database,
        // On MariaDB the list comes in parts, by the names of the tables. It ends early only if there are too many of them for
        // one read, and then it says how many it has.
        opened_by: &[Opener::Read(
            "mysql.sequences",
            First::Sorted("t.AUTO_INCREMENT/CASE WHEN c.COLUMN_TYPE LIKE 'tinyint%unsigned%' THEN 255E0"),
        )],
        asks: Asks::OwnReport,
        limit: IncidentLimit::Decided("the last tenth of the numbers"),
        // The column is what has to change.
        responsible: Responsibility::ItsSubject,
        names: &[],
        over: IncidentRecovery::Listed(AfterRestart::GoesOn),
        shown_by: |case| {
            let are_the_last = valid_key(&case.column) && LowSequenceHeadroom::accepts_steps(case.remaining_steps);
            are_the_last.then(Extent::default)
        },
        words: CaseWords {
            title: Self::title,
            next_step: |_| message!("incident.native.sequence.next"),
            verify: |_| message!("incident.native.sequence.verify"),
        },
    };
}

impl IncidentCase for LastNumbers {
    type Incident = MysqlDiagnosticIncident;

    fn family(&self) -> MysqlIncidentFamily {
        MysqlIncidentFamily::Allocators
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(ALLOCATOR_SOURCE)
    }

    /// It doesn't say enough to name its row.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    /// What a column has left changes with each row that is inserted.
    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![&self.column])
    }
}

impl LastNumbers {
    fn title(&self) -> Message {
        let name = self.column.as_str();
        match self.remaining_steps {
            None => message!("incident.native.auto.boundary", name = name),
            Some(steps) => message!(
                "incident.native.auto.near_boundary",
                name = name,
                n = steps.get(),
                count = MessageValue::Digits(steps.to_string())
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::resources::LowSequenceHeadroom;
    use culprit_protocol::diagnostic_revision::NativeIncident;

    #[test]
    fn allocation_uses_the_declared_integer_range_and_measured_increment() {
        let next = |column_type, current: &str, step: &str| {
            capacity("invoice.id".into(), None, column_type, current.into(), step.into())
                .and_then(|sequence| sequence.low_headroom())
        };
        assert!(matches!(next("tinyint", "127", "1"), Some(LowSequenceHeadroom::FewSteps(0))));
        assert!(matches!(next("bigint unsigned", "18446744073709551612", "3"), Some(LowSequenceHeadroom::FewSteps(1))));
        assert!(next("bigint unsigned", "18446744073709551615", "0").is_none());
        assert!(next("varchar(20)", "127", "1").is_none());
    }

    /// Until somebody inserts a row after a start of the server, MySQL says the last number that a table used. After that it
    /// says the next one. The full column belongs to the incident either way.
    #[test]
    fn a_column_is_as_full_after_a_restart_as_before_it() {
        let left = |said: &str| {
            let column = capacity("invoice.id".into(), None, "tinyint unsigned", said.into(), "1".into()).unwrap();
            match column.low_headroom() {
                Some(LowSequenceHeadroom::FewSteps(steps)) => Some(steps),
                _ => None,
            }
        };
        assert_eq!((left("253"), left("254"), left("255")), (Some(2), Some(1), Some(0)));
        assert_eq!((left("229"), left("230")), (None, Some(25)), "the last tenth begins with the next number 230");
    }

    /// The first type that fits has to be the right one.
    #[test]
    fn the_server_divides_by_the_largest_number_of_the_same_type() {
        let sql = used_part("next", "kind");
        let cases: Vec<_> = sql.trim_start_matches("next/CASE WHEN ").split(" WHEN ").collect();
        for ty in ["tinyint", "smallint(6)", "mediumint", "int", "int(11)", "bigint(20)"] {
            for column in [ty.to_owned(), format!("{ty} unsigned"), format!("{ty} unsigned zerofill")] {
                let fits = |case: &&&str| {
                    let mut parts = case.split('\'').nth(1).unwrap().split('%');
                    let mut rest = column.strip_prefix(parts.next().unwrap());
                    parts.for_each(|part| {
                        rest = rest.and_then(|rest| rest.find(part).map(|at| &rest[at + part.len()..]))
                    });
                    rest.is_some()
                };
                let first = cases.iter().find(fits).unwrap();
                let largest = integer_bounds(&column).unwrap().1;
                assert!(
                    first.ends_with(&format!("THEN {largest}E0")) || first.ends_with(&format!("THEN {largest}E0 END")),
                    "{column}: {first}"
                );
            }
        }
    }

    #[test]
    fn the_last_numbers_need_a_column_and_few_steps() {
        let is_valid = |column: &str, steps| {
            let case = LastNumbers { column: column.into(), remaining_steps: NonZeroU16::new(steps) };
            MysqlDiagnosticIncident::AutoIncrementBoundary(case).is_valid()
        };
        assert!(is_valid("orders.id", 0), "none is left");
        assert!(is_valid("orders.id", LowSequenceHeadroom::FEW_STEPS_LIMIT));
        assert!(!is_valid("orders.id", LowSequenceHeadroom::FEW_STEPS_LIMIT + 1));
        assert!(!is_valid("", 1), "no column");
    }
}
