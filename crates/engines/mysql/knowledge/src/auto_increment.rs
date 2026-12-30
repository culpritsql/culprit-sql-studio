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
    diagnostic_revision::{AfterRestart, IncidentRecovery},
    recipes::Asks,
};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU16;
use ts_rs::TS;

/// Exact integer bounds `(min, max)` for MySQL/MariaDB `AUTO_INCREMENT` integer column types.
pub fn integer_bounds(column_type: &str) -> Option<(&'static str, &'static str)> {
    let ty = column_type.to_ascii_lowercase();
    let unsigned = ty.contains("unsigned");
    let base = ty.split(['(', ' ']).next()?;
    Some(match (base, unsigned) {
        ("tinyint", false) => ("-128", "127"),
        ("tinyint", true) => ("0", "255"),
        ("smallint", false) => ("-32768", "32767"),
        ("smallint", true) => ("0", "65535"),
        ("mediumint", false) => ("-8388608", "8388607"),
        ("mediumint", true) => ("0", "16777215"),
        ("int" | "integer", false) => ("-2147483648", "2147483647"),
        ("int" | "integer", true) => ("0", "4294967295"),
        ("bigint", false) => ("-9223372036854775808", "9223372036854775807"),
        ("bigint", true) => ("0", "18446744073709551615"),
        _ => return None,
    })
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
    const KINDS: &'static [CaseKind<Self>] = &[CaseKind {
        asks: Asks::OwnReport,
        limit: IncidentLimit::Decided("the last tenth of the numbers"),
        // The column is what has to change.
        responsible: Responsibility::ItsSubject,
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
    }];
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
