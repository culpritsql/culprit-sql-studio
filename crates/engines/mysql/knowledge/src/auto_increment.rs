//! Integer allocation capacity shared by scan, retained catalog and incident interpretation.

use culprit_model::resources::SequenceCapacity;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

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

pub fn title(name: &str, remaining_steps: Option<std::num::NonZeroU16>) -> Message {
    match remaining_steps {
        None => message!("incident.native.auto.boundary", name = name),
        Some(steps) => message!(
            "incident.native.auto.near_boundary",
            name = name,
            n = steps.get(),
            count = MessageValue::Digits(steps.to_string())
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::resources::LowSequenceHeadroom;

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
}
