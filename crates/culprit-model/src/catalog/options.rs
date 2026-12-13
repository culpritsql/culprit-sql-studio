//! Wire spelling and borrowed interpretation of table storage options for portable and native rows.
use std::fmt::Display;

const TRIGGER: &str = "trigger=";
const PARTITION_BOUND: &str = "partition_bound=";

pub fn trigger(name: &str, events: &str) -> String {
    trigger_definition(format_args!("{name}:{events}"))
}

/// Some catalogs already return the event suffix as part of the original definition.
pub fn trigger_definition(definition: impl Display) -> String {
    format!("{TRIGGER}{definition}")
}

pub fn partition_bound(expression: impl Display) -> String {
    format!("{PARTITION_BOUND}{expression}")
}

/// Rewrite only the recorded expression, preserving the position and spelling of every other option.
pub fn rewrite_partition_bounds(options: &mut [String], mut rewrite: impl FnMut(&str) -> String) {
    for option in options {
        if let Some(expression) = option.strip_prefix(PARTITION_BOUND) {
            *option = partition_bound(rewrite(expression));
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct TableOptions<'a>(&'a [String]);

/// A setting with its original spelling retained for evidence.
pub struct StorageParameter<'a> {
    pub name: &'a str,
    pub value: &'a str,
    pub raw: &'a str,
}

impl<'a> TableOptions<'a> {
    pub fn new(options: &'a [String]) -> Self {
        Self(options)
    }

    pub fn parameters(self) -> impl Iterator<Item = StorageParameter<'a>> {
        self.0.iter().filter_map(|raw| {
            let (name, value) = raw.split_once('=')?;
            Some(StorageParameter { name: name.trim(), value: value.trim(), raw })
        })
    }

    /// The first numeric value of a named setting, ignoring malformed entries.
    pub fn number(self, name: &str) -> Option<f64> {
        self.parameters()
            .filter(|option| option.name.eq_ignore_ascii_case(name))
            .find_map(|option| option.value.parse().ok())
    }

    /// A trigger name can contain colons. Only its last separator introduces the recorded events.
    pub fn triggers(self) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.0.iter().filter_map(|raw| raw.strip_prefix(TRIGGER)?.rsplit_once(':'))
    }

    /// Bound expressions retain the source's spacing and literals.
    pub fn partition_bounds(self) -> impl Iterator<Item = &'a str> {
        self.0.iter().filter_map(|raw| raw.strip_prefix(PARTITION_BOUND))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_options_skip_malformed_values_and_retain_original_evidence() {
        let options = ["missing separator", "fillfactor=no", " FILLFACTOR = 75 ", "fillfactor=80", "expression=a=b"]
            .map(String::from);
        let parsed = TableOptions::new(&options);
        assert_eq!(parsed.number("fillfactor"), Some(75.0));
        assert_eq!(parsed.number("other"), None);
        let setting = parsed.parameters().nth(1).unwrap();
        assert_eq!(setting.raw, " FILLFACTOR = 75 ");
        assert_eq!(setting.name, "FILLFACTOR");
        assert_eq!(setting.value, "75");
        assert_eq!(parsed.parameters().last().unwrap().value, "a=b");
    }

    #[test]
    fn native_options_round_trip_and_only_partition_expressions_are_rewritten() {
        let mut options = [
            trigger("tenant:audit", "IDU"),
            partition_bound("FOR VALUES IN ('original')"),
            "fillfactor=75".into(),
            trigger_definition("native:"),
            partition_bound(format_args!("VALUES LESS THAN ({}):p{}", 99, 2)),
        ];
        let before = TableOptions::new(&options);
        assert_eq!(before.triggers().collect::<Vec<_>>(), [("tenant:audit", "IDU"), ("native", "")]);
        assert_eq!(
            before.partition_bounds().collect::<Vec<_>>(),
            ["FOR VALUES IN ('original')", "VALUES LESS THAN (99):p2"]
        );
        rewrite_partition_bounds(&mut options, |expression| expression.replace("original", "?").replace("99", "?"));
        assert_eq!(
            options,
            [
                "trigger=tenant:audit:IDU",
                "partition_bound=FOR VALUES IN ('?')",
                "fillfactor=75",
                "trigger=native:",
                "partition_bound=VALUES LESS THAN (?):p2",
            ]
        );
    }

    #[test]
    fn recorded_triggers_and_partition_bounds_have_exact_prefixes() {
        let options = [
            "trigger=tenant:audit:IDU",
            "trigger=unknown:",
            "trigger=malformed",
            "TRIGGER=other:I",
            "partition_bound= x = 1 ",
            "partition_bound=DEFAULT",
            " partition_bound=other",
        ]
        .map(String::from);
        let parsed = TableOptions::new(&options);
        assert_eq!(parsed.triggers().collect::<Vec<_>>(), [("tenant:audit", "IDU"), ("unknown", "")]);
        assert_eq!(parsed.partition_bounds().collect::<Vec<_>>(), [" x = 1 ", "DEFAULT"]);
    }
}
