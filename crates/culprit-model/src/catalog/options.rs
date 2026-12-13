//! Borrowed interpretation of table storage options on both portable and composed catalog rows.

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
        self.0.iter().filter_map(|raw| raw.strip_prefix("trigger=")?.rsplit_once(':'))
    }

    /// Bound expressions retain the source's spacing and literals.
    pub fn partition_bounds(self) -> impl Iterator<Item = &'a str> {
        self.0.iter().filter_map(|raw| raw.strip_prefix("partition_bound="))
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
