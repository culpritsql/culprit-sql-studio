//! Decode the aliases declared by a wire query, before projecting them into the report.

use culprit_core::{Error, Result, telemetry::CollectionStop};
use culprit_yugabyte_knowledge::family::session::NativeRow;

pub(crate) struct Columns<'a>(pub &'a dyn NativeRow);

pub(crate) fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

impl<'a> Columns<'a> {
    pub fn value(&self, name: &str) -> Result<Option<&'a str>> {
        self.0.value(name).ok_or_else(invalid)
    }

    pub fn text(&self, name: &str) -> Result<&'a str> {
        self.value(name)?.filter(|value| !value.is_empty()).ok_or_else(invalid)
    }

    pub fn parsed<T: std::str::FromStr>(&self, name: &str) -> Result<Option<T>> {
        self.value(name)?.map(|value| value.parse().map_err(|_| invalid())).transpose()
    }

    pub fn required<T: std::str::FromStr>(&self, name: &str) -> Result<T> {
        self.parsed(name)?.ok_or_else(invalid)
    }

    pub fn finite(&self, name: &str) -> Result<Option<f64>> {
        self.parsed::<f64>(name)?.map(|value| value.is_finite().then_some(value).ok_or_else(invalid)).transpose()
    }

    pub fn flag(&self, name: &str) -> Result<bool> {
        match self.text(name)? {
            "t" | "true" => Ok(true),
            "f" | "false" => Ok(false),
            _ => Err(invalid()),
        }
    }

    pub fn array(&self, name: &str) -> Result<Vec<String>> {
        serde_json::from_str(self.text(name)?).map_err(|_| invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_pgwire::rows::Row;

    #[test]
    fn declared_columns_distinguish_missing_null_malformed_and_measured_zero() {
        let row = Row::from_fields([
            ("null".into(), None),
            ("bad".into(), Some("NaN".into())),
            ("zero".into(), Some("0".into())),
            ("empty_array".into(), Some("[]".into())),
        ]);
        let columns = Columns(&row);
        assert!(columns.finite("absent").is_err());
        assert_eq!(columns.finite("null").unwrap(), None);
        assert!(columns.finite("bad").is_err());
        assert_eq!(columns.finite("zero").unwrap(), Some(0.0));
        assert!(columns.array("absent").is_err());
        assert!(columns.array("null").is_err());
        assert!(columns.array("bad").is_err());
        assert!(columns.array("empty_array").unwrap().is_empty());
    }
}
