//! Decode the aliases declared by a wire query, before projecting them into the report.

use culprit_model::{Error, Result};
use culprit_protocol::CollectionStop;
use culprit_yugabyte_knowledge::family::session::NativeRow;

pub struct Columns<'a>(pub &'a dyn NativeRow);

pub fn invalid() -> Error {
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
