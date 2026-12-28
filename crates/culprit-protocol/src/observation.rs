//! Source and sample coordinates carried into a declared read from a recorded observation.
use std::{borrow::Borrow, fmt, ops::Deref};

use culprit_model::{
    MeasurementScope, NativeIdentity, ObservationWindow, Result, SourceId, SourceOutcome, UtcInstant,
    native_counters::NativeCounterSet,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{Sample, invalid_page, valid_key};

/// Recorded spelling before admission. Only a declared read requires a validated source identifier.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(transparent)]
#[ts(rename = "SourceId")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ObservedSourceId(pub String);

impl ObservedSourceId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl Deref for ObservedSourceId {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for ObservedSourceId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for ObservedSourceId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ObservedSourceId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<&String> for ObservedSourceId {
    fn from(value: &String) -> Self {
        Self(value.clone())
    }
}

impl From<String> for ObservedSourceId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<ObservedSourceId> for String {
    fn from(value: ObservedSourceId) -> Self {
        value.0
    }
}

impl PartialEq<&str> for ObservedSourceId {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<str> for ObservedSourceId {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<String> for ObservedSourceId {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

impl PartialEq<&String> for ObservedSourceId {
    fn eq(&self, other: &&String) -> bool {
        self.0 == **other
    }
}

impl PartialEq<ObservedSourceId> for String {
    fn eq(&self, other: &ObservedSourceId) -> bool {
        *self == other.0
    }
}

impl PartialEq<ObservedSourceId> for &str {
    fn eq(&self, other: &ObservedSourceId) -> bool {
        *self == other.0
    }
}

impl fmt::Display for ObservedSourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A native payload determines the measurement scope, row identity and admissible sources together.
/// Snapshot-only owners do not implement this interface.
pub trait SamplePayload {
    fn sample_scope(&self) -> culprit_model::MeasurementScope;
    fn valid_sample_from(&self, source: &str) -> bool;
    fn matches_sample_key(&self, key: &str) -> bool;
    /// Whether the read chose the key, so that the row's content can't confirm it. Sharing then looks for secrets in it.
    fn is_named_by_its_read(&self) -> bool;
}

/// Coordinates borrowed from the original envelope. Native facts stay in the concrete row.
#[derive(Clone, Copy)]
pub struct ObservedSample<'a> {
    pub source: &'a ObservedSourceId,
    pub key: &'a str,
    pub scope: MeasurementScope,
    pub coverage: Option<&'a SourceOutcome>,
    pub identity: Option<&'a NativeIdentity>,
    pub window: Option<&'a ObservationWindow>,
}

impl<'a> ObservedSample<'a> {
    pub fn plain(source: &'a ObservedSourceId, key: &'a str, scope: MeasurementScope) -> Self {
        Self { source, key, scope, identity: None, window: None, coverage: None }
    }

    /// Counts and coverage use the source recorded on the sample, independent of the row key.
    pub(crate) fn is_from(&self, source: &str) -> bool {
        self.source == source
    }

    /// The typed point already owns its native identity and clock. No second acquisition
    /// context can be silently discarded when reopening it.
    pub fn is_plain(&self) -> bool {
        self.identity.is_none() && self.window.is_none() && self.coverage.is_none()
    }

    pub fn is_plain_at(&self, scope: MeasurementScope) -> bool {
        self.scope == scope && self.is_plain() && self.is_valid()
    }

    /// Whether these are its counters, and nothing but their own key and scope names them.
    pub fn is_plain_counters(&self, counters: &NativeCounterSet) -> bool {
        self.is_plain_at(counters.scope) && counters.key().is_ok_and(|key| key == self.key)
    }

    pub fn is_valid(&self) -> bool {
        valid_key(self.source)
            && valid_key(self.key)
            && self.identity.is_none_or(NativeIdentity::is_valid)
            && self.window.is_none_or(|window| window.bounds().is_some())
    }

    /// The enclosing label can never widen or narrow the native measurement.
    pub fn matches_payload(&self, payload: &dyn SamplePayload) -> bool {
        self.is_valid()
            && self.scope == payload.sample_scope()
            && payload.valid_sample_from(self.source)
            && payload.matches_sample_key(self.key)
    }

    /// The read owner supplies the acquisition clock and interpreted row. Binding preserves the original
    /// source and key without treating a retained name as an already admitted identifier.
    pub fn bind<Row>(&self, observed_at: UtcInstant, row: Row) -> Result<Sample<Row>> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(Sample { source: SourceId::parse(self.source.as_str())?, key: self.key.to_owned(), observed_at, row })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_binding_retains_exact_coordinates_and_admits_the_recorded_name() {
        let wire = r#""Custom stats / primary""#;
        let source: ObservedSourceId = serde_json::from_str(wire).unwrap();
        assert_eq!(serde_json::to_string(&source).unwrap(), wire);
        let sample = ObservedSample::plain(&source, "row/01", MeasurementScope::Database);
        let observed_at = UtcInstant::parse("2025-03-04T10:11:12.123456789Z").unwrap();
        let row = sample.bind(observed_at.clone(), 42_u32).unwrap();
        assert_eq!(row.source.as_str(), source.as_str());
        assert_eq!(row.key, sample.key);
        assert_eq!(row.observed_at, observed_at);
        assert_eq!(row.row, 42);

        let invalid = ObservedSourceId::new("   ");
        assert!(ObservedSample { source: &invalid, ..sample }.bind(observed_at.clone(), 42).is_err());
        assert!(ObservedSample { key: "", ..sample }.bind(observed_at.clone(), 42).is_err());
        let identity = NativeIdentity::new("");
        assert!(ObservedSample { identity: Some(&identity), ..sample }.bind(observed_at.clone(), 42).is_err());
        let window = ObservationWindow {
            observed_from: observed_at.clone(),
            observed_until: UtcInstant::parse("2025-03-04T10:11:12Z").unwrap(),
        };
        assert!(ObservedSample { window: Some(&window), ..sample }.bind(observed_at, 42).is_err());
    }
}
