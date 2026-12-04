//! SQL Server native catalog availability, datetime parsing, object definitions, and projections.
use super::*;
use chrono::{Datelike, NaiveDateTime, Timelike};

mod projection;
mod relational_projection;
pub use projection::MssqlIndexPresentation;
pub use relational_projection::MssqlConstraintIssueFields;

/// Availability of a selected native catalog projection, independent of presence, configuration or health.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum MssqlCatalogAvailability {
    Available,
    Unsupported,
    PermissionDenied,
    Unknown,
}

/// SQL Server datetime facts carry no offset and at most native millisecond text precision.
/// The caller keeps their source meaning; parsing supplies no UTC instant or physical owner.
pub(in crate::telemetry) fn mssql_datetime(value: &str) -> Option<NaiveDateTime> {
    if !(19..=23).contains(&value.len()) || !value.is_ascii() {
        return None;
    }
    let time = NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f").ok()?;
    ((1753..=9999).contains(&time.year()) && time.nanosecond() < 1_000_000_000).then_some(time)
}

impl crate::facts::MssqlFact {
    pub(crate) fn definition_key(&self) -> Result<String> {
        match self {
            Self::MssqlForeignKey(key) => key.identity.key(),
            Self::MssqlColumn(column) => column.key(),
            Self::MssqlCheckConstraint(constraint) => constraint.identity.key(),
            Self::MssqlObject(object) => object.identity.key(),
            Self::MssqlDmlTrigger(trigger) => trigger.identity.key(),
            Self::MssqlPartitionBoundary(boundary) => boundary.key(),
            Self::MssqlCachedDefinition(definition) => definition.context.identity.key(),
            Self::MssqlRetainedPlan(definition) => definition.context.identity.key(),
            _ => Err(crate::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
    pub(crate) fn is_valid_definition(&self) -> bool {
        match self {
            Self::MssqlForeignKey(key) => key.is_valid(),
            Self::MssqlColumn(column) => column.is_valid(),
            Self::MssqlCheckConstraint(constraint) => constraint.is_valid(),
            Self::MssqlObject(object) => object.is_valid(),
            Self::MssqlDmlTrigger(trigger) => trigger.identity.is_valid() && trigger.is_valid(),
            Self::MssqlPartitionBoundary(boundary) => boundary.is_valid(),
            Self::MssqlCachedDefinition(definition) => definition.is_valid(),
            Self::MssqlRetainedPlan(definition) => definition.is_valid(),
            _ => false,
        }
    }
    pub(crate) fn redact_definition(&mut self, profile: &crate::Profile) -> Result<()> {
        match self {
            Self::MssqlCheckConstraint(constraint) => constraint.definition.redact(profile.grammar()),
            Self::MssqlCachedDefinition(definition) => definition.redact(profile),
            Self::MssqlRetainedPlan(definition) => definition.redact(profile),
            Self::MssqlPartitionBoundary(boundary) => {
                if let Some(value) = &mut boundary.display_value {
                    value.redact_partition_bound(profile.grammar());
                }
            }
            Self::MssqlColumn(column) => {
                for expression in [&mut column.default, &mut column.computed].into_iter().flatten() {
                    expression.redact(profile.grammar());
                }
            }
            Self::MssqlForeignKey(_) | Self::MssqlObject(_) | Self::MssqlDmlTrigger(_) => {}
            _ => return Err(crate::locate_error!(CollectionStop::InvalidPage.error())),
        }
        Ok(())
    }
}
