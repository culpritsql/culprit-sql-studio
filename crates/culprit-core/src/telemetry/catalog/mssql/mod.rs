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

pub(super) fn engine_definition_key(fact: &crate::facts::EngineFact) -> Result<String> {
    match fact {
        crate::facts::EngineFact::Mssql(mssql) => match mssql {
            crate::facts::MssqlFact::MssqlForeignKey(key) => key.identity.key(),
            crate::facts::MssqlFact::MssqlColumn(column) => column.key(),
            crate::facts::MssqlFact::MssqlCheckConstraint(constraint) => constraint.identity.key(),
            crate::facts::MssqlFact::MssqlObject(object) => object.identity.key(),
            crate::facts::MssqlFact::MssqlDmlTrigger(trigger) => trigger.identity.key(),
            crate::facts::MssqlFact::MssqlPartitionBoundary(boundary) => boundary.key(),
            crate::facts::MssqlFact::MssqlCachedDefinition(definition) => definition.context.identity.key(),
            crate::facts::MssqlFact::MssqlRetainedPlan(definition) => definition.context.identity.key(),
            _ => Err(CollectionStop::InvalidPage.error()),
        },
        _ => Err(CollectionStop::InvalidPage.error()),
    }
}

pub(super) fn engine_definition_is_valid(fact: &crate::facts::EngineFact) -> bool {
    match fact {
        crate::facts::EngineFact::Mssql(mssql) => match mssql {
            crate::facts::MssqlFact::MssqlForeignKey(key) => key.is_valid(),
            crate::facts::MssqlFact::MssqlColumn(column) => column.is_valid(),
            crate::facts::MssqlFact::MssqlCheckConstraint(constraint) => constraint.is_valid(),
            crate::facts::MssqlFact::MssqlObject(object) => object.is_valid(),
            crate::facts::MssqlFact::MssqlDmlTrigger(trigger) => trigger.identity.is_valid() && trigger.is_valid(),
            crate::facts::MssqlFact::MssqlPartitionBoundary(boundary) => boundary.is_valid(),
            crate::facts::MssqlFact::MssqlCachedDefinition(definition) => definition.is_valid(),
            crate::facts::MssqlFact::MssqlRetainedPlan(definition) => definition.is_valid(),
            _ => false,
        },
        _ => false,
    }
}

pub(super) fn redact_engine_definition(fact: &mut crate::facts::EngineFact, engine: crate::Engine) {
    if let crate::facts::EngineFact::Mssql(mssql) = fact {
        match mssql {
            crate::facts::MssqlFact::MssqlCheckConstraint(constraint) => constraint.definition.redact(engine),
            crate::facts::MssqlFact::MssqlCachedDefinition(definition) => definition.redact(engine),
            crate::facts::MssqlFact::MssqlRetainedPlan(definition) => definition.redact(engine),
            crate::facts::MssqlFact::MssqlPartitionBoundary(boundary) => {
                if let Some(value) = &mut boundary.display_value {
                    value.redact_partition_bound(engine);
                }
            }
            crate::facts::MssqlFact::MssqlColumn(column) => {
                for expression in [&mut column.default, &mut column.computed].into_iter().flatten() {
                    expression.redact(engine);
                }
            }
            _ => {}
        }
    }
}
