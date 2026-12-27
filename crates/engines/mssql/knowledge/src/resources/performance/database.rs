use super::*;
use crate::facts::snapshot::{FactIn, OwnSource};
use culprit_model::{
    MeasurementScope, NativeIdentity, ObservationBounds, ResetMarker, SharedResourceKind, SourceState,
};
use culprit_protocol::{NativeReadContext, SourcePartition, own_rows::HostRow, saved_report::OwnRead};
use std::collections::BTreeSet;

pub use crate::publication_references::DATABASE_PERFORMANCE_COUNTER_PROFILE;
pub const DATABASE_PERFORMANCE_NAME_PROPERTY: &str = "native_database_name";
/// Conservative admission below the published nchar(128) counter-instance capacity, not a truncation algorithm.
pub const DATABASE_PERFORMANCE_NAME_UNITS: usize = 128;

pub fn database_performance_name_is_admissible(name: &str) -> bool {
    !name.is_empty()
        && name.encode_utf16().count() < DATABASE_PERFORMANCE_NAME_UNITS
        && name.trim() == name
        && !name.eq_ignore_ascii_case("_Total")
}
pub fn database_performance_candidate(sample: &NativeCounterSet) -> bool {
    crate::publication_references::uses_database_performance_identity(
        sample.properties.get(PERFORMANCE_COUNTER_PROFILE_PROPERTY).map(String::as_str),
    )
}

pub fn validate_database_performance_identity(identity: &NativeIdentity) -> bool {
    crate::publication_references::database_identity_is_valid(identity, culprit_model::time::valid_local_time)
}

/// A selected database point retains both the recovery identity and the independent source outcome.
/// A valid unavailable point can describe the original read, but cannot supply a counter sample.
pub struct DatabaseCounterRead<'a> {
    context: NativeReadContext,
    native: &'a NativeIdentity,
    coverage: &'a StateSourceCoverage,
}

impl<'a> DatabaseCounterRead<'a> {
    pub fn population(sources: &'a [StateSourceCoverage]) -> Option<&'a StateSourceCoverage> {
        let [coverage] = sources else { return None };
        (PROFILE.source_is_valid(coverage) && coverage.records <= 1 && coverage.state != SourceState::Empty)
            .then_some(coverage)
    }

    pub fn bind(
        context: NativeReadContext,
        native: &'a NativeIdentity,
        sources: &'a [StateSourceCoverage],
    ) -> Result<Self> {
        let coverage = Self::population(sources).ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if context.target.engine() != crate::ID
            || !context.has_qualified_local_owner()
            || context.database_writable != Some(true)
            || !matches!(&context.partition, SourcePartition::InstanceLocal {member: Some(member), epoch: Some(epoch)}
                if member.kind == SharedResourceKind::Instance && native.key().ok().as_ref() == Some(epoch))
            || !validate_database_performance_identity(native)
            || context
                .target
                .database()
                .is_none_or(|database| !database_performance_name_is_admissible(&database.database))
            || PROFILE.database_field_ids.is_empty()
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(Self { context, native, coverage })
    }

    pub fn context(&self) -> &NativeReadContext {
        &self.context
    }

    pub fn into_context(self) -> NativeReadContext {
        self.context
    }

    pub fn native(&self) -> &NativeIdentity {
        self.native
    }

    pub fn coverage(&self) -> &StateSourceCoverage {
        self.coverage
    }

    pub fn accepts(&self, sample: &NativeCounterSet) -> bool {
        self.coverage.records == 1
            && PROFILE.validate(sample).is_ok()
            && sample.identity == *self.native
            && (!self.coverage.complete_scope || sample.counters.len() == PROFILE.database_field_ids.len())
            && self.context.target.database().is_some_and(|database| {
                sample.properties.get(DATABASE_PERFORMANCE_NAME_PROPERTY) == Some(&database.database)
            })
            && PROFILE.observed_at(sample).ok().flatten().is_some_and(|at| {
                ObservationBounds::new(&self.context.observed_from, &self.context.observed_until)
                    .is_some_and(|bounds| bounds.contains(at))
            })
    }
}

pub(super) fn validate_database_performance_sample(
    profile: &PerformanceCounterProfile,
    sample: &NativeCounterSet,
) -> Result<()> {
    if !sample.is_valid()
        || sample.scope != MeasurementScope::Database
        || !database_performance_candidate(sample)
        || !validate_database_performance_identity(&sample.identity)
        || sample.counters.is_empty()
        || sample.counters.len() > profile.database_field_ids.len()
        || !sample.ratios.is_empty()
        || !sample.ratio_gaps.is_empty()
        || sample.properties.get("catalog_name_matches").map(String::as_str) != Some("1")
        || sample.properties.get("catalog_visibility").map(String::as_str) != Some("complete")
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let name = sample
        .properties
        .get(DATABASE_PERFORMANCE_NAME_PROPERTY)
        .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    if !database_performance_name_is_admissible(name)
        || profile.observed_at(sample)?.is_none()
        || profile.native_rows(sample)? != Some(sample.counters.len() as u32)
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let mut keys = BTreeSet::new();
    let mut fields = BTreeSet::new();
    for row in &sample.counters {
        let field = profile
            .field_in_sample(sample, &row.native_object, &row.native_name, row.native_instance.as_deref())
            .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let raw = row.native_type.as_deref().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let code = raw
            .parse::<i32>()
            .ok()
            .filter(|value| value.to_string() == raw)
            .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if !fields.insert(field.id)
            || !keys.insert((&row.native_object, &row.native_name, &row.native_instance))
            || row.reset != ResetMarker::Unknown
            || row.value.integer().is_none_or(|value| i64::try_from(value).is_err())
            || (row.nature, row.unit) != field.meaning(code)
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
    }
    Ok(())
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

/// The counters read that a capture recorded, with the database that it asked.
pub fn recorded_read<Source: OwnSource>(source: &Source) -> Result<DatabaseCounterRead<'_>> {
    let scope: Option<&FactIn<Source::Row>> = source.lend();
    let (Some(scope), Some(snapshot)) = (scope, source.operational_header()) else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    scope.database_counter_read(snapshot, source)
}

/// The same for a capture that the host lends.
pub(super) fn lent_read<'a, Row: HostRow>(read: &OwnRead<'a, FactIn<Row>>) -> Result<DatabaseCounterRead<'a>> {
    let scope = read.scope.ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    scope.bound_database_counters(&read.header(), read.context.clone(), read.declared)
}
