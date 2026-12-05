use super::*;
use culprit_model::{MeasurementScope, NativeIdentity, ResetMarker};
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
