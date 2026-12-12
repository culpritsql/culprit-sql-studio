//! Native reference keys in analytical projections. Capture authority remains with the authenticated source.
use culprit_model::{
    NativeIdentity, Result,
    error_detail::{CollectionStop, DeliveryProblem},
    locate_error,
    plan::digest,
};
use serde::Serialize;
use serde_json::{Value, json};

pub const DATABASE_PERFORMANCE_COUNTER_PROFILE: &str = "sqlserver-database-performance-counters-v1";

pub fn uses_database_performance_identity(profile: Option<&str>) -> bool {
    profile == Some(DATABASE_PERFORMANCE_COUNTER_PROFILE)
}

/// A generic counter projection requests an original database proof only for the selected profile.
pub fn restore_database_counter<'a>(
    details: &mut Value,
    original: impl FnOnce() -> Result<crate::resources::performance::DatabaseCounterRead<'a>>,
) -> Result<()> {
    let profile = details
        .get("properties")
        .and_then(|values| values.get(crate::resources::performance::PERFORMANCE_COUNTER_PROFILE_PROPERTY))
        .and_then(Value::as_str);
    if !uses_database_performance_identity(profile) {
        return Ok(());
    }
    let invalid = || DeliveryProblem::Integrity.error();
    let read = original().map_err(|_| locate_error!(invalid()))?;
    let identity = details.get_mut("identity").ok_or_else(|| locate_error!(invalid()))?;
    if read.coverage().records != 1
        || *identity != database_reference(read.native(), culprit_model::time::valid_local_time)?
    {
        return Err(locate_error!(invalid()));
    }
    *identity = serde_json::to_value(read.native()).map_err(|_| locate_error!(invalid()))?;
    Ok(())
}

pub fn is_page_wait(fact_kind: &str) -> bool {
    fact_kind == "mssql:page-wait"
}

pub fn partition_reference(partition: &impl Serialize) -> Result<Value> {
    serde_json::to_vec(partition).map(|bytes| json!({"key":digest(&bytes)})).map_err(|_| {
        locate_error!(DeliveryProblem::Integrity.error(), "evidence.page_target_projection.partition_serialize")
    })
}

pub fn database_reference(identity: &NativeIdentity, local_time: impl FnOnce(&str) -> bool) -> Result<Value> {
    if !database_identity_is_valid(identity, local_time) {
        return Err(locate_error!(
            DeliveryProblem::Integrity.error(),
            "evidence.database_counter_projection.native_identity"
        ));
    }
    let bytes = serde_json::to_vec(identity).map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
    Ok(json!({"key":digest(&bytes)}))
}

pub fn database_identity_is_valid(identity: &NativeIdentity, local_time: impl FnOnce(&str) -> bool) -> bool {
    identity.is_valid()
        && identity.id.parse::<u32>().is_ok_and(|id| id > 0 && id <= i32::MAX as u32 && id.to_string() == identity.id)
        && identity.qualifiers.get("kind").map(String::as_str) == Some("sql-server-local-database-recovery-epoch")
        && identity.qualifiers.get("database_created_without_offset").is_some_and(|at| at.len() <= 27 && local_time(at))
        && [
            "database_created_without_offset",
            "database_file_guid",
            "database_guid",
            "recovery_fork_guid",
            "instance_epoch",
        ]
        .iter()
        .all(|name| identity.qualifiers.contains_key(*name))
}
