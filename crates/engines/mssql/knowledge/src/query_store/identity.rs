//! Query Store native incarnation and logical namespace policy, independent of counter lifetimes.
use culprit_model::{
    Counter, NativePlanIdentity, NativeQueryIdentity, Result, locate_error, plan::digest, time::canonical_time,
};
use culprit_protocol::{
    CollectionStop, CollectionTarget, DiagnosticInputIneligibility, QueryIdGeneration, QueryIdOwner, SourcePartition,
};

use crate::{
    dataset::is_about_the_database,
    local_source::Context,
    row::{NativeRow, integer, text},
};
use culprit_protocol::query_definitions::{DefinitionSource, StatementReferencesExt};

/// Query Store binds signed 64-bit native identifiers. Signs, separators and
/// whitespace are not numeric input at this boundary.
pub fn definition_id(value: &str) -> Result<i64> {
    const MAX_ID_DIGITS: usize = 19;
    let invalid = || culprit_model::Error::invalid(culprit_model::t!("provider.mssql.query_store_ids"));
    if value.is_empty() || value.len() > MAX_ID_DIGITS || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    value.parse().map_err(|_| invalid())
}

/// A query reference can be incomplete. A contradictory plan reference is always invalid.
pub fn runtime_query_identity(
    source: &impl DefinitionSource,
    key: &culprit_model::runtime_measurement::NativeMeasurementKey,
) -> Result<Option<NativeQueryIdentity>> {
    if let Some(plan) = &key.references.plan
        && key.native.qualifiers.get("plan_id").is_some_and(|actual| actual != &plan.native.id)
    {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    key.references.bind_plan_definition(source, None)?;
    Ok(key.references.query_identity().filter(query_store_query_identity_is_complete))
}

pub fn query_identity(row: &NativeRow) -> Result<NativeQueryIdentity> {
    prefixed_query_identity(row, "")
}

pub fn prefixed_query_identity(row: &NativeRow, prefix: &str) -> Result<NativeQueryIdentity> {
    let field = |name: &str| format!("{prefix}{name}");
    Ok(NativeQueryIdentity {
        query_id: integer(row, &field("query_id"))?.to_string(),
        qualifiers: [
            ("context_settings_id".into(), integer(row, &field("context_settings_id"))?.to_string()),
            ("object_id".into(), integer(row, &field("object_id"))?.to_string()),
            ("query_hash".into(), text(row, &field("query_hash"))?),
            ("initial_compile_at".into(), canonical_time(&text(row, &field("query_initial_compile_at"))?)?),
        ]
        .into(),
    })
}

pub fn plan_identity(row: &NativeRow) -> Result<Option<NativePlanIdentity>> {
    if [
        "definition_plan_id",
        "query_id",
        "context_settings_id",
        "object_id",
        "query_hash",
        "plan_hash",
        "query_initial_compile_at",
        "plan_initial_compile_at",
    ]
    .into_iter()
    .any(|name| row.str(name).is_none())
    {
        return Ok(None);
    }
    plan_identity_for_query(row, "", query_identity(row)?)
}

pub fn plan_identity_for_query(
    row: &NativeRow,
    prefix: &str,
    query: NativeQueryIdentity,
) -> Result<Option<NativePlanIdentity>> {
    let field = |name: &str| format!("{prefix}{name}");
    if ["definition_plan_id", "plan_hash", "plan_initial_compile_at"]
        .into_iter()
        .any(|name| row.str(&field(name)).is_none())
    {
        return Ok(None);
    }
    Ok(Some(NativePlanIdentity {
        plan_id: integer(row, &field("definition_plan_id"))?.to_string(),
        query,
        qualifiers: [
            ("plan_hash".into(), text(row, &field("plan_hash"))?),
            ("initial_compile_at".into(), canonical_time(&text(row, &field("plan_initial_compile_at"))?)?),
        ]
        .into(),
    }))
}

/// Query Store and its IDs stay through a restart, a rename, and a detach and attach. A restore over the database begins
/// another recovery fork, and a copy or a new database gets a GUID of its own. Azure SQL Database has neither, and there
/// the target has its own ID. A copied file keeps both, so they never stand without the server and the name.
pub fn query_id_generation(context: &Context) -> Result<QueryIdGeneration> {
    if context.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
        return Ok(QueryIdGeneration::InTarget);
    }
    // Every login that can open the database sees them, so there's no right to name if they're missing.
    let (Some(database), Some(fork)) = (&context.database_guid, &context.recovery_fork_guid) else {
        return Ok(QueryIdGeneration::Unknown { refusal: None });
    };
    let id = serde_json::to_vec(&("query-store-of-a-database-v1", database, fork))
        .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
    Ok(QueryIdGeneration::Known { id: digest(&id) })
}

/// What the target alone says about its query IDs, for a read that doesn't ask for the state of the database.
pub fn query_ids_of_target(target: &CollectionTarget) -> QueryIdGeneration {
    match target.database().is_some_and(|database| database.incarnation.is_some()) {
        true => QueryIdGeneration::InTarget,
        false => QueryIdGeneration::Unknown { refusal: None },
    }
}

/// Whose Query Store it is. `None` when the name of the database is all that is known.
pub fn query_store_owner(
    target: &CollectionTarget,
    partition: &SourcePartition,
    query_ids: &QueryIdGeneration,
) -> Option<QueryIdOwner> {
    is_about_the_database(target, partition).then(|| query_ids.owner(target)).flatten()
}

/// Query Store's logical namespace needs no invented acquisition context from a runtime interval.
pub fn query_store_database_namespace(target: &CollectionTarget, partition: &SourcePartition) -> Option<String> {
    query_store_owner(target, partition, &QueryIdGeneration::InTarget).map(|owner| owner.database)
}

/// A complete source-owned incarnation is required; a query number or hash alone is never a statement link.
pub fn query_store_query_identity_is_complete(identity: &NativeQueryIdentity) -> bool {
    identity.is_valid()
        && Counter::from_native_decimal(&identity.query_id).is_some()
        && identity
            .qualifiers
            .get("context_settings_id")
            .is_some_and(|value| Counter::from_native_decimal(value).is_some())
        && identity.qualifiers.get("object_id").is_some_and(|value| value.parse::<i64>().is_ok())
        && identity
            .qualifiers
            .get("query_hash")
            .is_some_and(|value| value.len() == 16 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        && identity
            .qualifiers
            .get("initial_compile_at")
            .is_some_and(|value| value.len() <= 64 && canonical_time(value).is_ok())
}

pub fn same_query_incarnation(expected: &NativeQueryIdentity, candidate: &NativeQueryIdentity) -> bool {
    query_store_query_incarnation_key(expected)
        .is_ok_and(|key| query_store_query_incarnation_key(candidate).is_ok_and(|actual| key == actual))
}

/// Canonical comparison of the complete native query incarnation; this supplies no source authentication.
pub fn query_store_query_incarnation_key(identity: &NativeQueryIdentity) -> Result<String> {
    if !query_store_query_identity_is_complete(identity) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut canonical = identity.clone();
    let initial = canonical_time(
        canonical
            .qualifiers
            .get("initial_compile_at")
            .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?,
    )?;
    canonical.qualifiers.insert("initial_compile_at".into(), initial);
    serde_json::to_vec(&canonical)
        .map(|bytes| digest(&bytes))
        .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))
}

/// The historical namespace survives retention. Only the original header can
/// additionally attest which connected member served that historical range.
pub fn qualify_query_history_namespace(
    source: &str,
    target: &CollectionTarget,
    partition: &SourcePartition,
    query_ids: &QueryIdGeneration,
) -> std::result::Result<(), DiagnosticInputIneligibility> {
    if source != crate::read_sources::query_store::QUERY_STORE.id || target.engine() != crate::ID {
        return Err(DiagnosticInputIneligibility::UnsupportedSource);
    }
    query_store_owner(target, partition, query_ids)
        .map(|_| ())
        .ok_or(DiagnosticInputIneligibility::HistoricalNamespaceUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_history_belongs_to_one_known_database() {
        let (owner, _) = crate::authority::fixture::local();
        let CollectionTarget::Database(mut database) = owner.target else { panic!("native database fixture") };
        database.incarnation = Some("native-db".into());
        let known = CollectionTarget::Database(database.clone());
        let source = crate::read_sources::query_store::QUERY_STORE.id;
        let of = |source, target, query_ids| {
            qualify_query_history_namespace(source, target, &SourcePartition::Target, &query_ids)
        };
        let qualify = |source, target| of(source, target, QueryIdGeneration::InTarget);
        assert_eq!(qualify(source, &known), Ok(()));
        assert_eq!(qualify("other", &known), Err(DiagnosticInputIneligibility::UnsupportedSource));
        database.incarnation = None;
        let unnamed = CollectionTarget::Database(database);
        assert_eq!(qualify(source, &unnamed), Err(DiagnosticInputIneligibility::HistoricalNamespaceUnavailable));
        assert_eq!(of(source, &unnamed, QueryIdGeneration::Known { id: "since the restore".into() }), Ok(()));
        let unknown = QueryIdGeneration::Unknown { refusal: None };
        assert_eq!(of(source, &unnamed, unknown), Err(DiagnosticInputIneligibility::HistoricalNamespaceUnavailable));
    }
}
