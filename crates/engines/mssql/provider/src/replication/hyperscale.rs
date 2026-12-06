//! Explicit selected Hyperscale topology through the replication reader. No ordinary-scan acquisition.
use super::{native, selection::Part, *};
use crate::{local_source::Context, read::optional_boolean};
use culprit_core::{Error, ErrorCode, telemetry::*};

pub(crate) const MAX_TOPOLOGY_ROWS: usize = 64;
const NATIVE_COLUMNS: i64 = 8;
#[cfg(test)]
pub(crate) async fn read(
    reader: &mut impl NativeRead,
    owner: &Context,
    limit: usize,
) -> Result<(Part, Option<super::authority::Witness>)> {
    let scope = super::authority::scope(owner).ok();
    let (parts, witness) = super::authority::selected(reader, owner, scope.as_ref(), limit).await?;
    let first = parts.into_iter().next().ok_or_else(invalid_data)?;
    Ok((first, witness))
}
pub(crate) async fn read_with_authority(
    reader: &mut impl NativeRead,
    owner: &Context,
    layout: &super::authority::Layout,
    limit: usize,
) -> Result<(Part, Option<String>)> {
    if limit == 0 {
        return Ok(unavailable(CollectionStop::RowLimit.error()));
    }
    if layout.database_edition != "Hyperscale" {
        return Ok((Part::NotApplicable { selection: Selection::Hyperscale }, None));
    }
    if layout.hyperscale_columns != NATIVE_COLUMNS {
        return Ok(unavailable(Error::new(
            ErrorCode::Unsupported,
            culprit_model::t!("provider.mssql.replication.native_unavailable"),
        )));
    }
    let scope = &layout.scope;
    let limit = limit.min(MAX_TOPOLOGY_ROWS);
    let rows = match native::read(reader, &sql(limit + 1, scope.database_id), limit + 1).await? {
        native::NativeRows::Available(rows) => rows,
        native::NativeRows::Unavailable(error) => return Ok(unavailable(error)),
    };
    if rows.is_empty() {
        return Err(invalid_data());
    }
    let mut facts = Vec::new();
    let mut keys = BTreeSet::new();
    let mut at = None;
    for row in &rows {
        let current = super::authority::batch_frame(row, owner, layout, at.as_deref())?;
        at = Some(current.clone());
        if !crate::read::boolean(row, "topology_present")? {
            if rows.len() != 1
                || [
                    "replica_id",
                    "replica_server_name",
                    "replica_database_name",
                    "is_local",
                    "replica_role",
                    "native_role",
                    "local_database_id",
                    "parent_replica_id",
                ]
                .into_iter()
                .any(|key| !matches!(row.columns().find(|(name, _)| *name == key), Some((_, crate::value::Val::Null))))
            {
                return Err(invalid_data());
            }
            continue;
        }
        let point = MssqlHyperscaleReplica {
            selected_database_id: scope.database_id,
            observer_replica_id: scope.replica_id.clone(),
            database_writable: owner.activity.writable.ok_or_else(invalid_data)?,
            observed_at: current,
            replica_id: crate::replica::id(row, "replica_id")?.ok_or_else(invalid_data)?,
            replica_server_name: optional_text(row, "replica_server_name")?,
            replica_database_name: optional_text(row, "replica_database_name")?,
            is_local: optional_boolean(row, "is_local")?,
            replica_role: native_code(row, "replica_role")?,
            native_role: optional_text(row, "native_role")?,
            local_database_id: optional_integer(row, "local_database_id")?
                .map(|value| u32::try_from(value).map_err(|_| invalid_data()))
                .transpose()?,
            parent_replica_id: crate::replica::id(row, "parent_replica_id")?,
        };
        let fact = ReplicationFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::HyperscaleReplica(Box::new(point)),
        ));
        if !fact.is_valid() || !keys.insert(fact.key()) {
            return Err(invalid_data());
        }
        facts.push(fact);
    }
    let limited = facts.len() > limit;
    facts.truncate(limit);
    let part = Part::Observed { selection: Selection::Hyperscale, facts, complete: false, limited };
    Ok((part, at))
}
fn unavailable(error: Error) -> (Part, Option<String>) {
    (Part::Unavailable { selection: Selection::Hyperscale, error }, None)
}
use culprit_mssql_knowledge::replication::hyperscale_sql as sql;

#[cfg(test)]
pub(crate) mod tests;
