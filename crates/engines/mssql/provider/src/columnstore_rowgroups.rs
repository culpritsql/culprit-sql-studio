//! One selected native catalog reader. No application table, physical-stats DMV, dictionary or segment scan.
use crate::{
    read::{
        NativeRead, Parameter, ReadError, boolean, integer, invalid_data, optional_boolean, optional_counter, text,
    },
    value::Rec,
};
use culprit_core::{Error, ErrorCode, Result, telemetry::*};
use culprit_model::{Counter, UtcInstant, plan_names::SqlIdent};
use culprit_mssql_knowledge::columnstore_rowgroups::{ColumnstoreRowgroup, ColumnstoreTarget, ColumnstoreTargetProbe};
mod sql;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TargetPoint {
    pub observed_at: String,
    pub index_type: u8,
    pub probe: ColumnstoreTargetProbe,
}

pub(crate) async fn target(reader: &mut impl NativeRead, target: &MssqlColumnstoreTarget) -> Result<TargetPoint> {
    if !target.is_valid() {
        return Err(invalid_data());
    }
    let rows = reader
        .query(
            sql::TARGET,
            vec![
                Parameter::Integer(i64::from(target.table.object_id)),
                Parameter::Integer(i64::from(target.index_id)),
                Parameter::Integer(i64::from(target.partition_number.unwrap_or(0))),
            ],
            2,
        )
        .await
        .map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(CollectionStop::SourceUnavailable.error()) };
    validate_target(row, target)
}
fn validate_target(row: &Rec, target: &MssqlColumnstoreTarget) -> Result<TargetPoint> {
    let schema = SqlIdent::new(text(row, "schema_name")?)?;
    let observed = ColumnstoreTarget {
        schema: schema.clone(),
        table: MssqlObjectIdentity {
            database_id: integer(row, "database_id")?.try_into().map_err(|_| invalid_data())?,
            object_id: integer(row, "object_id")?.try_into().map_err(|_| invalid_data())?,
            created_without_offset: crate::sql_time::native_time(&text(row, "created_without_offset")?)?,
        },
        table_modified_without_offset: crate::sql_time::native_time(&text(row, "modified_without_offset")?)?,
        index_id: integer(row, "index_id")?.try_into().map_err(|_| invalid_data())?,
        partition_number: target.partition_number,
    };
    if observed != selected_target(target, schema)? {
        return Err(CollectionStop::SourceChanged.error());
    }
    let can_view_definition = optional_boolean(row, "can_view_definition")?;
    match can_view_definition {
        Some(true) => {}
        Some(false) => {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                culprit_core::t!("provider.mssql.columnstore_rowgroups.view_definition"),
            ));
        }
        None => return Err(CollectionStop::SourceUnavailable.error()),
    }
    let index_type = u8::try_from(integer(row, "index_type")?).map_err(|_| invalid_data())?;
    if !matches!(index_type, 5 | 6) {
        return Err(Error::new(ErrorCode::Unsupported, culprit_core::t!("collection.unsupported")));
    }
    let memory_optimized = boolean(row, "is_memory_optimized")?;
    let layout_available = !memory_optimized && boolean(row, "layout_available")?;
    if !layout_available {
        return Err(Error::new(ErrorCode::Unsupported, culprit_core::t!("collection.unsupported")));
    }
    let partition_present = boolean(row, "partition_present")?;
    if !partition_present {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let observed_at = canonical_time(&text(row, "observed_at")?)?;
    let probe = ColumnstoreTargetProbe {
        target: observed,
        observed_at: UtcInstant::parse(&observed_at)?,
        index_type,
        can_view_definition,
        partition_present,
        layout_available,
        memory_optimized,
    };
    Ok(TargetPoint { observed_at, index_type, probe })
}

pub(crate) fn selected_target(target: &MssqlColumnstoreTarget, schema: SqlIdent) -> Result<ColumnstoreTarget> {
    Ok(ColumnstoreTarget {
        schema,
        table: MssqlObjectIdentity {
            created_without_offset: crate::sql_time::native_time(&target.table.created_without_offset)?,
            ..target.table.clone()
        },
        table_modified_without_offset: crate::sql_time::native_time(&target.table_modified_without_offset)?,
        index_id: target.index_id,
        partition_number: target.partition_number,
    })
}

pub(crate) struct Point {
    pub database_id: u32,
    pub object_id: u32,
    pub index_id: u32,
    pub observed_at: String,
    pub partition_number: u32,
    pub row_group_id: u32,
    pub index_type: u8,
    pub delta_store_hobt_id: Option<String>,
    pub state: u8,
    pub total_rows: Option<String>,
    pub deleted_rows: Option<String>,
    pub size_bytes: Option<String>,
}
impl Point {
    pub fn declared(&self) -> Result<ColumnstoreRowgroup> {
        let count = |value: &Option<String>| value.as_deref().map(Counter::parse).transpose();
        Ok(ColumnstoreRowgroup {
            database_id: self.database_id,
            object_id: self.object_id,
            index_id: self.index_id,
            partition_number: self.partition_number,
            row_group_id: self.row_group_id,
            index_type: self.index_type,
            observed_at: UtcInstant::parse(&self.observed_at)?,
            delta_store_hobt_id: count(&self.delta_store_hobt_id)?,
            state: self.state,
            total_rows: count(&self.total_rows)?,
            deleted_rows: count(&self.deleted_rows)?,
            size_bytes: count(&self.size_bytes)?,
        })
    }

    pub fn bind(self, context: &NativeReadContext, target: &MssqlColumnstoreTarget) -> Result<TelemetryRecord> {
        let point = MssqlColumnstoreRowgroup {
            context: context.clone(),
            target: target.clone(),
            observed_at: self.observed_at,
            partition_number: self.partition_number,
            row_group_id: self.row_group_id,
            index_type: self.index_type,
            delta_store_hobt_id: self.delta_store_hobt_id,
            state: self.state,
            total_rows: self.total_rows,
            deleted_rows: self.deleted_rows,
            size_bytes: self.size_bytes,
        };
        Ok(TelemetryRecord::Operational(culprit_core::Observation::sample(
            MSSQL_COLUMNSTORE_ROWGROUPS_SOURCE,
            point.key()?,
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlColumnstoreRowgroup(Box::new(point)),
            )),
        )))
    }
}
pub(crate) async fn read(
    reader: &mut impl NativeRead,
    target: &MssqlColumnstoreTarget,
    index_type: u8,
    limit: u32,
) -> Result<Vec<Point>> {
    if limit == 0 || limit > MAX_COLUMNSTORE_ROWGROUPS || !target.is_valid() {
        return Err(invalid_data());
    }
    let rows = reader
        .query(
            sql::ROWGROUPS,
            vec![
                Parameter::Integer(i64::from(limit) + 1),
                Parameter::Integer(i64::from(target.table.object_id)),
                Parameter::Integer(i64::from(target.index_id)),
                Parameter::Integer(i64::from(target.partition_number.unwrap_or(0))),
            ],
            limit as usize + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    rows.iter().map(|row| decode(row, target, index_type)).collect()
}
fn decode(row: &Rec, target: &MssqlColumnstoreTarget, index_type: u8) -> Result<Point> {
    let narrow = |name| u32::try_from(integer(row, name)?).map_err(|_| invalid_data());
    let database_id = narrow("database_id")?;
    let object_id = narrow("object_id")?;
    let index_id = narrow("index_id")?;
    if database_id != target.table.database_id
        || object_id != target.table.object_id
        || index_id != target.index_id
        || integer(row, "index_type")? != i64::from(index_type)
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(Point {
        database_id,
        object_id,
        index_id,
        observed_at: canonical_time(&text(row, "observed_at")?)?,
        partition_number: narrow("partition_number")?,
        row_group_id: narrow("row_group_id")?,
        index_type,
        delta_store_hobt_id: optional_counter(row, "delta_store_hobt_id")?,
        state: u8::try_from(integer(row, "state")?).map_err(|_| invalid_data())?,
        total_rows: optional_counter(row, "total_rows")?,
        deleted_rows: optional_counter(row, "deleted_rows")?,
        size_bytes: optional_counter(row, "size_in_bytes")?,
    })
}

#[cfg(test)]
pub(crate) mod tests;
