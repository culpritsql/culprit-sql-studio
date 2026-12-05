use super::*;
use crate::{
    row::{NativeRow, boolean, integer, invalid_data, optional_boolean, optional_integer, text},
    sql_time::normalize_native_clock,
};
use culprit_model::time::canonical_time;

impl ColumnstoreTargetProbe {
    pub fn decode(row: &NativeRow, target: &MssqlColumnstoreTarget) -> Result<Self> {
        let schema = SqlIdent::new(text(row, "schema_name")?)?;
        let observed = ColumnstoreTarget {
            schema: schema.clone(),
            table: MssqlObjectIdentity {
                database_id: integer(row, "database_id")?.try_into().map_err(|_| invalid_data())?,
                object_id: integer(row, "object_id")?.try_into().map_err(|_| invalid_data())?,
                created_without_offset: normalize_native_clock(&text(row, "created_without_offset")?, "1753")?,
            },
            table_modified_without_offset: normalize_native_clock(&text(row, "modified_without_offset")?, "1753")?,
            index_id: integer(row, "index_id")?.try_into().map_err(|_| invalid_data())?,
            partition_number: target.partition_number,
        };
        if observed != target.with_schema(schema)? {
            return Err(CollectionStop::SourceChanged.error());
        }
        let can_view_definition = optional_boolean(row, "can_view_definition")?;
        match can_view_definition {
            Some(true) => {}
            Some(false) => {
                return Err(Error::new(
                    ErrorCode::PermissionDenied,
                    culprit_model::t!("provider.mssql.columnstore_rowgroups.view_definition"),
                ));
            }
            None => return Err(CollectionStop::SourceUnavailable.error()),
        }
        let index_type = u8::try_from(integer(row, "index_type")?).map_err(|_| invalid_data())?;
        if !matches!(index_type, 5 | 6) {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
        }
        let memory_optimized = boolean(row, "is_memory_optimized")?;
        let layout_available = !memory_optimized && boolean(row, "layout_available")?;
        if !layout_available {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
        }
        let partition_present = boolean(row, "partition_present")?;
        if !partition_present {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let observed_at = canonical_time(&text(row, "observed_at")?)?;
        Ok(Self {
            target: observed,
            observed_at: UtcInstant::parse(&observed_at)?,
            index_type,
            can_view_definition,
            partition_present,
            layout_available,
            memory_optimized,
        })
    }
}

impl MssqlColumnstoreTarget {
    pub fn with_schema(&self, schema: SqlIdent) -> Result<ColumnstoreTarget> {
        Ok(ColumnstoreTarget {
            schema,
            table: MssqlObjectIdentity {
                created_without_offset: normalize_native_clock(&self.table.created_without_offset, "1753")?,
                ..self.table.clone()
            },
            table_modified_without_offset: normalize_native_clock(&self.table_modified_without_offset, "1753")?,
            index_id: self.index_id,
            partition_number: self.partition_number,
        })
    }
}
impl ColumnstoreRowgroup {
    pub fn decode(row: &NativeRow, target: &MssqlColumnstoreTarget, index_type: u8) -> Result<Self> {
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
        let counter = |name| optional_integer(row, name).map(|value| value.map(|count| Counter::new(count as u64)));
        Ok(Self {
            database_id,
            object_id,
            index_id,
            observed_at: UtcInstant::try_from(canonical_time(&text(row, "observed_at")?)?)?,
            partition_number: narrow("partition_number")?,
            row_group_id: narrow("row_group_id")?,
            index_type,
            delta_store_hobt_id: counter("delta_store_hobt_id")?,
            state: u8::try_from(integer(row, "state")?).map_err(|_| invalid_data())?,
            total_rows: counter("total_rows")?,
            deleted_rows: counter("deleted_rows")?,
            size_bytes: counter("size_in_bytes")?,
        })
    }
}
