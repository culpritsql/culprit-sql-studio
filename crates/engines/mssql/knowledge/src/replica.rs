//! ReplicaID names only the connected Hyperscale member. A role, logical database GUID or routed endpoint is
//! never a substitute. NULL retains the native unsupported/unavailable distinction as unknown identity.
use crate::{
    authority::native_guid,
    row::{NativeRow, invalid_data, optional_text},
};
use culprit_model::Result;

pub const ID_EXPRESSION: &str = "CONVERT(varchar(36),TRY_CONVERT(uniqueidentifier,CONVERT(nvarchar(128),DATABASEPROPERTYEX(DB_NAME(),'ReplicaID'))))";

pub fn id(row: &NativeRow, column: &str) -> Result<Option<String>> {
    let value = optional_text(row, column)?;
    if value.as_deref().is_some_and(|value| !native_guid(value)) {
        return Err(invalid_data());
    }
    Ok(value)
}
