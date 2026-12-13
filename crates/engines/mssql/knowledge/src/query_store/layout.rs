//! The capabilities actually observed in the Query Store catalog.
use crate::row::{NativeRow, integer, invalid_data};
use culprit_model::Result;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NativeLayout {
    pub edition: i64,
    pub tempdb: bool,
    pub log_bytes: bool,
    pub page_server_reads: culprit_mssql_portable::reports::page_reads::PageServerReadAvailability,
    pub waits: bool,
    pub variants: super::variants::Availability,
    pub mode: super::QueryStoreReadMode,
    pub partitioned: bool,
}
impl NativeLayout {
    pub fn decode(row: &NativeRow) -> Result<Self> {
        let flag = |name| match integer(row, name)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(invalid_data()),
        };
        let mode =
            super::QueryStoreReadMode::from_native(&crate::row::text(row, "actual_state_desc")?).ok_or_else(|| {
                culprit_model::Error::new(
                    culprit_model::ErrorCode::Unsupported,
                    culprit_model::t!("collection.query_store_unavailable"),
                )
            })?;
        Ok(Self {
            edition: integer(row, "engine_edition")?,
            tempdb: flag("tempdb")?,
            log_bytes: flag("log_bytes")?,
            page_server_reads: super::page_server_reads::decode_availability(row)?,
            waits: flag("waits")?,
            variants: super::variants::Availability::decode(row, "variants")?,
            mode,
            partitioned: flag("replicas")?,
        })
    }
}
