//! The index operation of a table that can be paused and hasn't ended. SQL Server 2017 added the view that lists them. It
//! keeps the statement too, which can hold values of the table, so this read never asks for that.
use crate::catalog::reads::optional_columns::{OptionalColumn, OptionalColumns};
use crate::catalog::set_aside::SMALL_INSERT;
use crate::catalog::sql::CatalogWindow;
use crate::catalog::tables::MssqlTableIndexOperation;
use crate::catalog::visibility::code;
use crate::row::{NativeRow, invalid_data, optional_text};
use culprit_model::{Result, UnfinishedIndexOperation};
use culprit_mssql_portable::reports::catalog::MssqlCatalogAvailability;

const CATALOG: &str = "sys.index_resumable_operations";
const COLUMN: &str = "unfinished_index_operation";
const COLUMNS: [OptionalColumn; 6] = [
    OptionalColumn::new(CATALOG, "object_id", "int", 14),
    OptionalColumn::new(CATALOG, "index_id", "int", 14),
    OptionalColumn::new(CATALOG, "name", "nvarchar(128)", 14),
    OptionalColumn::new(CATALOG, "state", "tinyint", 14),
    OptionalColumn::new(CATALOG, "percent_complete", "real", 14),
    OptionalColumn::new(CATALOG, "start_time", "datetime", 14),
];
pub(super) fn columns() -> impl Iterator<Item = OptionalColumn> {
    COLUMNS.into_iter()
}

/// The statement before the one about the tables. The view is slow to ask, and with 4,000 tables asking it for each took
/// 13 seconds. So it's asked once.
pub(super) fn rows(window: CatalogWindow, columns: &OptionalColumns) -> String {
    if columns.availability_of_all(&COLUMNS) != MssqlCatalogAvailability::Available {
        return String::new();
    }
    format!(
        "DECLARE @operation TABLE(object_id int NOT NULL,index_id int NOT NULL,name nvarchar(128) NULL,state tinyint NULL,percent_complete real NULL,
 start_time datetime NULL,place int IDENTITY,PRIMARY KEY(object_id,index_id,place));
INSERT @operation SELECT TOP (@every) r.object_id,r.index_id,r.name,r.state,r.percent_complete,r.start_time
 FROM {CATALOG} r{} {SMALL_INSERT};
",
        window.objects("WHERE", "r.object_id")
    )
}

/// While one hasn't ended, the server refuses to start another on the same table. A paused one would come first.
pub(super) fn projection(columns: &OptionalColumns) -> String {
    let availability = columns.availability_of_all(&COLUMNS);
    let operation = if availability == MssqlCatalogAvailability::Available {
        "(SELECT TOP(1) r.name AS [index],r.state,CAST(FLOOR(r.percent_complete) AS int) AS percent_done,\
CONVERT(varchar(19),DATEADD(MINUTE,-DATEPART(TZOFFSET,SYSDATETIMEOFFSET()),r.start_time),126) AS started_at \
FROM @operation r WHERE r.object_id=t.object_id ORDER BY r.state DESC,r.index_id FOR JSON PATH,WITHOUT_ARRAY_WRAPPER)"
    } else {
        "CAST(NULL AS nvarchar(max))"
    };
    format!("{operation} AS {COLUMN},{} AS {COLUMN}_availability", code(availability))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    index: String,
    /// 0 while it runs, 1 while it's paused.
    state: u8,
    percent_done: u8,
    started_at: String,
}

pub fn decode(row: &NativeRow) -> Result<MssqlTableIndexOperation> {
    let availability = crate::catalog::visibility::availability(row, &format!("{COLUMN}_availability"))?;
    let unfinished = match optional_text(row, COLUMN)? {
        Some(raw) => {
            let Operation { index, state, percent_done, started_at } =
                serde_json::from_str(&raw).map_err(|_| invalid_data())?;
            let paused = match state {
                0 => false,
                1 => true,
                _ => return Err(invalid_data()),
            };
            Some(UnfinishedIndexOperation { index, paused, started_at: format!("{started_at}Z"), percent_done })
        }
        None => None,
    };
    let value = MssqlTableIndexOperation { availability, unfinished };
    value.is_valid().then_some(value).ok_or_else(invalid_data)
}

#[cfg(test)]
mod tests;
