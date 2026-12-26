//! The index operation of a table that can be paused and hasn't ended. SQL Server 2017 added the view that lists them. It
//! keeps the statement too, which can hold values of the table, so this read never asks for that.
use crate::catalog::sql::CatalogWindow;
use crate::catalog::tables::MssqlTableIndexOperation;
use crate::row::{NativeRow, invalid_data, optional_text};
use crate::sql_parameter::nested_sql;
use culprit_model::{Result, UnfinishedIndexOperation};

const CATALOG: &str = "sys.index_resumable_operations";
const COLUMN: &str = "unfinished_index_operation";
/// While one hasn't ended, the server refuses to start another on the same table. A paused one would come first.
const OPERATION: &str = "(SELECT TOP(1) r.name AS [index],r.state,CAST(FLOOR(r.percent_complete) AS int) AS percent_done,\
CONVERT(varchar(19),DATEADD(MINUTE,-DATEPART(TZOFFSET,SYSDATETIMEOFFSET()),r.start_time),126) AS started_at \
FROM sys.index_resumable_operations r WHERE r.object_id=t.object_id ORDER BY r.state DESC,r.index_id \
FOR JSON PATH,WITHOUT_ARRAY_WRAPPER)";
/// The tables that have one. The view is slow to ask, and with 4,000 tables asking it for each took 13 seconds.
fn tables(window: CatalogWindow) -> String {
    format!(
        "SELECT /* culprit */ @tables=STRING_AGG(CONVERT(nvarchar(max),o.object_id),N',') \
FROM (SELECT DISTINCT r.object_id FROM sys.index_resumable_operations r{}) o OPTION(MAXDOP 1)",
        window.objects("WHERE", "r.object_id")
    )
}

/// The view's name reaches the server's compiler only where the server has it, and the question for one table only if the
/// view lists something.
pub(super) fn declarations(window: CatalogWindow) -> String {
    let (keys, arguments) = window.range();
    format!(
        "DECLARE /* culprit */ @culprit_index_operations int=CASE
 WHEN OBJECT_ID(N'{CATALOG}') IS NULL THEN 1
 WHEN @culprit_temporal_metadata=0 OR HAS_PERMS_BY_NAME(N'{CATALOG}',N'OBJECT',N'SELECT')=0 THEN 2
 WHEN @culprit_temporal_metadata IS NULL OR HAS_PERMS_BY_NAME(N'{CATALOG}',N'OBJECT',N'SELECT') IS NULL THEN 3
 ELSE 0 END;
DECLARE /* culprit */ @culprit_index_operation_tables nvarchar(max);
IF @culprit_index_operations=0
 EXEC /* culprit */ sys.sp_executesql {tables},N'@tables nvarchar(max) OUTPUT{keys}',@tables=@culprit_index_operation_tables OUTPUT{arguments};
DECLARE /* culprit */ @culprit_index_operation nvarchar(max)=CASE WHEN @culprit_index_operation_tables IS NULL
 THEN N'CAST(NULL AS nvarchar(max))'
 ELSE N'CASE WHEN t.object_id IN('+@culprit_index_operation_tables+N') THEN {OPERATION} END' END;",
        tables = nested_sql(&tables(window))
    )
}

pub(super) fn expression() -> String {
    format!(
        "@culprit_index_operation+N' AS {COLUMN},'+CONVERT(nvarchar(1),@culprit_index_operations)+N' AS {COLUMN}_availability'"
    )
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
