//! Parameterized native queries to freeze or recheck Query Store membership on the held connection.
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(all(test, feature = "plan-codecs"))]
mod tests;

pub use crate::query_store::WindowVerification;
pub use crate::query_store::sql::{DECLARATION, IntervalFilter, MAX_INTERVALS, MEMBERSHIP};
#[cfg(feature = "plan-codecs")]
pub use crate::query_store::window::FrozenWindow;
#[cfg(feature = "plan-codecs")]
use crate::sql_parameter::SqlParameter;
use crate::sql_time::utc_offset_precise_iso;
const CAPPED_END: &str = "CASE WHEN b.ends>@at THEN @at ELSE b.ends END";

#[cfg(feature = "plan-codecs")]
pub fn verify_query(window: &FrozenWindow) -> (String, Vec<SqlParameter>) {
    (metadata_sql(window.waits_supported(), true, window.database.edition), vec![window.parameter()])
}

pub fn metadata_sql(waits_supported: bool, verifying: bool, edition: i64) -> String {
    metadata_sql_detail(waits_supported, verifying, edition, crate::database_identity::GovernanceProjection::Identity)
}

pub fn metadata_sql_detail(
    waits_supported: bool,
    verifying: bool,
    edition: i64,
    detail: crate::database_identity::GovernanceProjection,
) -> String {
    let (declaration, selection, bounds) = if verifying {
        (
            DECLARATION,
            "EXISTS(SELECT 1 FROM @culprit_intervals.nodes('/intervals/interval') n(x) WHERE i.runtime_stats_interval_id=x.value('@id[1]','bigint') AND i.start_time=CONVERT(datetimeoffset,x.value('@starts[1]','varchar(40)'),127) AND i.end_time=CONVERT(datetimeoffset,x.value('@ends[1]','varchar(40)'),127))".to_owned(),
            "@culprit_intervals",
        )
    } else {
        ("", "i.end_time>=DATEADD(minute,-@P1,@at) AND i.start_time<=@at".to_owned(), "@selected")
    };
    let identity_declaration = match detail {
        crate::database_identity::GovernanceProjection::Identity => {
            crate::database_identity::window_declaration(edition)
        }
        _ => crate::database_identity::window_declaration_detail(edition, detail),
    };
    let identity_columns = crate::database_identity::window_columns_detail(edition, detail);
    let capture = if waits_supported { "o.wait_stats_capture_mode_desc" } else { "CAST(NULL AS nvarchar(60))" };
    let start = utc_offset_precise_iso("b.starts");
    let end = utc_offset_precise_iso(CAPPED_END);
    let limit = MAX_INTERVALS + 1;
    format!(
        r#"{identity_declaration}{declaration}
DECLARE /* culprit */ @at datetimeoffset=SYSDATETIMEOFFSET();
DECLARE /* culprit */ @selected xml=(SELECT TOP({limit}) i.runtime_stats_interval_id AS id,
 CONVERT(varchar(40),i.start_time,127) AS starts,CONVERT(varchar(40),i.end_time,127) AS ends
 FROM sys.query_store_runtime_stats_interval i WHERE {selection}
 FOR XML RAW('interval'),ROOT('intervals'));
SELECT /* culprit */ {identity_columns},CONVERT(varchar(40),@at,127) AS window_clock,
 CONVERT(nvarchar(max),{bounds}) AS native_intervals,
 CASE WHEN @selected.value('count(/intervals/interval)','int')={bounds}.value('count(/intervals/interval)','int') THEN 1 ELSE 0 END AS intervals_retained,
 {start} AS window_start,{end} AS window_end,
 DATEDIFF_BIG(nanosecond,b.starts,{CAPPED_END})/CAST(3600000000000 AS float) AS window_hours,
 {capture} AS wait_stats_capture_mode_desc,
 {page_server_availability} AS page_server_read_availability
FROM sys.database_query_store_options o
CROSS JOIN (SELECT MIN(CONVERT(datetimeoffset,x.value('@starts[1]','varchar(40)'),127)) AS starts,
 MAX(CONVERT(datetimeoffset,x.value('@ends[1]','varchar(40)'),127)) AS ends
 FROM {bounds}.nodes('/intervals/interval') n(x)) b OPTION(MAXDOP 1,LOOP JOIN)"#,
        page_server_availability = super::page_server::availability!(),
    )
}
