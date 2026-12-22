//! Optional census-only connection context. The ordinary Live/incident frame is unchanged.
use super::page_server_reads::Availability;
use super::{IdentityDetail, sql};
use crate::activity::session_context::MssqlIdleSessionConnection;
use crate::row::{NativeRow, invalid_data, optional_boolean, optional_text};
use culprit_model::Result;

const COLUMNS: &str =
    ",@idle_connection_scope AS idle_connection_scope,@idle_connection_visibility AS idle_connection_visibility,
 COALESCE(pc.candidates,0) AS idle_connection_candidates,pc.connection_id AS idle_connection_id,
 pc.connected AS idle_connected_without_offset";
const UNAVAILABLE: &str =
    ",@idle_connection_scope AS idle_connection_scope,@idle_connection_visibility AS idle_connection_visibility,
 CAST(NULL AS int) AS idle_connection_candidates,CAST(NULL AS varchar(36)) AS idle_connection_id,
 CAST(NULL AS varchar(40)) AS idle_connected_without_offset";

// Group once before joining the census. Multiple parents yield only an ambiguity
// marker. An active or ineligible session must never inherit connection details.
const RELATION: &str = r#"
 LEFT MERGE JOIN (
  SELECT c.session_id,CASE WHEN COUNT_BIG(*)=1 THEN 1 ELSE 2 END AS candidates,
   CASE WHEN COUNT_BIG(*)=1 THEN MIN(CONVERT(varchar(36),c.connection_id)) END AS connection_id,
   CASE WHEN COUNT_BIG(*)=1 THEN MIN(CONVERT(varchar(40),CAST(c.connect_time AS datetime2),126)) END AS connected
  FROM sys.dm_exec_connections c
  WHERE c.most_recent_session_id=c.session_id AND c.parent_connection_id IS NULL
  GROUP BY c.session_id
 ) pc ON pc.session_id=s.session_id AND r.request_id IS NULL AND s.login_time IS NOT NULL
   AND CONVERT(date,s.login_time)<>CONVERT(date,'19000101',112)
   AND LOWER(s.status) NOT IN(N'dormant',N'preconnect')
   AND COALESCE(roles.has_request,0)=0
"#;

pub fn query(identity: IdentityDetail, availability: Availability, database_scope: bool) -> String {
    let select = |columns, relation| {
        let rows = sql::census_rows(availability, columns, relation, database_scope);
        sql::request_frame_select_with_context(&rows, identity, sql::QueryPolicy::Activity, "")
    };
    // Azure SQL never admits the instance-wide connection population. Keep the
    // scope marker and avoid compiling a second, unreachable census plan.
    if identity == IdentityDetail::AzureDatabase {
        return format!(
            "{}DECLARE /* culprit */ @idle_connection_scope bit=0,@idle_connection_visibility bit=NULL;\n{}",
            sql::FRAME_CLOCK,
            select(UNAVAILABLE, "")
        );
    }
    format!(
        "{clock}DECLARE /* culprit */ @idle_connection_scope bit={scope};\nDECLARE @idle_connection_visibility bit={permission};\nIF @idle_connection_scope=1 AND @idle_connection_visibility=1\nBEGIN\n{observed}\nEND\nELSE\nBEGIN\n{unavailable}\nEND",
        clock = sql::FRAME_CLOCK,
        scope = super::visibility::connection_scope(),
        permission = super::visibility::connections(),
        observed = select(COLUMNS, RELATION),
        unavailable = select(UNAVAILABLE, "")
    )
}

pub fn decode(row: &NativeRow, eligible: bool) -> Result<Option<MssqlIdleSessionConnection>> {
    // The existing ordinary frame deliberately has no optional connection columns.
    if !row.columns().any(|(name, _)| name == "idle_connection_visibility") {
        return Ok(None);
    }
    if !eligible {
        return Ok(None);
    }
    let scope = optional_boolean(row, "idle_connection_scope")?;
    let permitted = optional_boolean(row, "idle_connection_visibility")?;
    if scope != Some(true) {
        if permitted.is_some() {
            return Err(invalid_data());
        }
        empty_candidates(row)?;
        return Ok(Some(MssqlIdleSessionConnection::ScopeUnavailable));
    }
    if permitted != Some(true) {
        empty_candidates(row)?;
        return Ok(Some(MssqlIdleSessionConnection::VisibilityUnavailable { permitted }));
    }
    let count = crate::row::integer(row, "idle_connection_candidates")?;
    let connection = optional_text(row, "idle_connection_id")?;
    let connected = optional_text(row, "idle_connected_without_offset")?;
    Ok(Some(match count {
        0 if connection.is_none() && connected.is_none() => MssqlIdleSessionConnection::Missing,
        1 => MssqlIdleSessionConnection::Observed {
            connection_id: connection.ok_or_else(invalid_data)?,
            connected_without_offset: crate::sql_time::native_time(&connected.ok_or_else(invalid_data)?)?,
        },
        2 => MssqlIdleSessionConnection::Ambiguous,
        _ => return Err(invalid_data()),
    }))
}

fn empty_candidates(row: &NativeRow) -> Result<()> {
    if ["idle_connection_candidates", "idle_connection_id", "idle_connected_without_offset"]
        .iter()
        .any(|name| !row.columns().any(|(column, value)| column == *name && matches!(value, crate::row::Val::Null)))
    {
        return Err(invalid_data());
    }
    Ok(())
}
