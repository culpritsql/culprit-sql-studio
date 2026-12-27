//! The connection of each session that is idle. A request names its own.
use super::{IdentityDetail, roster::SessionNumber, text_list};
use crate::activity::session_context::MssqlIdleSessionConnection;
use crate::row::{NativeRow, invalid_data, optional_boolean};
use crate::sql_time::native_time;
use culprit_model::Result;
use std::collections::BTreeMap;

const SCOPE: &str = "idle_connection_scope";
const VISIBILITY: &str = "idle_connection_visibility";
const LIST: &str = "idle_connections";
/// SQL Server allows no more connections at the same time, so this list is never cut off.
const MOST_CONNECTIONS: usize = 32_767;

/// Reads the list into a variable, if the server shows everybody's connections.
pub(super) fn declaration(identity: IdentityDetail) -> String {
    // Azure SQL Database never shows the connections of a whole instance, so nobody asks it.
    if identity == IdentityDetail::AzureDatabase {
        return format!("DECLARE /* culprit */ @{SCOPE} bit=0,@{VISIBILITY} bit=NULL,@{LIST} varchar(max);\n");
    }
    format!(
        "DECLARE /* culprit */ @{SCOPE} bit={scope},@{LIST} varchar(max);
DECLARE @{VISIBILITY} bit={visibility};
IF @{SCOPE}=1 AND @{VISIBILITY}=1
 SELECT @{LIST}={list} OPTION(MAXDOP 1);
",
        scope = super::visibility::connection_scope(),
        visibility = super::visibility::connections(),
        list = text_list::select(
            MOST_CONNECTIONS,
            &["c.session_id", "c.connection_id", "CONVERT(varchar(40),CAST(c.connect_time AS datetime2),126)"],
            "FROM sys.dm_exec_connections c WHERE c.most_recent_session_id=c.session_id AND c.parent_connection_id IS NULL",
        ),
    )
}

pub(super) fn columns() -> String {
    [SCOPE, VISIBILITY, LIST].map(|name| format!(",@{name} AS {name}")).concat()
}

#[derive(Debug, Default, PartialEq, Eq)]
pub enum IdleConnections {
    /// The question had no such part, or its answer was damaged.
    #[default]
    NotRead,
    ScopeUnavailable,
    VisibilityUnavailable {
        permitted: Option<bool>,
    },
    Read(BTreeMap<SessionNumber, MssqlIdleSessionConnection>),
}

impl IdleConnections {
    pub fn read(answer: &NativeRow) -> Result<Self> {
        if !answer.columns().any(|(name, _)| name == SCOPE) {
            return Ok(Self::NotRead);
        }
        let (scope, permitted) = (optional_boolean(answer, SCOPE)?, optional_boolean(answer, VISIBILITY)?);
        Ok(match (scope, permitted, text_list::text(answer, LIST)) {
            (Some(true), Some(true), list) => list.and_then(by_session).map_or(Self::NotRead, Self::Read),
            (Some(true), permitted, None) => Self::VisibilityUnavailable { permitted },
            (Some(false) | None, None, None) => Self::ScopeUnavailable,
            _ => return Err(invalid_data()),
        })
    }

    /// The caller knows that this session is idle and has signed in.
    pub fn of(&self, session: SessionNumber) -> Option<MssqlIdleSessionConnection> {
        match self {
            Self::NotRead => None,
            Self::ScopeUnavailable => Some(MssqlIdleSessionConnection::ScopeUnavailable),
            Self::VisibilityUnavailable { permitted } => {
                Some(MssqlIdleSessionConnection::VisibilityUnavailable { permitted: *permitted })
            }
            Self::Read(known) => Some(known.get(&session).cloned().unwrap_or(MssqlIdleSessionConnection::Missing)),
        }
    }
}

/// `None` if the text is damaged. Two connections of one session leave open which of them is its own.
fn by_session(list: &str) -> Option<BTreeMap<SessionNumber, MssqlIdleSessionConnection>> {
    let mut known = BTreeMap::new();
    for [session, id, connected] in text_list::entries(list)? {
        let connected_without_offset = native_time(connected).ok()?;
        let one = crate::authority::native_guid(id)
            .then(|| MssqlIdleSessionConnection::Observed { connection_id: id.into(), connected_without_offset })?;
        known
            .entry(session.parse().ok()?)
            .and_modify(|known| *known = MssqlIdleSessionConnection::Ambiguous)
            .or_insert(one);
    }
    Some(known)
}

#[cfg(test)]
mod tests;
