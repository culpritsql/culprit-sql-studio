//! Preserve hidden rows and qualify each visible participant with the member that issued its clock.
use crate::family::{
    activity::{self, ActivityRow},
    activity_point::{BackendPoint, fitting_sessions},
};
use culprit_model::{Result, coverage::UnfitRows};
use culprit_protocol::{
    CollectionStop, NativeRow,
    activity::{ActivityBlockingStatus, CountedSessions},
};
use std::future::Future;

pub struct LocalParticipants {
    pub at: String,
    pub native_rows: u32,
    pub counted: CountedSessions,
    pub limited: bool,
    pub fully_visible: bool,
    /// The rows that can't be true. `rows` lacks them.
    pub unfit: Vec<UnfitRows>,
    pub rows: Vec<Option<BackendPoint>>,
}

pub fn qualify(actor: ActivityRow, node: &str) -> Result<BackendPoint> {
    let mut point = actor.into_point()?;
    point.blocking_status = ActivityBlockingStatus::Unknown;
    point.key.session.id = super::session_id(node, &point.key.session.id);
    if let Some(identity) = &mut point.statement_identity {
        identity.qualifiers.insert("node".into(), node.into());
    }
    Ok(point)
}

pub async fn acquire<R: NativeRow, F: Future<Output = Result<Vec<R>>>>(
    database: &str,
    node: &str,
    limit: usize,
    query: impl FnOnce(usize) -> F,
) -> Result<LocalParticipants> {
    let captured = activity::acquire(database, culprit_yugabyte_portable::PROFILE.grammar(), limit, query).await?;
    let fully_visible = captured
        .rows
        .iter()
        .filter(|(row, _)| row.value("database_oid").flatten() == Some(database))
        .all(|(row, actor)| actor.is_some() && row.value("state").flatten() != Some("disabled"));
    let mut unfit = captured.unfit;
    let rows = fitting_sessions(captured.rows, &mut unfit, |row, actor| {
        let mut point = qualify(actor, node)?;
        point.session_context.transaction = row.value("transaction_id").flatten().and_then(super::node_id);
        Ok(point)
    })?;
    Ok(LocalParticipants {
        at: captured.observed_at,
        native_rows: captured.native_rows,
        counted: captured.counted,
        limited: captured.limited,
        fully_visible,
        unfit,
        rows: rows.into_iter().map(|(_, point)| point).collect(),
    })
}

impl LocalParticipants {
    pub fn require_complete(self) -> Result<Self> {
        if self.limited {
            return Err(CollectionStop::RowLimit.error());
        }
        if self.unfit.is_empty() { Ok(self) } else { Err(CollectionStop::InvalidPage.error()) }
    }
}
