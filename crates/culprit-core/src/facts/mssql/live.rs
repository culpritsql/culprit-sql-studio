//! Project settled SQL Server activity after validating the whole original census.
use crate::{LiveState, Result, WaitStat, telemetry::*};
use culprit_mssql::activity::live::LiveReading;

pub fn bind_live(read: LiveReading) -> Result<LiveState> {
    let taken_at = read.census.snapshot.at.clone();
    let description = super::bind_census_description(&read.census.context, read.census.snapshot.clone());
    if description.activity_read_context()? != read.census.context {
        return Err(CollectionStop::InvalidPage.error());
    }
    let projected = read.project()?;
    let observations = read.census.rows.into_iter().map(|row| super::bind_activity_point(row.point)).collect();
    let activity_census = ActivityCensusRead::new(description, observations, true)?;
    let waits = projected
        .waits
        .into_iter()
        .map(|wait| WaitStat {
            mechanism: wait.mechanism,
            category: wait.category.into(),
            wait_type: Some(wait.wait_type),
            wait_ms: Some(wait.wait_ms),
            tasks: Some(wait.tasks),
        })
        .collect();
    Ok(LiveState {
        session_census: None,
        activity_census: Some(Box::new(activity_census)),
        notes: read.notes,
        taken_at,
        waits,
        sessions: projected.sessions,
        session_actions: projected.session_actions,
        session_actions_note: None,
        session_action_route: None,
        blocking: None,
    })
}
