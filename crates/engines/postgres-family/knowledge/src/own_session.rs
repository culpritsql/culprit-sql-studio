//! What a backend says of itself when a person asks who is connected. PostgreSQL and YugabyteDB answer alike.
use crate::activity_point::BackendSample;
use culprit_check_kit::own_session::{
    OwnSession, RecentClients, SessionClient, SessionDatabases, SessionRow, SessionTimes,
};
use culprit_model::{i18n::Message, t};
use culprit_protocol::reports::session_census_report::{SessionCensusField as Field, SessionClientDatabase};
use std::convert::Infallible;

impl OwnSession for BackendSample {
    type Recent<'a> = Infallible;

    fn databases(&self) -> SessionDatabases<'_> {
        SessionDatabases {
            session_id: self.database_oid.as_deref(),
            session_name: self.database_name.as_deref(),
            request_id: None,
        }
    }

    fn fields(&self, row: &SessionRow<'_>) -> Vec<Field> {
        vec![
            Field::text("backend_type", t!("view.session_census.field.backend_type"), self.backend_type.clone()),
            Field::text(
                "backend_started_utc",
                t!("view.session_census.field.backend_start"),
                Some(row.key.session.generation.clone()),
            ),
        ]
    }

    /// Only a client's backend counts, and an OID of 0 names no database.
    fn client<'a>(&'a self, row: &SessionRow<'a>) -> Option<SessionClient<'a>> {
        let native_id = self.client_database_oid().filter(|id| *id != "0")?.to_owned();
        Some(SessionClient {
            database: SessionClientDatabase::Backend { native_id, name: self.database_name.clone() },
            times: SessionTimes::BackendUtc { started: &row.key.session.generation },
            elapsed_ms: None,
        })
    }

    fn limitation(&self) -> Option<Message> {
        None
    }

    fn recent<'a>() -> Option<RecentClients<'a, Self, Infallible>> {
        None
    }
}

#[cfg(test)]
mod tests;
