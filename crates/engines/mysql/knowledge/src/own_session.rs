//! What a thread of MySQL says of itself when a person asks who is connected.
use crate::session_context::MysqlSessionContext;
use culprit_check_kit::own_session::{
    OwnSession, RecentClients, SessionClient, SessionDatabases, SessionRow, SessionTimes,
};
use culprit_model::{i18n::Message, t};
use culprit_protocol::reports::session_census_report::{SessionCensusField as Field, SessionClientDatabase};
use std::convert::Infallible;

impl OwnSession for MysqlSessionContext {
    type Recent<'a> = Infallible;

    fn databases(&self) -> SessionDatabases<'_> {
        SessionDatabases { session_name: self.default_database.as_deref(), ..SessionDatabases::default() }
    }

    fn fields(&self, _: &SessionRow<'_>) -> Vec<Field> {
        vec![
            Field::text("thread_type", t!("view.session_census.field.thread_type"), self.thread_type.clone()),
            Field::text("thread_name", t!("view.session_census.field.thread_name"), self.thread_name.clone()),
            Field::text(
                "session_default_schema",
                t!("view.session_census.field.default_schema"),
                self.default_database.clone(),
            ),
            Field::text(
                "current_statement_schema",
                t!("view.session_census.field.request_schema"),
                self.request_schema.clone(),
            ),
        ]
    }

    fn client<'a>(&'a self, row: &SessionRow<'a>) -> Option<SessionClient<'a>> {
        let name = self.default_database.clone().filter(|_| self.is_client_thread(row.command))?;
        Some(SessionClient {
            database: SessionClientDatabase::CurrentDefault { name },
            times: SessionTimes::Unavailable,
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
