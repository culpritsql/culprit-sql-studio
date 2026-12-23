//! A server that answers by what a statement asks, so a script holds facts instead of the order of the calls.
use super::*;
use crate::{
    activity::database_context,
    grants::tests::platform,
    instance::test_support::{epoch, metadata},
    read::{ReadError, ReadResult},
    resources::test_support::replace,
    value::{Rec, Val},
};
use culprit_mssql_knowledge::{
    activity::reads::page_server_reads::Availability,
    instance::AUTHORITY_CHECKS,
    local_source::{self, Detail},
    safety::Admission,
    session::SqlServerSession,
    sql_parameter::SqlParameter,
};
use culprit_protocol::CollectionStop;

pub(super) const HOST: &str = "fixture.invalid";
pub(super) const PORT: u16 = 1433;

#[derive(Clone, Copy, Debug)]
pub(super) enum Server {
    Boxed,
    /// With what it says about reads from page servers.
    AzureDatabase(Availability),
}

impl Server {
    pub(super) fn admitted_by(admission: Admission) -> &'static [Self] {
        match admission {
            Admission::Endpoint(_) => &[Self::Boxed],
            Admission::EndpointOrAzure(_) => &[
                Self::Boxed,
                Self::AzureDatabase(Availability::NotApplicable),
                Self::AzureDatabase(Availability::Available),
                Self::AzureDatabase(Availability::Unavailable),
                Self::AzureDatabase(Availability::Unknown),
            ],
        }
    }

    /// A row as this server reports it.
    pub(super) fn reports(self, row: &Rec) -> Rec {
        let page_servers = match self {
            Self::Boxed | Self::AzureDatabase(Availability::NotApplicable) => 0,
            Self::AzureDatabase(Availability::Available) => 1,
            Self::AzureDatabase(Availability::Unknown) => 2,
            Self::AzureDatabase(Availability::Unavailable) => 3,
        };
        let row = replace(row, &[("edition", Val::Int(self.edition()))]);
        let columns = row.columns().map(|(name, value)| (name, value.clone()));
        Rec::new(columns.chain([("request_page_server_read_capability", Val::Int(page_servers))]))
    }

    fn edition(self) -> i64 {
        match self {
            Self::Boxed => 3,
            Self::AzureDatabase(_) => 5,
        }
    }

    /// What proves who owns the read, which every recipe asks in the same way.
    fn proves(self, sql: &str) -> Option<Rec> {
        let [identity, start] = AUTHORITY_CHECKS;
        if sql == identity {
            return Some(match self {
                Self::Boxed => metadata(),
                Self::AzureDatabase(_) => platform(),
            });
        }
        if sql == start {
            return Some(epoch(100));
        }
        let details = [Detail::Authority, Detail::Activity, Detail::PageLookup, Detail::TaskSpace];
        [IdentityDetail::Endpoint, IdentityDetail::AzureDatabase]
            .into_iter()
            .any(|identity| details.into_iter().any(|detail| sql == local_source::query(identity, detail)))
            .then(|| {
                let row = self.reports(&database_context::tests::row(self.edition()));
                let columns = row.columns().map(|(name, value)| (name, value.clone()));
                Rec::new(columns.chain([("page_info_available", Val::Int(1)), ("page_permission", Val::Int(1))]))
            })
    }

    /// A statement gets the first answer whose parts are all in it or in its parameters, as often as it asks.
    pub(super) fn answering(self, answers: Vec<Answer>) -> ScriptedSession {
        ScriptedSession { server: self, answers, query_limit: u32::MAX, sent: Vec::new() }
    }
}

pub(super) type Answer = (&'static [&'static str], Vec<Rec>);

pub(super) struct ScriptedSession {
    server: Server,
    answers: Vec<Answer>,
    pub(super) query_limit: u32,
    pub(super) sent: Vec<String>,
}

#[async_trait::async_trait]
impl SqlServerSession for ScriptedSession {
    fn engine(&self) -> culprit_model::Engine {
        FakeRead::new(Vec::new()).engine()
    }

    async fn query(&mut self, sql: &str, parameters: Vec<SqlParameter>, _: usize) -> ReadResult<Vec<Rec>> {
        if self.queries() == self.query_limit {
            return Err(ReadError::Stopped(CollectionStop::QueryLimit));
        }
        self.sent.push(sql.to_owned());
        if let Some(row) = self.server.proves(sql) {
            return Ok(vec![row]);
        }
        let asked = parameters.iter().fold(sql.to_owned(), |asked, parameter| match parameter {
            SqlParameter::Text(text) => asked + "\n" + text,
            _ => asked,
        });
        let answer = self.answers.iter().find(|(parts, _)| parts.iter().all(|part| asked.contains(part)));
        Ok(answer.unwrap_or_else(|| panic!("the script has no answer for:\n{asked}")).1.clone())
    }

    fn queries(&self) -> u32 {
        self.sent.len() as u32
    }

    fn connection_generation(&self) -> Option<u64> {
        Some(1)
    }

    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}
