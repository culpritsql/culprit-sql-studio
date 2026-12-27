//! A server that answers by what a statement asks, so a script holds facts instead of the order of the calls.
use super::*;
use crate::instance::test_support::{epoch, metadata};
use crate::read::{NativeRead, NativeStreamRead, ReadBatch, ReadError, ReadResult};
use crate::resources::test_support::replace;
use crate::value::{Rec, Val};
use culprit_model::ErrorCode;
use culprit_mssql_knowledge::plan_cache::reads::grants::fixture::platform;
use culprit_mssql_knowledge::{
    activity::reads::{page_server_reads::Availability, roster},
    instance::AUTHORITY_CHECKS,
    local_source::{self, Detail},
    safety::Admission,
    session::{SqlServerSession, scripted::refusal},
    sql_parameter::SqlParameter,
};
use culprit_protocol::CollectionStop;
use std::collections::VecDeque;

pub(in crate::telemetry) const HOST: &str = "fixture.invalid";
pub(in crate::telemetry) const PORT: u16 = 1433;

#[derive(Clone, Copy, Debug)]
pub(in crate::telemetry) enum Server {
    /// With its major version.
    Boxed(i64),
    /// A replica of an availability group that only reads, with its major version.
    ReadableSecondary(i64),
    /// With its major version.
    ManagedInstance(i64),
    /// With what it says about reads from page servers.
    AzureDatabase(Availability),
}

impl Server {
    pub(in crate::telemetry) fn admitted_by(admission: Admission) -> &'static [Self] {
        match admission {
            Admission::Endpoint(_) => &[Self::Boxed(16)],
            // A read of current state has a script for each of its owners.
            Admission::State(_) => &[],
            Admission::Azure(_) => &[Self::AzureDatabase(Availability::NotApplicable)],
            Admission::EndpointOrAzure(_) => &[
                Self::Boxed(16),
                Self::AzureDatabase(Availability::NotApplicable),
                Self::AzureDatabase(Availability::Available),
                Self::AzureDatabase(Availability::Unavailable),
                Self::AzureDatabase(Availability::Unknown),
            ],
        }
    }

    /// A row as this server reports it.
    pub(in crate::telemetry) fn reports(self, row: &Rec) -> Rec {
        let page_servers = match self {
            Self::Boxed(_)
            | Self::ReadableSecondary(_)
            | Self::ManagedInstance(_)
            | Self::AzureDatabase(Availability::NotApplicable) => 0,
            Self::AzureDatabase(Availability::Available) => 1,
            Self::AzureDatabase(Availability::Unknown) => 2,
            Self::AzureDatabase(Availability::Unavailable) => 3,
        };
        const PAGE_SERVERS: &str = "request_page_server_read_capability";
        let mut row = replace(row, &[("edition", Val::Int(self.edition()))]);
        match self {
            Self::Boxed(major) | Self::ManagedInstance(major) => {
                row = replace(&row, &[("major", Val::Int(major)), ("replica_id", Val::Null)])
            }
            Self::ReadableSecondary(major) => {
                let role = Val::Text("READ_ONLY".into());
                row = replace(&row, &[("major", Val::Int(major)), ("updateability", role)]);
            }
            Self::AzureDatabase(_) => row = replace(&row, &[("major", Val::Int(12))]),
        }
        let columns = row.columns().filter(|(name, _)| *name != PAGE_SERVERS);
        let columns = columns.map(|(name, value)| (name, value.clone()));
        Rec::new(columns.chain([(PAGE_SERVERS, Val::Int(page_servers))]))
    }

    pub(in crate::telemetry) fn edition(self) -> i64 {
        match self {
            Self::Boxed(_) | Self::ReadableSecondary(_) => 3,
            Self::ManagedInstance(_) => 8,
            Self::AzureDatabase(_) => 5,
        }
    }

    /// What proves who owns the read, which every recipe asks in the same way.
    fn proves(self, sql: &str) -> Option<Rec> {
        let [identity, start] = AUTHORITY_CHECKS;
        if sql == identity {
            return Some(match self {
                Self::Boxed(major) | Self::ReadableSecondary(major) => {
                    replace(&metadata(), &[("major", Val::Text(major.to_string()))])
                }
                Self::AzureDatabase(_) => platform(),
                Self::ManagedInstance(major) => {
                    let edition = ("edition", Val::Int(self.edition()));
                    replace(&metadata(), &[edition, ("major", Val::Text(major.to_string()))])
                }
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
                let row = self.reports(
                    &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(self.edition()),
                );
                let columns = row.columns().map(|(name, value)| (name, value.clone()));
                let allowed = ["page_info_available", "page_permission", "task_space_permission"];
                Rec::new(columns.chain(allowed.map(|name| (name, Val::Int(1)))))
            })
    }

    pub(super) fn load(self) -> Answer {
        match self {
            Self::AzureDatabase(_) => (
                &["sys.dm_db_resource_stats"],
                vec![culprit_mssql_knowledge::query_store::reads::history::fixture::pressure()],
            ),
            _ => (
                &["sys.dm_os_schedulers"],
                vec![culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row()],
            ),
        }
    }

    fn instance_proof(self, detail: Detail) -> Vec<Vec<Rec>> {
        let database = local_source::query(IdentityDetail::Endpoint, detail);
        AUTHORITY_CHECKS.into_iter().chain([database.as_str()]).map(|query| vec![self.proves(query).unwrap()]).collect()
    }

    /// The optional detail and the three source results that settle it.
    pub(super) fn with_instance_proof(self, detail: Vec<Rec>) -> Vec<Vec<Rec>> {
        let mut results = vec![detail];
        results.extend(self.instance_proof(Detail::Activity));
        results
    }

    /// A statement gets the first answer whose parts are all in it or in its parameters, as often as it asks. An
    /// answer without parts is for what is left.
    pub(in crate::telemetry) fn answering(self, answers: Vec<Answer>) -> ScriptedSession {
        ScriptedSession {
            server: self,
            answers,
            batches: vec![],
            refuses: None,
            hides_transactions: false,
            query_limit: u32::MAX,
            objects: VecDeque::new(),
            sent: Vec::new(),
            stream: Vec::new(),
            approval: None,
        }
    }
}

/// Only the question which objects there are begins like this.
const WHICH_OBJECTS: &str = "SELECT TOP (@P1) DB_ID() AS database_id,o.object_id FROM sys.objects o";

/// A procedure in the scripted database. The handle includes its native database and object numbers.
pub(super) fn procedure() -> Val {
    Val::Text(format!("03000500E1A3B20E{}", "00".repeat(56)))
}

pub(in crate::telemetry) type Answer = (&'static [&'static str], Vec<Rec>);

pub(in crate::telemetry) struct ScriptedSession {
    pub(in crate::telemetry) server: Server,
    pub(in crate::telemetry) answers: Vec<Answer>,
    /// The results of each batch with this part.
    pub(in crate::telemetry) batches: Vec<(&'static str, Vec<Vec<Rec>>)>,
    /// The login lacks the right for every statement with this part.
    pub(in crate::telemetry) refuses: Option<&'static str>,
    /// The login may not read the views about transactions.
    pub(in crate::telemetry) hides_transactions: bool,
    pub(in crate::telemetry) query_limit: u32,
    /// What it says each time a catalog asks which objects there are.
    pub(in crate::telemetry) objects: VecDeque<Vec<Rec>>,
    pub(in crate::telemetry) sent: Vec<String>,
    pub(in crate::telemetry) stream: Vec<Rec>,
    /// Some reads look at the load of the server only when they are approved.
    pub(in crate::telemetry) approval: Option<culprit_read::NativeProfileGuard>,
}

impl ScriptedSession {
    pub(super) fn with_final_proof(self, detail: Detail) -> Self {
        let server = self.server;
        if matches!(server, Server::AzureDatabase(_)) {
            return self;
        }
        self.with_batch(AUTHORITY_CHECKS[0], server.instance_proof(detail))
    }

    pub(in crate::telemetry) fn with_batch(mut self, part: &'static str, results: Vec<Vec<Rec>>) -> Self {
        self.batches.push((part, results));
        self
    }
}

impl NativeRead for ScriptedSession {}
#[async_trait::async_trait]
impl NativeStreamRead for ScriptedSession {
    async fn begin_stream(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) -> ReadResult<()> {
        self.stream = self.query(sql, parameters, limit).await?;
        Ok(())
    }

    async fn next_batch(&mut self) -> ReadResult<ReadBatch> {
        Ok(ReadBatch { rows: std::mem::take(&mut self.stream), complete: true })
    }
}

#[async_trait::async_trait]
impl SqlServerSession for ScriptedSession {
    fn read_binding(&self) -> Option<&dyn culprit_protocol::text_query::ReadBinding> {
        self.approval.as_ref().map(|approval| approval as _)
    }

    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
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
        if self.refuses.is_some_and(|part| sql.contains(part)) {
            return Err(refusal(ErrorCode::PermissionDenied, 300));
        }
        if sql.contains(WHICH_OBJECTS) {
            return Ok(self.objects.pop_front().expect("a catalog asks for its objects once more"));
        }
        let asked = parameters.iter().fold(sql.to_owned(), |asked, parameter| match parameter {
            SqlParameter::Text(text) => asked + "\n" + text,
            _ => asked,
        });
        let answer = self.answers.iter().find(|(parts, _)| parts.iter().all(|part| asked.contains(part)));
        let mut rows = answer.unwrap_or_else(|| panic!("the script has no answer for:\n{asked}")).1.clone();
        if roster::fixture::asks_who_is_there(sql) {
            let everybody = roster::fixture::of(&rows);
            let refused = roster::fixture::without_transactions;
            return Ok(vec![if self.hides_transactions { refused(&everybody) } else { everybody }]);
        }
        // A statement that lists its IDs gets the rows of those alone.
        if sql.contains(") ids(id)") {
            let listed =
                |id| parameters.iter().any(|one| matches!(one, SqlParameter::Integer(listed) if *listed == id));
            rows.retain(|row| listed(crate::read::integer(row, "id").unwrap()));
        }
        Ok(rows)
    }

    async fn query_results(
        &mut self,
        sql: &str,
        _: Vec<SqlParameter>,
        row_limits: &[usize],
    ) -> ReadResult<Vec<Vec<Rec>>> {
        if self.queries() == self.query_limit {
            return Err(ReadError::Stopped(CollectionStop::QueryLimit));
        }
        self.sent.push(sql.to_owned());
        let batch = self.batches.iter().find(|(part, _)| sql.contains(part));
        let results = batch.unwrap_or_else(|| panic!("the script has no batch for:\n{sql}")).1.clone();
        assert_eq!(results.len(), row_limits.len());
        Ok(results)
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
