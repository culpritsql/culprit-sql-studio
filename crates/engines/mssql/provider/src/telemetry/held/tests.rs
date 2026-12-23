//! Run every declared recipe against a scripted server and compare what it sent with what its row says.
use super::*;
use crate::{
    activity::{database_context, fixture_metadata::waiter_row, tests::details},
    instance::test_support::{epoch, metadata},
    local_source,
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};
use culprit_mssql_knowledge::{
    activity::reads::page_server_reads::Availability,
    capture_recipes::{self, DECLARED, GuardedRead},
    request_work::compiler::{CompilerLookup, reads::fixture as gateways},
    safety::Admission,
};
use culprit_protocol::{SourcePartition, recipes::RecipeSubject, request_work::RequestOrigin};

mod compiler_admission;

const HOST: &str = "fixture.invalid";
const PORT: u16 = 1433;

#[derive(Clone, Copy, Debug)]
enum Server {
    Boxed,
    /// With what it says about reads from page servers.
    AzureDatabase(Availability),
}

impl Server {
    fn admitted_by(admission: Admission) -> &'static [Self] {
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
    fn reports(self, row: &Rec) -> Rec {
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

    fn database(self) -> Rec {
        self.reports(&database_context::tests::row(self.edition()))
    }

    /// The statements that prove who owns the read. Azure SQL Database repeats only the last one.
    fn first_proof(self) -> Vec<Rec> {
        match self {
            Self::Boxed => vec![metadata(), epoch(100), self.database()],
            Self::AzureDatabase(_) => vec![crate::grants::tests::platform(), self.database()],
        }
    }

    fn later_proof(self) -> Vec<Rec> {
        match self {
            Self::Boxed => self.first_proof(),
            Self::AzureDatabase(_) => vec![self.database()],
        }
    }

    fn compiler_waiter(self) -> Rec {
        self.reports(&waiter_row())
    }
}

fn session(rows: Vec<Rec>) -> FakeRead {
    FakeRead::new(rows.into_iter().map(|row| Ok(vec![row])).collect())
}

struct Captured {
    statements: Vec<String>,
    sources: Vec<String>,
}

/// Observe, confirm and close as a capture does, within the budget that the row allows.
async fn capture<D: HeldRequest>(
    read: &CaptureRead,
    request: D,
    rows: Vec<Rec>,
    sources: impl Fn(&D::Frame) -> Vec<String>,
) -> Captured {
    let scripted = rows.len();
    let budget = crate::capture_budgets::after_setup(budget(read)).unwrap();
    let mut session = session(rows).with_query_limit(budget.max_queries);
    let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
    let mut capture = HeldCapture::new(ActivityReader::new(&mut session, options, HOST.into(), PORT), request);
    let frame = capture.observe().await.unwrap();
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    drop(capture);
    assert_eq!(session.calls.len(), scripted, "the script has rows that the read didn't ask for");
    Captured { statements: session.calls.into_iter().map(|call| call.sql).collect(), sources: sources(&frame) }
}

fn budget(read: &CaptureRead) -> CollectionBudget {
    crate::capture_budgets::bind(read.limit, &CollectionBudget::default())
}

async fn compiler_lookup(server: Server, shared: bool) -> CompilerLookup {
    let owner = local_source::Context::read(&mut session(server.first_proof()), HOST, PORT).await.unwrap();
    let read = owner.completed(&owner).unwrap();
    let original = crate::activity::rows::record(&server.compiler_waiter()).unwrap().unwrap().facts;
    CompilerLookup {
        origin: RequestOrigin {
            target: &read.target,
            partition: &read.partition,
            database_writable: read.database_writable,
            observed_at: &read.observed_from,
            actor: &original.key,
            statement_identity: original.statement_identity.as_ref().unwrap(),
        }
        .into_owned(),
        epoch: read.partition.native_epoch().unwrap().to_owned(),
        query_hash: original.query_hash.clone(),
        shared: shared.then(|| {
            let instance = owner.instance.as_ref().unwrap();
            let epoch = Some(instance.capture_epoch().unwrap());
            (
                instance.identity.clone(),
                SourcePartition::InstanceLocal { member: Some(instance.identity.clone()), epoch },
            )
        }),
    }
}

/// Each native request has its script here, so a recipe with a new one doesn't compile without it.
async fn run(read: &CaptureRead, server: Server) -> Captured {
    let shared = matches!(read.subjects, [RecipeSubject::Shared(_)]);
    match read.reader {
        capture_recipes::Reader::CompilerAdmission => {
            let mut rows = server.first_proof();
            rows.push(server.compiler_waiter());
            rows.push(details(42, "SELECT * FROM dbo.orders WHERE id=42"));
            rows.push(gateways::row());
            rows.extend(server.later_proof());
            rows.extend(server.later_proof());
            let lookup = compiler_lookup(server, shared).await;
            capture(read, lookup, rows, |frame| vec![frame.coverage().unwrap().source]).await
        }
    }
}

#[tokio::test]
async fn a_declared_recipe_sends_and_reports_only_what_its_row_says() {
    for read in DECLARED {
        let declared = GuardedRead::Declared(&read.sql).templates(&budget(read)).unwrap();
        let mut sent = Vec::new();
        for &server in Server::admitted_by(read.sql.admission) {
            let captured = run(read, server).await;
            assert_eq!(captured.sources, read.sources, "{} on {server:?}", read.id);
            for statement in &captured.statements {
                assert!(
                    declared.contains(statement),
                    "{} sent {server:?} a statement that its row doesn't declare:\n{statement}",
                    read.id
                );
            }
            sent.extend(captured.statements);
        }
        for statement in declared {
            assert!(
                sent.contains(&statement),
                "{} declares a statement that no server it admits is sent:\n{statement}",
                read.id
            );
        }
    }
}
