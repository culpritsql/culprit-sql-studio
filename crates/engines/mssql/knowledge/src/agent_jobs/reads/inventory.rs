//! A failed or cancelled observation retires its previous epoch proof.
use super::{ReadSubject, bounded_budget, capture, layout, sql, unsupported};
use crate::agent_jobs::{CONTEXT, SOURCES, capture::AgentInventory};
use crate::capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses};
use crate::dataset::PlainSubject;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Cost, DeclaredRecipe, Lacking, OnStandby, OwnRead, PartWithRights, ReadId, Recipe, Repeats, WithoutRights,
};
use crate::resources::instance::pressure::instance_pressure_sql;
use crate::rights;
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::FrozenRequest;
use crate::session::Opening;
use crate::session::{FrozenDeclaration, SqlServerSession};
use culprit_model::{Result, SharedResourceKind};
use culprit_protocol::{CollectionBudget, CollectionSubject, DatasetFields, RecipePurpose, recipes::RecipeSubject};

/// The jobs of SQL Server Agent with their steps, their last runs, and the service that starts them.
pub struct AgentJobs;

impl DeclaredRecipe for AgentJobs {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.agent-jobs"),
        version: 5,
        purpose: RecipePurpose::Baseline,
        // The jobs belong to the instance. Azure SQL Database has none, and says so to whoever asks.
        subjects: &[RecipeSubject::DatabaseWhenAsked, RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        rights: rights::AGENT_JOBS,
        without_rights: WithoutRights::Refused,
        // Older servers and managed instances show the services with the right that the whole read needs.
        parts: &[PartWithRights {
            rights: rights::SERVICES_SINCE_2022,
            hides: &[],
            // The scope says which of the tables and views the login may not read.
            lacks: &[Lacking::Field("services"), Lacking::Field("access"), Lacking::RowsOf(CONTEXT)],
        }],
        limit: CaptureLimit::Source(bounded_budget),
        // The highest number of SQL Server 2017 and 2025, at any size, and the pages are those of 2019, which read the most.
        // The pages and the log are those of the first read with empty caches. It reserves no query memory. While nobody had
        // said so, it waited behind others that did, although it could have answered.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(7_372),
            log_writes: AtMost(3_590),
            memory_grants: AtMost(0),
            at_high_cpu: None,
            at_busy_disk: None,
        }),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::InstanceEpoch, Owner::AzureIdentity]),
            statements: |_, _| Ok(statements()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::recorded()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "current job", "job_id": "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb" })
    }
}

impl OwnRead for AgentJobs {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Jobs);
    const SOURCES: &'static [&'static str] = &SOURCES;
    const READER: Reader = Reader::AgentJobs;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

/// The question about the tables names the right that the release of the server has.
fn statements() -> Vec<String> {
    let mut statements = sql::templates();
    statements.extend([layout::query(15), layout::query(16), instance_pressure_sql()]);
    statements
}

pub struct Capture {
    subject: CollectionSubject,
    budget: CollectionBudget,
    host: String,
    port: u16,
    verified: bool,
}

/// The SQL Server Agent jobs of an instance.
#[derive(Clone, Copy)]
pub struct AgentJobsRequest;

impl FrozenRequest for AgentJobsRequest {
    type Capture = Capture;
    fn capture(self, Opening { subject, budget, host, port, .. }: Opening) -> Result<Capture> {
        let supported = match &subject {
            CollectionSubject::Database => true,
            CollectionSubject::Shared { resource } => resource.kind == SharedResourceKind::Instance,
            CollectionSubject::ConfiguredConnection { .. } => false,
        };
        supported.then_some(Capture { subject, budget, host, port, verified: false }).ok_or_else(unsupported)
    }
}

#[async_trait::async_trait]
impl FrozenDeclaration for Capture {
    type Frame = AgentInventory;
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<Self::Frame> {
        self.verified = false;
        let read = capture(io, ReadSubject::Selected(&self.subject), &self.budget, &self.host, self.port).await?;
        self.verified = true;
        Ok(read)
    }
    async fn verify<S: SqlServerSession>(&self, _io: &mut S) -> Result<bool> {
        Ok(self.verified)
    }
}
