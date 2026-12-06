//! SQL Server Agent's opt-in read and bounded metadata and history projection.

use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{Digest, Result, SharedResourceIdentity, SharedResourceKind, StateSourceCoverage, UtcInstant};
use culprit_mssql_portable::ID;
use culprit_protocol::{
    CapturedRead, CollectionSubject, CollectionTarget, EngineTypes, NativeReadContext, ObservationFrame,
    SourcePartition,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    AzureDatabaseAuthority, SqlServerVersion,
    authority::{changed, invalid, ordered},
    declared_read::{ReadRoute, ScanPolicy, own},
};

pub mod incidents;
mod metadata;
pub mod query_store;
mod rows;

pub use metadata::*;
pub use rows::*;

pub const JOBS: &str = "mssql-agent-jobs";
pub const STEPS: &str = "mssql-agent-job-steps";
pub const HISTORY: &str = "mssql-agent-job-history";
/// Includes the Agent session and service observations. Job activity is carried on the job row.
pub const CONTEXT: &str = "mssql-agent-context";
pub const SOURCES: [&str; 4] = [JOBS, STEPS, HISTORY, CONTEXT];
pub static JOBS_SECTION: culprit_check_kit::sections::JobsDecl = culprit_check_kit::sections::JobsDecl::new(
    ID,
    &SOURCES,
    culprit_model::catalog_key!("view.mssql_agent_jobs.title"),
    &[
        "view.mssql_agent_jobs.field.name",
        "view.mssql_agent_jobs.field.stored_step",
        "view.mssql_agent_jobs.field.subsystem",
        "view.mssql_agent_jobs.field.database",
        "view.mssql_agent_jobs.field.observed_at",
        "view.mssql_agent_jobs.field.enabled",
        "view.mssql_agent_jobs.field.version",
        "view.mssql_agent_jobs.field.start_step",
        "view.mssql_agent_jobs.field.created",
        "view.mssql_agent_jobs.field.modified",
        "view.mssql_agent_jobs.field.requested",
        "view.mssql_agent_jobs.field.queued",
        "view.mssql_agent_jobs.field.started",
        "view.mssql_agent_jobs.field.stopped",
        "view.mssql_agent_jobs.field.last_step",
        "view.mssql_agent_jobs.field.last_step_time",
        "view.mssql_agent_jobs.field.next_scheduled",
        "view.mssql_agent_jobs.field.step_id",
        "view.mssql_agent_jobs.field.outcome",
        "view.mssql_agent_jobs.field.run_date",
        "view.mssql_agent_jobs.field.run_time",
        "view.mssql_agent_jobs.field.duration",
        "view.mssql_agent_jobs.field.sql_message",
        "view.mssql_agent_jobs.field.sql_severity",
        "view.mssql_agent_jobs.field.retries",
    ],
)
.with_source_fields(&[(
    CONTEXT,
    &[
        "view.mssql_agent_jobs.field.bound",
        "view.mssql_agent_jobs.field.agent_start",
        "view.mssql_agent_jobs.field.service_name",
        "view.mssql_agent_jobs.field.service_status",
        "view.mssql_agent_jobs.field.service_start",
        "view.mssql_agent_jobs.field.service_limit",
    ],
)]);
pub const MAX_ROWS: u32 = 1024;
pub const SCAN: ScanPolicy = ScanPolicy::OptIn;

pub const fn available(version: SqlServerVersion, route: ReadRoute) -> bool {
    SCAN.allows(route) && version.major >= 11 && matches!(version.edition, 2..=5 | 8)
}

pub struct AgentJobs;

impl EngineTypes for AgentJobs {
    type Row = AgentRow;
    type Scope = AgentScope;
    type Target = ();
    type Dataset = ();
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub enum AgentAuthority {
    Instance {
        member: SharedResourceIdentity,
        epoch: Digest,
    },
    /// Azure Elastic Jobs uses different catalogs. This witness records the qualified Azure database for
    /// the existing not-applicable Agent route, with no fabricated instance or rows.
    AzureDatabase {
        database: AzureDatabaseAuthority,
    },
}

impl AgentAuthority {
    fn matches(&self, version: SqlServerVersion, context: &NativeReadContext) -> bool {
        context.is_valid()
            && context.target.engine() == ID
            && context.database_writable.is_none()
            && match self {
                Self::Instance { member, epoch } => {
                    version.is_local_instance()
                        && matches!((&context.target, &context.partition),
                        (CollectionTarget::Shared(target), SourcePartition::InstanceLocal { member: Some(local), epoch: Some(native) })
                        if member.engine == ID && member.kind == SharedResourceKind::Instance
                            && local == member && target == member && native == epoch.as_str())
                }
                Self::AzureDatabase { database } => version.is_azure_database() && database.matches(context),
            }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub struct AgentScope {
    pub authority: AgentAuthority,
    pub metadata: MssqlAgentJobsMetadata,
}

impl AgentScope {
    pub fn version(&self) -> SqlServerVersion {
        SqlServerVersion { edition: self.metadata.engine_edition, major: self.metadata.major_version }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, fixed = ID)]
pub enum AgentRow {
    Job(MssqlAgentJob),
    Step(MssqlAgentStep),
    History(MssqlAgentHistory),
    Context(MssqlAgentContext),
}

impl AgentRow {
    fn accepts(&self, source: &str, observed_at: &UtcInstant, metadata: &MssqlAgentJobsMetadata) -> bool {
        use MssqlAgentObject::*;
        match self {
            Self::Job(row) => {
                source == JOBS
                    && &row.observed_at == observed_at
                    && row.is_valid()
                    && metadata.available(Jobs)
                    && (row.activity.is_none() || metadata.available(Activity) && metadata.available(Sessions))
            }
            Self::Step(row) => {
                source == STEPS && &row.observed_at == observed_at && row.is_valid() && metadata.available(Steps)
            }
            Self::History(row) => {
                source == HISTORY && &row.observed_at == observed_at && row.is_valid() && metadata.available(History)
            }
            Self::Context(row) => {
                source == CONTEXT
                    && &row.observed_at == observed_at
                    && row.is_valid()
                    && (row.session.is_none() || metadata.available(Sessions))
                    && (row.services.is_empty() || metadata.available(Services))
            }
        }
    }
}

pub struct AgentWitness {
    context: NativeReadContext,
    scope: AgentScope,
}

impl AgentWitness {
    /// Bind an original platform and member/incarnation to its explicitly chosen route.
    pub fn bind(
        context: NativeReadContext,
        scope: AgentScope,
        route: ReadRoute,
        subject: Option<&CollectionSubject>,
    ) -> Result<Self> {
        let version = scope.version();
        if !available(version, route)
            || !scope.metadata.is_valid()
            || !scope.authority.matches(version, &context)
            || match route {
                ReadRoute::Selected => subject.is_none_or(|subject| !subject.accepts(&context.target)),
                ReadRoute::Scan | ReadRoute::OptInScan => subject.is_some(),
            }
        {
            return invalid();
        }
        Ok(Self { context, scope })
    }

    /// Reject a changed instance generation or Azure incarnation after a host-owned native recheck.
    pub fn recheck(
        &self,
        context: &NativeReadContext,
        authority: &AgentAuthority,
        version: SqlServerVersion,
        at: &UtcInstant,
    ) -> Result<()> {
        if version != self.scope.version()
            || authority != &self.scope.authority
            || !authority.matches(self.scope.version(), context)
            || context.target != self.context.target
            || context.partition != self.context.partition
            || !ordered(&UtcInstant::parse(&self.context.observed_until)?, at)
            || !ordered(at, &UtcInstant::parse(&context.observed_until)?)
        {
            return changed();
        }
        Ok(())
    }

    pub fn rows<'a>(&self, read: &'a CapturedRead<AgentJobs>) -> Result<AgentRows<'a>> {
        own(read)?;
        let description = &read.description;
        let ObservationFrame::Snapshot { observed_from, observed_until, records, sources } = &description.observation
        else {
            return invalid();
        };
        if description.source.as_str() != JOBS
            || description.target != self.context.target
            || description.partition != self.context.partition
            || observed_from.as_str() != self.context.observed_from
            || observed_until.as_str() != self.context.observed_until
            || description.scope != self.scope
            || !self.scope.metadata.matches_sources(*records, sources)
        {
            return invalid();
        }
        let mut rows = AgentRows { sources, jobs: vec![], steps: vec![], history: vec![], context: vec![] };
        let mut jobs = BTreeSet::new();
        let mut steps = BTreeSet::new();
        let mut history = BTreeSet::new();
        let mut context = BTreeSet::new();
        for sample in &read.rows {
            if !sample.row.accepts(sample.source.as_str(), &sample.observed_at, &self.scope.metadata) {
                return invalid();
            }
            let unique = match &sample.row {
                AgentRow::Job(row) => {
                    rows.jobs.push(row);
                    jobs.insert(row.job_id.to_ascii_lowercase())
                }
                AgentRow::Step(row) => {
                    rows.steps.push(row);
                    steps.insert((row.job_id.to_ascii_lowercase(), row.step_id.as_str()))
                }
                AgentRow::History(row) => {
                    rows.history.push(row);
                    history.insert(row.instance_id.as_str())
                }
                AgentRow::Context(row) => {
                    rows.context.push(row);
                    context.insert(row.bound)
                }
            };
            if !unique {
                return invalid();
            }
        }
        if !rows.context_matches_jobs() {
            return invalid();
        }
        Ok(rows)
    }
}

pub struct AgentRows<'a> {
    pub sources: &'a [StateSourceCoverage],
    pub jobs: Vec<&'a MssqlAgentJob>,
    pub steps: Vec<&'a MssqlAgentStep>,
    pub history: Vec<&'a MssqlAgentHistory>,
    pub context: Vec<&'a MssqlAgentContext>,
}

impl AgentRows<'_> {
    fn context_matches_jobs(&self) -> bool {
        let complete = self.sources.iter().any(|source| source.source == CONTEXT && source.complete_scope);
        if complete
            && (!self
                .context
                .iter()
                .all(|row| row.session.is_some() && !row.services.is_empty() && !row.services_limited)
                || !self.context.windows(2).all(|pair| pair[0].session == pair[1].session))
        {
            return false;
        }
        self.context
            .iter()
            .find(|row| row.bound == MssqlAgentContextBound::Before)
            .and_then(|row| row.session.as_ref())
            .is_none_or(|before| {
                self.jobs.iter().all(|job| {
                    job.activity.as_ref().is_none_or(|activity| activity.agent_session_id == before.session_id)
                })
            })
    }

    /// Use native history order among the retained job-summary rows only. A missing run does not establish health.
    pub fn summaries(&self) -> Vec<AgentJobSummary> {
        let mut latest = BTreeMap::<String, (u32, i32)>::new();
        for row in self.history.iter().filter(|row| row.step_id == "0") {
            let Ok(instance) = row.instance_id.parse::<u32>() else { continue };
            let last = latest.entry(row.job_id.to_ascii_lowercase()).or_insert((instance, row.run_status));
            if instance > last.0 {
                *last = (instance, row.run_status);
            }
        }
        self.jobs
            .iter()
            .map(|job| AgentJobSummary {
                id: job.job_id.clone(),
                name: job.name.clone(),
                enabled: job.enabled,
                last_reported_status: latest.get(&job.job_id.to_ascii_lowercase()).map(|(_, status)| *status),
            })
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct AgentJobSummary {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub last_reported_status: Option<i32>,
}

#[cfg(test)]
mod tests;
