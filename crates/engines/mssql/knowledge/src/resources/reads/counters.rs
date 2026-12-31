//! The waits of a database, of a server and of an elastic pool, each with its own proof.
use crate::activity::{WaitSample, WaitScope, profile::ActivityBinding, waits_sql};
use crate::capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses};
use crate::database_identity::{GovernanceProjection, profile};
use crate::dataset::{DatabaseAnalysis, MssqlDataset, PlainSubject, Unscoped};
use crate::platform::{ENGINE_EDITION_AZURE_SQL_DATABASE, INSTANCE_RESOURCE_EDITIONS};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, OnStandby, OwnRead, ReadId, Recipe, Repeats,
    WithoutRights,
};
use crate::resources::pool::{MssqlPoolCurrentAuthority, MssqlPoolScopeQualification};
use crate::rights;
use crate::row::invalid_data;
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::{FrozenRequest, MAX_BUFFERED_FAMILY_ROWS, Opening, SqlServerSession, source_failure};
use crate::subject;
use crate::subject::observation::HeldSubject;
use crate::subject::{DatabaseAuthority, Identity};
use culprit_model::{
    Error, ErrorCode, ObservationBounds, Result, SharedResourceKind, StateSourceCoverage, catalog_key,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget, DatasetFields, NativeReadContext,
    RecipePurpose, TelemetryStream, recipes::RecipeSubject, saved_scan::ScanUse,
};

/// The waits of one Azure SQL database.
pub struct WaitCounters;
/// The waits of a whole server.
pub struct InstanceWaitCounters;
/// The waits of an elastic pool.
pub struct PoolWaitCounters;

/// Where one of the three finds its waits, and who may see them.
struct Waits {
    subject: &'static [RecipeSubject],
    editions: &'static [i64],
    rights: rights::Rights,
    cost: Cost,
    sql: DeclaredSql,
}

const fn recipe<Read>(id: ReadId<Read>, version: u32, waits: Waits) -> Recipe<Read> {
    let Waits { subject, editions, rights, cost, sql } = waits;
    Recipe {
        id,
        version,
        purpose: RecipePurpose::Baseline,
        subjects: subject,
        editions,
        rights,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Inclusive(wait_budget),
        cost,
        repeats: Repeats::EverySeconds(300),
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: true,
        sql,
    }
}

const WAITS: DatasetFields<MssqlDataset> = DatasetFields::Native(MssqlDataset::WaitCounters);

#[cfg(any(test, feature = "native-test-support"))]
fn recordings() -> Vec<Answers> {
    use crate::activity::reads::waits::fixture::row;
    vec![vec![(&["_wait_stats"], vec![row("WRITELOG", 9_007_199_254_740_993), row("SLEEP_TASK", 10)])]]
}

impl DeclaredRecipe for WaitCounters {
    const RECIPE: Recipe<Self> = recipe(
        ReadId::new("mssql.wait-counters"),
        3,
        Waits {
            subject: &[RecipeSubject::Database],
            editions: &[ENGINE_EDITION_AZURE_SQL_DATABASE],
            rights: rights::AZURE_STATE,
            cost: Cost::Unmeasured("not measured yet"),
            sql: DeclaredSql {
                admission: Admission::State(&[Owner::AzureDatabase]),
                statements: |_, _| Ok(vec![waits_sql(WaitScope::Database)]),
            },
        },
    );
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "scope": "database", "wait_type": "WRITELOG", "wait_time_ms": "9007199254740993" })
    }
}

impl OwnRead for WaitCounters {
    const SELECTS: Selects = Selects::Dataset(WAITS);
    const SOURCES: &'static [&'static str] = &[crate::sources::WAITS.name];
    const READER: Reader = Reader::Counters;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

/// The captures of the other two are the same.
impl FillsDataset for WaitCounters {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: &[TelemetryStream::WaitCounterSamples],
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::RefusedForPool,
        answered_by: None,
        read_by: ScanUse::Read(DatabaseAnalysis::Waits),
    };
}

impl DeclaredRecipe for InstanceWaitCounters {
    const RECIPE: Recipe<Self> = recipe(
        ReadId::new("mssql.instance-wait-counters"),
        2,
        Waits {
            subject: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
            editions: INSTANCE_RESOURCE_EDITIONS,
            rights: rights::INSTANCE_STATE,
            // The highest number of the measured releases, at any size.
            cost: Cost::Measured(Uses {
                workers: AtMost(1),
                data_reads: AtMost(40),
                log_writes: AtMost(0),
                memory_grants: AtMost(0),
                ..Uses::UNMEASURED
            }),
            sql: DeclaredSql {
                admission: Admission::State(&[Owner::Instance]),
                statements: |_, _| Ok(vec![waits_sql(WaitScope::Server)]),
            },
        },
    );
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "scope": "server", "wait_type": "WRITELOG", "wait_time_ms": "9007199254740993" })
    }
}

impl OwnRead for InstanceWaitCounters {
    const SELECTS: Selects = Selects::Dataset(WAITS);
    const SOURCES: &'static [&'static str] = &[crate::sources::WAITS.name];
    const READER: Reader = Reader::Counters;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl DeclaredRecipe for PoolWaitCounters {
    const RECIPE: Recipe<Self> = recipe(
        ReadId::new("mssql.pool-wait-counters"),
        1,
        Waits {
            subject: &[RecipeSubject::Shared(SharedResourceKind::Pool)],
            editions: &[ENGINE_EDITION_AZURE_SQL_DATABASE],
            rights: rights::POOL_STATE,
            cost: Cost::Unmeasured("only Azure SQL Database answers it"),
            sql: DeclaredSql {
                admission: Admission::State(&[Owner::CurrentPool]),
                statements: |_, _| Ok(vec![waits_sql(WaitScope::ElasticPool)]),
            },
        },
    );
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "scope": "pool", "wait_type": "WRITELOG", "wait_time_ms": "9007199254740993" })
    }
}

impl OwnRead for PoolWaitCounters {
    const SELECTS: Selects = Selects::Dataset(WAITS);
    const SOURCES: &'static [&'static str] = &[crate::sources::WAITS.name];
    const READER: Reader = Reader::Counters;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

/// Asks for the waits of the database, of the server or of the elastic pool that the request names.
#[derive(Clone, Copy)]
pub struct WaitCounterRequest;

pub fn wait_budget(caller: &CollectionBudget) -> CollectionBudget {
    // Includes both clocks, original/final authority, source and owned session setup. A copy also says since when it runs.
    caller.intersection(&CollectionBudget {
        max_queries: 9,
        max_snapshot_rows: 500,
        page_rows: 500,
        page_bytes: 256 * 1024,
        total_bytes: 1024 * 1024,
        statement_timeout_ms: 1000,
        total_timeout_ms: 15000,
        ..CollectionBudget::upper_limits()
    })
}
const SHARED_WAIT_COUNTERS_CAPTURE_SOURCE: &str = "shared-wait-counter-state";
const WAIT_COUNTERS_CAPTURE_SOURCE: &str = "wait-counter-state";

pub struct CounterFrame {
    pub context: NativeReadContext,
    pub pool: Option<MssqlPoolCurrentAuthority>,
    pub coverage: StateSourceCoverage,
    pub rows: Vec<WaitSample>,
}

impl CounterFrame {
    /// What the capture calls itself. Only a pool has the authority of one.
    pub fn capture_source(&self) -> Option<&'static str> {
        match (&self.pool, &self.context.target) {
            (Some(_), CollectionTarget::Shared(_)) => Some(crate::resources::pool::MSSQL_POOL_CURRENT_SOURCE),
            (None, CollectionTarget::Shared(_)) => Some(SHARED_WAIT_COUNTERS_CAPTURE_SOURCE),
            (None, CollectionTarget::Database(_)) => Some(WAIT_COUNTERS_CAPTURE_SOURCE),
            (Some(_), CollectionTarget::Database(_)) | (_, CollectionTarget::ConfiguredConnection(_)) => None,
        }
    }
}

struct Original {
    owner: Identity,
    context: NativeReadContext,
    instance_generation: Option<u64>,
}
pub struct Capture {
    subject: CollectionSubject,
    max_rows: usize,
    host: String,
    port: u16,
    profile: Option<ActivityBinding>,
    observed: Option<Original>,
}
impl FrozenRequest for WaitCounterRequest {
    type Capture = Capture;
    fn capture(self, Opening { subject, budget, host, port, approval, .. }: Opening) -> Result<Capture> {
        subject::is_shared(&subject)?;
        let max_rows = budget.max_snapshot_rows as usize;
        Ok(Capture { subject, max_rows, host, port, profile: approval, observed: None })
    }
}

impl Capture {
    async fn owner(&self, io: &mut impl SqlServerSession) -> Result<Identity> {
        if matches!(&self.subject, CollectionSubject::Shared { resource } if resource.kind == SharedResourceKind::Pool)
        {
            profile::ensure_supported(io).await?;
            let context = crate::resources::reads::history::pool::CurrentContext::read(io).await?;
            let owner = Identity::PoolCurrent(Box::new(context));
            if !self.subject.accepts(&owner.target()) {
                return Err(CollectionStop::SourceChanged.error());
            }
            return Ok(owner);
        }
        Ok(subject::read_detail(
            io,
            &self.subject,
            &self.host,
            self.port,
            GovernanceProjection::Identity,
            DatabaseAuthority::AzureOnly(catalog_key!("provider.mssql.not_offered.waits")),
        )
        .await?
        .identity)
    }
    async fn family(
        &self,
        io: &mut impl SqlServerSession,
        owner: &Identity,
        held: &HeldSubject<'_>,
    ) -> Result<(StateSourceCoverage, Vec<WaitSample>)> {
        use crate::activity::reads::waits::{self, Scope};
        let source = crate::sources::WAITS.name.to_owned();
        if let Identity::PoolCurrent(pool) = owner {
            let code = match pool.point.scope_qualification() {
                MssqlPoolScopeQualification::Qualified => None,
                MssqlPoolScopeQualification::UnqualifiedTier => Some(ErrorCode::Unsupported),
                MssqlPoolScopeQualification::VisibilityUnavailable => Some(ErrorCode::PermissionDenied),
            };
            if let Some(code) = code {
                let error = Error::new(code, culprit_model::t!("collection.unsupported"));
                return Ok((source_failure(source, error, PoolWaitCounters::RECIPE.rights.named)?, Vec::new()));
            }
        }
        if self.max_rows == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        held.admit(io).await?;
        let limit = self.max_rows.min(MAX_BUFFERED_FAMILY_ROWS);
        let (scope, rights) = match owner {
            Identity::PoolCurrent(_) => (Scope::ElasticPool, PoolWaitCounters::RECIPE.rights.named),
            Identity::Instance(_) => (Scope::Server, InstanceWaitCounters::RECIPE.rights.named),
            _ => (Scope::Database, WaitCounters::RECIPE.rights.named),
        };
        let result = waits::read(io, scope, limit).await.map_err(crate::session::ReadError::into_error);
        held.confirm_after(io, &result)?;
        match result {
            Ok(rows) => {
                let count = rows.len();
                if count > self.max_rows {
                    return Err(CollectionStop::RowLimit.error());
                }
                Ok((StateSourceCoverage::collected(source, crate::row::narrow(count)?), rows))
            }
            Err(error) => Ok((source_failure(source, error, rights)?, Vec::new())),
        }
    }
}

#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = CounterFrame;
    fn binding(&self) -> Option<&dyn culprit_protocol::text_query::ReadBinding> {
        self.profile.as_ref().map(|approval| approval.guard().as_ref())
    }
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<CounterFrame> {
        self.observed = None;
        if let Some(profile) = &self.profile {
            profile.guard().ensure_active()?;
        }
        let owner = self.owner(io).await?;
        if let Some(profile) = &self.profile {
            let (edition, major) = owner.release();
            profile.check_release(edition, major)?;
        }
        let instance_generation = if matches!(owner, Identity::Instance(_)) {
            Some(
                io.connection_generation()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| CollectionStop::SourceUnavailable.error())?,
            )
        } else {
            None
        };
        let held = HeldSubject::new(&owner, self.profile.as_ref()).with_instance_generation(instance_generation);
        let (from, _) = held.clock(io).await?;
        if let Some(profile) = &self.profile {
            let context = owner.read_context(&from, &from)?;
            profile.guard().bind_server(&context, owner.unplaced().as_ref(), io.connection_generation())?;
        }
        let (coverage, rows) = self.family(io, &owner, &held).await?;
        held.check(io)?;
        let (until, pool) = if let Identity::PoolCurrent(before) = &owner {
            let after = before.recheck(io).await?;
            if !before.confirms(&after, &from) {
                return Err(CollectionStop::SourceChanged.error());
            }
            (
                after.point.observed_at.clone(),
                Some(MssqlPoolCurrentAuthority {
                    before: before.point.clone(),
                    after: after.point,
                    native: None,
                    process: after.process,
                }),
            )
        } else {
            (held.clock(io).await?.0, None)
        };
        held.check(io)?;
        if !owner.accepts_observation_bounds(&from, &until) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = owner.read_context(&from, &until)?;
        let coverage = coverage.of_unknown_run(owner.unplaced().as_ref());
        self.observed = Some(Original { owner, context: context.clone(), instance_generation });
        Ok(CounterFrame { context, pool, coverage, rows })
    }
    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        if let Some(profile) = &self.profile {
            profile.guard().ensure_active()?;
        }
        let original = self.observed.as_ref().ok_or_else(invalid_data)?;
        HeldSubject::new(&original.owner, self.profile.as_ref())
            .with_instance_generation(original.instance_generation)
            .check(io)?;
        let (after, final_at) = if original.instance_generation.is_some() {
            original.owner.recheck_clock(io, &self.host, self.port).await?
        } else {
            (original.owner.recheck(io, &self.host, self.port).await?, None)
        };
        let until = &original.context.observed_until;
        let confirmed = original.owner.confirmed_by(&after, until)
            && original.instance_generation.is_none_or(|generation| {
                io.connection_generation() == Some(generation)
                    && final_at.as_deref().is_some_and(|at| ObservationBounds::new(until, at).is_some())
            });
        if confirmed && let Some(profile) = &self.profile {
            let final_context =
                after.read_context(&original.context.observed_from, final_at.as_deref().unwrap_or(until))?;
            profile.guard().verify_server(&final_context, after.unplaced().as_ref(), io.connection_generation())?;
        }
        Ok(confirmed)
    }
}

#[cfg(test)]
mod tests;
