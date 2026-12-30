//! Keep each replication frame and its optional Azure witness under one original owner.
use super::{authority, azure_state, hyperscale, native::guarded_sql};
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::local_source::Detail;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Cost, DeclaredRecipe, Hidden, Lacking, OwnRead, PartWithRights, ReadId, Recipe, Repeats, WithoutRights,
};
use crate::replication::ReplicationFrame;
use crate::replication::hyperscale::MSSQL_HYPERSCALE_REPLICAS_SOURCE;
use crate::replication::samples::MSSQL_AZURE_REPLICA_STATE_SOURCE;
use crate::replication::{AvailabilityColumns, GEO, LAYOUT, availability_sql, hyperscale_sql};
use crate::rights;
use crate::safety::{Admission, DeclaredSql, snapshot::under_load};
use crate::session::FrozenRequest;
use crate::session::Opening;
use crate::sources;
use crate::{
    local_source::Context,
    row::invalid_data,
    session::{ReadError, SqlServerSession},
};
use culprit_model::{Result, error::ReadStep, time::ObservationBounds};
use culprit_protocol::{CollectionBudget, CollectionStop, DatasetFields, RecipePurpose, recipes::RecipeSubject};

/// How far the copies of a database are behind, and whether they are still in step.
pub struct Replication;

impl DeclaredRecipe for Replication {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.replication"),
        version: 5,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[PartWithRights {
            rights: rights::AVAILABILITY_NAMES,
            hides: FROM_THE_CATALOG,
            lacks: &[
                Lacking::RowsOf(sources::AVAILABILITY_GROUP_STATE.name),
                Lacking::Field("native_name"),
                Lacking::Field("mode"),
                Lacking::Field("native_mode"),
                Lacking::Field("group"),
                Lacking::Field("replica"),
            ],
        }],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::AsForEveryEngine,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| Ok(under_load(statements())),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::recorded()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "native_role": "PRIMARY", "partner_database": "shop", "lag_seconds": "3" })
    }
}

/// What comes from the two catalog views. The rest comes from the state views, which want another right.
pub(crate) const FROM_THE_CATALOG: &[Hidden] = &[
    Hidden::Column("native_name"),
    Hidden::Column("mode"),
    Hidden::Column("native_mode"),
    Hidden::Column("group_catalog_id"),
    Hidden::Column("group_name"),
    Hidden::Column("group_failure_condition_level"),
    Hidden::Column("group_health_check_timeout_ms"),
    Hidden::Column("group_automated_backup_preference"),
    Hidden::Column("group_native_automated_backup_preference"),
    Hidden::Column("group_is_distributed"),
    Hidden::Column("group_is_basic"),
    Hidden::Column("group_dtc_support"),
    Hidden::Column("group_database_failover"),
    Hidden::Column("group_cluster_type"),
    Hidden::Column("group_native_cluster_type"),
    Hidden::Column("group_required_secondaries"),
    Hidden::Column("group_configuration_sequence"),
    Hidden::Column("replica_catalog_id"),
    Hidden::Column("replica_failover_mode"),
    Hidden::Column("replica_native_failover_mode"),
    Hidden::Column("replica_session_timeout_seconds"),
    Hidden::Column("replica_primary_role_allow_connections"),
    Hidden::Column("replica_native_primary_role_allow_connections"),
    Hidden::Column("replica_secondary_role_allow_connections"),
    Hidden::Column("replica_native_secondary_role_allow_connections"),
    Hidden::Column("replica_seeding_mode"),
    Hidden::Column("replica_native_seeding_mode"),
    Hidden::Column("replica_endpoint_url"),
    Hidden::Column("replica_read_only_routing_url"),
    Hidden::Column("replica_read_write_routing_url"),
    Hidden::Column("replica_backup_priority"),
    Hidden::Column("replica_created_without_offset"),
    Hidden::Column("replica_modified_without_offset"),
];

/// Each platform has its own sources, and a capture names only those.
impl OwnRead for Replication {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Replication);
    const SOURCES: &'static [&'static str] = &[
        sources::AVAILABILITY_GROUP_STATE.name,
        sources::GEO_REPLICATION_LINKS.name,
        MSSQL_HYPERSCALE_REPLICAS_SOURCE,
        MSSQL_AZURE_REPLICA_STATE_SOURCE,
    ];
    const READER: Reader = Reader::Replication;
}

/// What the newest server says about its availability groups.
pub(crate) const ALL_AVAILABILITY_COLUMNS: AvailabilityColumns = AvailabilityColumns {
    lag: true,
    primary_role: true,
    distributed: true,
    basic: true,
    dtc: true,
    database_failover: true,
    cluster: true,
    required_secondaries: true,
    sequence: true,
    seeding: true,
    read_write_routing: true,
};

/// Two of them carry the number of the database. Here it's the first one.
fn statements() -> Vec<String> {
    [
        LAYOUT.to_owned(),
        GEO.to_owned(),
        availability_sql(AvailabilityColumns::default()),
        availability_sql(ALL_AVAILABILITY_COLUMNS),
        authority::layout_sql(),
        azure_state::sql(1),
        hyperscale_sql(hyperscale::MAX_TOPOLOGY_ROWS + 1, 1),
    ]
    .iter()
    .map(|sql| guarded_sql(sql))
    .collect()
}

// Worst-case MI: 3 initial + 1 pressure + 2 AG + 1 geo + 3 frame recheck + 3 final.
// Azure HS: 2 initial + 1 pressure + 1 geo + 1 layout + 1 topology + 1 frame + 1 final + 1 topology final = 9 (+1 local-state data query when that native layout is available).
const MAX_READER_QUERIES: u32 = 13;

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        max_snapshot_rows: crate::replication::reads::MAX_REPLICAS as u32,
        max_queries: MAX_READER_QUERIES,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::upper_limits()
    })
}

pub struct Capture {
    limit: usize,
    host: String,
    port: u16,
    original: Option<Observation>,
}

struct Observation {
    owner: Context,
    observed_until: String,
    witness: Option<crate::replication::reads::authority::Witness>,
}

/// How the selected database is replicated.
#[derive(Clone, Copy)]
pub struct ReplicationRequest;

impl FrozenRequest for ReplicationRequest {
    type Capture = Capture;
    fn capture(self, Opening { budget, host, port, .. }: Opening) -> Result<Capture> {
        Ok(Capture { limit: budget.max_snapshot_rows as usize, host, port, original: None })
    }
}

#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = ReplicationFrame;
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<ReplicationFrame> {
        self.original = None;
        if let Some(guard) = io.read_binding() {
            guard.ensure_active()?;
        }
        io.begin_step(ReadStep::Describe);
        let before = Context::read(io, &self.host, self.port).await?;
        if let Some(guard) = io.read_binding() {
            before.require_server()?;
            if !before.is_qualified() {
                return Err(CollectionStop::SourceChanged.error());
            }
            guard.bind_native(&before.completed(&before)?, io.connection_generation())?;
        }
        // Azure keeps its native pressure fence. This source-specific route does not relax the generic state
        // adapter's platform/role policy, and boxed SQL/MI never parse an Azure-only pressure view here.
        if before.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            crate::resources::reads::admission::admit_resources(io).await.map_err(ReadError::into_error)?;
        } else if io.read_binding().is_some() {
            crate::resources::reads::instance_admission::admit_instance_resources(io)
                .await
                .map_err(ReadError::into_error)?;
        }
        io.begin_step(ReadStep::Page);
        let mut observed = crate::replication::reads::read_selected(io, before.activity.edition, self.limit).await?;
        let (scope, authority) = if before.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            let remaining = observed.remaining(self.limit);
            let scope = crate::replication::reads::authority::scope(&before).ok();
            let (parts, witness) =
                crate::replication::reads::authority::selected(io, &before, scope.as_ref(), remaining).await?;
            observed.parts.extend(parts);
            (scope, witness)
        } else {
            (None, None)
        };
        io.begin_step(ReadStep::Recheck);
        let after = before.recheck(io, &self.host, self.port).await?;
        if io.read_binding().is_some() {
            after.require_server()?;
            if !before.same_source(&after) {
                return Err(CollectionStop::SourceChanged.error());
            }
        }
        let context = before.completed(&after)?;
        let (rows, sources) = observed.into_records(
            before.is_qualified() && after.is_qualified(),
            before.qualification_error.clone().or(after.qualification_error),
        );
        if authority
            .as_ref()
            .is_some_and(|witness| ObservationBounds::new(&witness.observed_at, &context.observed_until).is_none())
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.original =
            Some(Observation { owner: before, observed_until: context.observed_until.clone(), witness: authority });
        Ok(ReplicationFrame { context, scope, rows, sources })
    }

    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        let Observation { owner, observed_until, witness } = self.original.as_ref().ok_or_else(invalid_data)?;
        let after = owner.recheck(io, &self.host, self.port).await?;
        if !owner.same_observed_source(&after) || ObservationBounds::new(observed_until, &after.activity.at).is_none() {
            return Ok(false);
        }
        if let Some(witness) = witness
            && !witness.verify(io, &after).await?
        {
            return Ok(false);
        }
        if let Some(guard) = io.read_binding() {
            if !owner.same_source(&after) {
                return Ok(false);
            }
            guard.verify_final(&owner.completed(&after)?, io.connection_generation())?;
        }
        Ok(true)
    }
}
