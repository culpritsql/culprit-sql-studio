//! Keep each replication frame and its optional Azure witness under one original owner.
use super::{authority, azure_state, hyperscale, native::guarded_sql};
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::local_source::Detail;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Cost, DeclaredRecipe, Hidden, Lacking, OnStandby, OwnRead, PartWithRights, ReadId, Recipe, Repeats, WithoutRights,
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
    dataset::PlainSubject,
    local_source::Context,
    row::invalid_data,
    session::{ReadError, SqlServerSession},
};
use culprit_model::{Result, SourceState, error::ReadStep, time::ObservationBounds};
use culprit_protocol::{
    CollectionBudget, CollectionStop, DatasetFields, NativeReadContext, RecipePurpose, recipes::RecipeSubject,
};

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
        cost: Cost::ApprovedUnmeasured(
            "one statement takes up to 7.8 MB of query memory, and while that is short it has no answer on 2022 and 2025",
        ),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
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
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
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

/// Where the answer belongs, and whether that is known. The replicas of Hyperscale are what one named copy sees. Everything
/// else is about the database, and only one copy of it takes writes. Several others can have the same name.
fn place(before: &Context, after: &Context, is_one_replica: bool) -> Result<(NativeReadContext, bool)> {
    let completed = before.completed(after)?;
    let context = if is_one_replica { completed } else { before.database_read(&completed.observed_until)? };
    let is_known = before.require_database().is_ok() && after.require_database().is_ok();
    let is_placed = is_known && (is_one_replica || context.partition.is_qualified());
    Ok((context, is_placed))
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
            before.require_database()?;
            let hidden = before.unplaced();
            guard.bind_server(&before.completed(&before)?, hidden.as_ref(), io.connection_generation())?;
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
            if !before.same_database(&after) {
                return Err(CollectionStop::SourceChanged.error());
            }
        }
        let (context, is_placed) = place(&before, &after, scope.is_some())?;
        let (rows, mut sources) =
            observed.into_records(is_placed, before.qualification_error.clone().or(after.qualification_error));
        if !is_placed {
            for source in sources.iter_mut().filter(|source| source.state == SourceState::Partial) {
                source.unplaced = before.unplaced();
            }
        }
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
            let hidden = after.unplaced();
            guard.verify_server(&owner.completed(&after)?, hidden.as_ref(), io.connection_generation())?;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        activity::reads::IdentityDetail,
        activity::reads::held::database_context::fixture::{epoch_fields, row},
        capture_recipes::CaptureRead,
        instance::fixture::{epoch, metadata},
        local_source::read_initial,
        replication::reads::fixture::layout,
        resources::reads::history::fixture::instance_pressure_row,
        row::{Val, replace},
        session::scripted::{FakeRead, Pinned},
        test_support::{
            played::{Says, Session, opening_of, take},
            recorded::{OnlyRead, Recorded},
        },
    };
    use culprit_model::ErrorCode;
    use culprit_protocol::SourcePartition;

    async fn owner(tier: &str, role: &str, shows_its_start: bool) -> Context {
        let text = |value: &str| Val::Text(value.into());
        let row = replace(&row(5), &epoch_fields(shows_its_start));
        let row = replace(&row, &[("database_edition", text(tier)), ("updateability", text(role))]);
        let has_a_name = tier == "Hyperscale";
        let row = if has_a_name { row } else { replace(&row, &[("replica_id", Val::Null)]) };
        let mut io = FakeRead::new(vec![Ok(vec![row])]);
        let read = read_initial(&mut io, "fixture.invalid", 1433, IdentityDetail::AzureDatabase, Detail::Authority);
        read.await.unwrap().0
    }

    /// Whether the answer names its copy, and whether its place is known.
    async fn placed(tier: &str, role: &str, shows_its_start: bool, is_one_replica: bool) -> (bool, bool) {
        let owner = owner(tier, role, shows_its_start).await;
        let (context, is_placed) = place(&owner, &owner, is_one_replica).unwrap();
        (context.partition.member().is_some(), is_placed)
    }

    /// How the read ends on a server of its own on which one task waits for a worker, and how many statements it sent.
    async fn on_a_busy_server(mut io: FakeRead) -> (Option<CollectionStop>, usize) {
        let mut capture = Capture { limit: 100, host: "fixture.invalid".into(), port: 1433, original: None };
        let read = crate::session::FrozenDeclaration::observe(&mut capture, &mut io).await;
        (read.err().map(|error| ReadError::Source(error).stop().unwrap()), io.calls.len())
    }

    /// Whoever asks once decides about the load themselves.
    #[tokio::test]
    async fn only_a_read_that_a_collector_repeats_leaves_a_busy_server_alone() {
        let owner = || [vec![metadata()], vec![epoch(100)], vec![row(3)]].map(Ok);
        let busy = replace(&instance_pressure_row(), &[("worker_queue", Val::Int(1))]);
        let repeated = owner().into_iter().chain([Ok(vec![busy])]).collect();
        let repeated = FakeRead::new(repeated).with_binding(Pinned);
        assert_eq!(on_a_busy_server(repeated).await, (Some(CollectionStop::Pressure), 4));
        let once = owner().into_iter().chain([Ok(vec![layout(Val::Int(0), 0)])]).chain(owner()).collect();
        assert_eq!(on_a_busy_server(FakeRead::new(once)).await, (None, 7));
    }

    /// "The server changed" would send somebody to look for a failover.
    #[tokio::test]
    async fn a_repeated_read_names_the_right_that_its_login_lost_on_the_way() {
        let owner = || [vec![metadata()], vec![epoch(100)], vec![row(3)]].map(Ok);
        let lost = [
            Ok(vec![metadata()]),
            Err(crate::session::scripted::refusal(ErrorCode::PermissionDenied, 300)),
            Ok(vec![row(3)]),
        ];
        let replies = owner().into_iter().chain([Ok(vec![instance_pressure_row()])]);
        let replies = replies.chain([Ok(vec![layout(Val::Int(0), 0)])]).chain(lost).collect();
        let mut capture = Capture { limit: 100, host: "fixture.invalid".into(), port: 1433, original: None };
        let mut io = FakeRead::new(replies).with_binding(Pinned);
        let read = crate::session::FrozenDeclaration::observe(&mut capture, &mut io).await;
        assert_eq!(read.err().unwrap().code, ErrorCode::PermissionDenied);
    }

    #[tokio::test]
    async fn an_answer_has_its_place_without_the_start_unless_several_copies_can_have_given_it() {
        for tier in ["GeneralPurpose", "Hyperscale"] {
            for role in ["READ_WRITE", "READ_ONLY"] {
                assert_eq!(placed(tier, role, true, false).await, (true, true), "{tier} {role}");
            }
            assert_eq!(placed(tier, "READ_WRITE", false, false).await, (false, true), "{tier} has one primary");
            assert_eq!(placed(tier, "READ_ONLY", false, false).await, (true, false), "{tier}");
        }
        for role in ["READ_WRITE", "READ_ONLY"] {
            assert_eq!(placed("Hyperscale", role, false, true).await, (true, true), "{role}");
        }
    }

    #[tokio::test]
    async fn an_answer_has_no_place_if_its_server_does_not_say_at_the_end_who_it_is() {
        let before = owner("Hyperscale", "READ_WRITE", true).await;
        let mut after = before.clone();
        after.qualification_error = Some(ErrorCode::PermissionDenied.into());
        for is_one_replica in [true, false] {
            assert!(place(&before, &before, is_one_replica).unwrap().1);
            assert!(!place(&before, &after, is_one_replica).unwrap().1);
        }
    }

    /// The replicas are what one of them sees. Everything else is about the database, whichever copy answers.
    #[tokio::test]
    async fn only_what_one_replica_sees_is_kept_under_its_name() {
        let read = CaptureRead::own::<Replication>();
        let mut sees_others = [0, 0];
        for server in Recorded::of(&read) {
            let taken = take(ReplicationRequest, opening_of(read.limit, &server), &mut Session::new(&server)).await;
            let ReplicationFrame { context, scope, .. } = taken.unwrap().frame;
            sees_others[usize::from(scope.is_some())] += 1;
            if server.product.edition() == 5 {
                assert_eq!(context.partition == SourcePartition::Target, scope.is_none(), "{:?}", server.product);
            }
        }
        assert!(sees_others.iter().all(|servers| *servers > 0), "{sees_others:?}");
    }

    /// Nobody can say of which copy they are. That is no reason for a source that wasn't read or that this server doesn't have.
    #[tokio::test]
    async fn only_rows_without_a_place_say_that_their_server_hid_itself() {
        let read = CaptureRead::own::<Replication>();
        let mut marked = 0;
        for server in Recorded::of(&read).iter().filter(|server| server.product.edition() == 5) {
            let copy = server.read_only(OnlyRead::IsACopy).without_replica_id();
            let hides = epoch_fields(false).into_iter().map(|(column, value)| Says(0..usize::MAX, column, value));
            let mut io = Session::saying(&copy, hides);
            let taken = take(ReplicationRequest, opening_of(read.limit, &copy), &mut io).await.unwrap();
            for source in &taken.frame.sources {
                let has_rows = source.state == SourceState::Partial;
                assert_eq!(source.unplaced.is_some(), has_rows, "{:?}: {source:?}", server.product);
                marked += u32::from(has_rows);
            }
        }
        assert!(marked > 0);
    }
}
