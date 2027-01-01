//! Source selection, observation and coverage for one PostgreSQL scan. Sessions are
//! borrowed from the driver, which joins the independent groups and confirms shutdown.
use super::{
    catalog::{Listed, columns, foreign_keys, indexes, settings, tables},
    checked::CheckedAnswers,
    native, operations, pressure, signals, sources, timescale,
    workload::{self, CollectedWorkload, WorkloadPlanner},
};
use crate::{
    family::quote_ident_for,
    probe::{Probe, StatementsAccess},
    scan::{
        PostgresAcquisition, PostgresScan, PostgresWorkload, ScanCatalog, pressure::ScanPressure, statement_io_waits,
    },
    settings::cohort::PostgresSettingsRead,
    timescale::jobs::acquisition::SettledJobs,
};
use culprit_check_kit::workload_family::families_left_out;
use culprit_model::{
    Bounded, Capability, Coverage, Environment, PostureSnapshot, QueryFamilyGrouping, Result, SnapshotBase,
    SnapshotBaseFields, UtcInstant,
    catalog::{ColumnInfo, ForeignKey, IndexStat, Setting, StatisticsInfo, TableStat},
    error::Held,
    snapshot_options::SnapshotOptions,
    workload::QueryFamily,
};
use culprit_postgres_portable::ID;
use culprit_protocol::text_query::{QueryRead, query_one};
use std::time::Instant;

pub struct Scan<'a> {
    pub connection: &'a str,
    pub environment: Environment,
    pub host: &'a str,
    pub port: u16,
    pub started: Instant,
    pub probe: Probe,
    pub options: &'a SnapshotOptions,
}

pub struct CatalogReads {
    tables: Result<Listed<TableStat>>,
    indexes: Result<Listed<IndexStat>>,
    foreign_keys: Result<Bounded<ForeignKey>>,
    columns: Result<Bounded<ColumnInfo>>,
}

pub struct ServerReads {
    settings: Result<native::settings::CollectedSettings>,
    pressure: (ScanPressure, Coverage),
    posture: PostureSnapshot,
}

pub struct Observations {
    pub workload: Result<Option<CollectedWorkload>>,
    pub schema: Result<CatalogReads>,
    pub server: Result<ServerReads>,
    pub allocations: native::memory::Observation,
    /// The rows that a check looks at as they are.
    pub checked: CheckedAnswers,
}

#[derive(Default)]
struct Statements {
    workload: Option<PostgresWorkload>,
    families: Vec<QueryFamily>,
    io_ms: f64,
}

impl Statements {
    fn record(read: Result<Option<CollectedWorkload>>, probe: &Probe, coverage: &mut Coverage) -> Result<Self> {
        if let StatementsAccess::Usable { info, .. } = &probe.statements {
            match info {
                Ok(Some(_)) => coverage.completed(&sources::STATEMENT_RESET, 1),
                Ok(None) => {}
                Err(error) => coverage.source_failed(&sources::STATEMENT_RESET, error),
            }
        }
        let statements = match read {
            Ok(Some(collected)) => Self::collected(collected, coverage),
            Ok(None) => {
                coverage.recorded(
                    &sources::STATEMENTS,
                    culprit_model::SourceState::Unavailable,
                    culprit_model::message!("provider.postgres.coverage.statements_unavailable"),
                );
                Self::default()
            }
            Err(error) if workload::stops_scan(&error) => return Err(error),
            Err(error) => {
                coverage.source_failed(&sources::STATEMENTS, &error);
                Self::default()
            }
        };
        if !probe.privileged && probe.statements_usable() {
            coverage.partial(
                &sources::STATEMENTS,
                culprit_model::message!(
                    "provider.postgres.coverage.statements_hidden",
                    user = quote_ident_for(probe.owner.spec(), &probe.user).unwrap_or_else(|_| "…".to_owned())
                ),
            );
        }
        Ok(statements)
    }

    fn collected(collected: CollectedWorkload, coverage: &mut Coverage) -> Self {
        let CollectedWorkload { workload, families, plan_note, plans_withheld, io_ms } = collected;
        coverage.completed(&sources::STATEMENTS, workload.queries.len());
        let families = coverage.read_rows(&sources::QUERY_FAMILIES, families).unwrap_or_default();
        let copies = families.iter().map(|family| family.variants);
        if let Some(reason) = families_left_out(QueryFamilyGrouping::NormalizedValueLists, copies) {
            coverage.partial(&sources::QUERY_FAMILIES, reason);
        }
        if let Some(message) = plan_note {
            coverage.note("plans", message);
        }
        if let Some(error) = plans_withheld {
            let mut missing = culprit_model::MissingCapability::new(Capability::QueryPlans, error.message_source());
            if let Some(hint) = error.hint_source() {
                missing = missing.with_fix(hint);
            }
            coverage.lost_capability(missing);
        } else if workload.queries.iter().all(|query| query.plan.is_none()) {
            coverage.withdraw(Capability::QueryPlans);
        }
        Self { workload: Some(workload), families, io_ms }
    }
}

impl CatalogReads {
    fn record(read: Result<Self>, coverage: &mut Coverage) -> ScanCatalog {
        let Self { tables, indexes, foreign_keys, columns } = match read {
            Ok(rows) => rows,
            Err(error) => {
                // A failed shared connection applies to each of its sources.
                for source in [&sources::TABLES, &sources::INDEXES, &sources::FOREIGN_KEYS, &sources::COLUMNS] {
                    coverage.source_failed(source, &error);
                }
                return ScanCatalog::default();
            }
        };
        let tables = sized(&sources::TABLES, tables, coverage);
        let statistics = tables
            .iter()
            .map(|t| StatisticsInfo {
                schema: t.schema.clone(),
                table: t.name.clone(),
                name: t.name.clone(),
                last_updated: t.last_analyze.clone(),
                rows: t.rows,
                rows_sampled: None,
                modifications: t.modifications_since_analyze,
                auto_created: false,
            })
            .collect();

        ScanCatalog {
            tables,
            indexes: sized(&sources::INDEXES, indexes, coverage),
            foreign_keys: coverage.read_bounded(&sources::FOREIGN_KEYS, foreign_keys).unwrap_or_default(),
            columns: coverage.read_bounded(&sources::COLUMNS, columns).unwrap_or_default(),
            statistics,
            ..Default::default()
        }
    }
}

/// The rows of `source`. That their sizes are estimates is a gap of its own: nothing else in the rows is in doubt.
fn sized<T>(source: &culprit_model::Source, read: Result<Listed<T>>, coverage: &mut Coverage) -> Vec<T> {
    let mut part = None;
    let rows = read.map(|Listed { rows, estimated, lacks }| {
        part = lacks;
        match estimated {
            None => coverage.completed(&sources::SIZES, rows.len()),
            Some(error) => coverage.partial(
                &sources::SIZES,
                culprit_model::message!("provider.postgres.coverage.sizes_estimated", error = error.message_source()),
            ),
        }
        rows
    });
    let rows = coverage.read_rows(source, rows).unwrap_or_default();
    if let Some(part) = part {
        coverage.lacks(source, rows.len(), part);
    }
    rows
}

#[derive(Default)]
struct ServerEvidence {
    settings: Vec<Setting>,
    native_settings: Option<Box<PostgresSettingsRead>>,
    pressure: Option<ScanPressure>,
    posture: PostureSnapshot,
}

impl ServerEvidence {
    fn record(read: Result<ServerReads>, coverage: &mut Coverage) -> Self {
        let ServerReads { settings, pressure: (pressure, observed), posture } = match read {
            Ok(rows) => rows,
            Err(error) => {
                coverage.sources_failed(sources::MISC, &error);
                return Self::default();
            }
        };
        coverage.merge(observed);
        let mut evidence = Self { pressure: Some(pressure), posture, ..Self::default() };
        match settings {
            Ok(settings) => {
                evidence.settings = coverage.read_rows(&sources::SETTINGS, Ok(settings.values)).unwrap_or_default();
                evidence.posture.page_checksums = crate::settings::page_checksums(&evidence.settings);
                if let Some(error) = settings.failure {
                    coverage.source_failed(&sources::SETTINGS, &error);
                }
                evidence.native_settings = Some(Box::new(settings.read));
            }
            Err(error) => coverage.source_failed(&sources::SETTINGS, &error),
        }
        evidence
    }

    fn record_allocations(&mut self, observation: native::memory::Observation, coverage: &mut Coverage) {
        let (counters, observed) = observation;
        coverage.merge(observed);
        if let Some(counters) = counters {
            self.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(counters);
        }
    }

    fn record_standby(&mut self, standby: bool) {
        // A standby's usage counters reflect its own reads alongside the primary's history.
        if standby {
            self.settings.push(Setting {
                name: culprit_model::catalog::REPLICA_SETTING.into(),
                value: "standby".into(),
                default_value: None,
                scope: "server".into(),
            });
        }
    }
}

impl Scan<'_> {
    pub async fn workload(
        &self,
        reader: &mut impl QueryRead,
        planner: &impl WorkloadPlanner,
    ) -> Result<Option<CollectedWorkload>> {
        workload::collect_workload(planner, reader, &self.probe, self.options).await
    }

    pub async fn catalog(&self, reader: &mut impl QueryRead) -> CatalogReads {
        CatalogReads {
            tables: tables(reader, self.probe.version_num).await,
            indexes: indexes(reader, &self.probe).await,
            foreign_keys: foreign_keys(reader).await,
            columns: columns(reader, self.probe.version_num).await,
        }
    }

    pub async fn server(&self, client: &mut impl QueryRead) -> ServerReads {
        let probe = &self.probe;
        let target = culprit_model::DatabaseIdentity::server(ID, &probe.database, self.host, self.port, None);
        let settings = settings(client, self.host, self.port).await;
        // Each read has its own gap. A session that couldn't connect or settle refuses them without sending anything.
        let (pressure, mut coverage) = pressure::collect(client, probe, target).await;
        let unencrypted_sessions =
            if probe.privileged && crate::probe::unencrypted_sessions_supported(probe.version_num) {
                coverage.read(&sources::UNENCRYPTED_SESSIONS, unencrypted_sessions(client, probe.version_num).await)
            } else {
                None
            };
        let auditing_enabled = if probe.version_num >= crate::audit_trail::MIN_VERSION {
            coverage.read(&sources::AUDIT_TRAIL, crate::audit_trail::read(client).await)
        } else {
            None
        };
        let posture = PostureSnapshot { unencrypted_sessions, auditing_enabled, ..Default::default() };
        ServerReads { settings, pressure: (pressure, coverage), posture }
    }

    pub async fn allocations(
        &self,
        read: impl std::future::Future<Output = native::memory::Observation>,
    ) -> native::memory::Observation {
        let message = if !self.options.collect_shared_resources {
            culprit_model::message!("provider.shared_resources.not_requested")
        } else if !native::memory::supported(self.probe.version_num) {
            culprit_model::message!("provider.postgres.shared_memory_allocations.unavailable_version")
        } else {
            return read.await;
        };
        let mut coverage = Coverage::default();
        coverage.not_applicable(&sources::SHARED_MEMORY_ALLOCATIONS, message);
        (None, coverage)
    }

    pub async fn finish(
        self,
        primary: &mut impl QueryRead,
        observations: Observations,
        jobs: impl std::future::Future<Output = SettledJobs>,
    ) -> Result<PostgresScan> {
        let Self { probe, connection, environment, host, port, options, started } = self;
        let mut server = probe.server_info();
        // What the sources could read, starting from what the probe found (`culprit_model::Coverage`).
        let mut coverage =
            Coverage::with(std::mem::take(&mut server.capabilities), std::mem::take(&mut server.missing));
        if options.collect_request_memory {
            coverage.request_memory_unavailable_in(probe.owner.label());
        }

        let Statements { mut workload, families, io_ms } =
            Statements::record(observations.workload, &probe, &mut coverage)?;
        let mut catalog = CatalogReads::record(observations.schema, &mut coverage);
        let mut evidence = ServerEvidence::record(observations.server, &mut coverage);
        evidence.record_allocations(observations.allocations, &mut coverage);
        evidence.record_standby(probe.standby);
        let checked = observations.checked.record(&mut coverage);
        let waits_out = statement_io_waits(io_ms);
        if waits_out.is_empty() {
            coverage.withdraw(Capability::WaitStats);
        } else {
            coverage.delivered(Capability::WaitStats);
        }
        let (mut notes, mut sources, mut closed) = (Vec::new(), Vec::new(), Vec::new());
        coverage.apply_to(&mut server, &mut notes, &mut sources, &mut closed);

        let io = &mut *primary;
        let withheld =
            native::catalog::Withheld::read(move |sql, limit| async move { io.query(&sql, limit).await }).await;
        let held = |right: &str| withheld.as_ref().map_or(Held::NotKnown, |withheld| withheld.held(right));

        let (mut operational, operations_coverage) =
            operations::collect(primary, probe.version_num, &server.database).await;
        operations_coverage.seen_with(held).apply_to(&mut server, &mut notes, &mut sources, &mut closed);
        let signal_coverage = signals::collect(
            primary,
            &probe,
            &mut catalog,
            &mut workload,
            &mut evidence.settings,
            &mut evidence.pressure,
        )
        .await;
        signal_coverage.seen_with(held).apply_to(&mut server, &mut notes, &mut sources, &mut closed);
        let timescale_coverage =
            timescale::collect(primary, &probe, &mut catalog, &mut operational, &mut workload).await;
        timescale_coverage.apply_to(&mut server, &mut notes, &mut sources, &mut closed);
        let jobs = if options.collect_native_failures { Some(jobs.await) } else { None };
        let identity = culprit_model::DatabaseIdentity::server(ID, &server.database, host, port, None);
        let (pressure, native_pressure) =
            evidence.pressure.map_or((None, None), |pressure| (Some(pressure.base), Some(pressure.native)));
        let base = SnapshotBase::assemble(
            SnapshotBaseFields {
                id: probe.now.replace(['-', ':'], ""),
                connection: connection.into(),
                environment,
                taken_at: UtcInstant::parse(&probe.now)?,
                duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                server,
                identity: Some(identity),
                runtime_populations: None,
                workload: None,
                query_families: families,
                tables: catalog.tables,
                indexes: catalog.indexes,
                columns: catalog.columns,
                foreign_keys: catalog.foreign_keys,
                missing_indexes: Vec::new(),
                statistics: catalog.statistics,
                constraints: catalog.constraints,
                histograms: None,
                settings: evidence.settings,
                waits: waits_out,
                resources: Vec::new(),
                pressure,
                deadlocks: None,
                evictions_before: None,
                sizes_before: None,
                scan_request: None,
                notes,
                sources,
                closed,
            },
            Coverage::default(),
        )?;
        let input =
            PostgresAcquisition::new(base, catalog.hypertables, evidence.native_settings, operational, checked)?;
        Ok(PostgresScan { input, workload, pressure: native_pressure, posture: evidence.posture, jobs })
    }
}

async fn unencrypted_sessions(client: &mut impl QueryRead, version_num: u32) -> Result<u64> {
    let row = query_one(client, &crate::probe::unencrypted_sessions_sql(version_num)).await?;
    let count = row.map(|row| row.unsigned_text("unencrypted_sessions")).transpose()?.flatten();
    count.and_then(|count| count.parse().ok()).ok_or_else(native::invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::{StatementInfo, decode_probe, statements_relation};
    use culprit_model::coverage::{SourceState, source_outcome};
    use culprit_protocol::{
        CollectionStop,
        text_query::{Row, scripted::Reader},
    };

    struct NoPlans;

    #[async_trait::async_trait]
    impl WorkloadPlanner for NoPlans {
        async fn plan<R: QueryRead>(&self, _: &mut R, _: &str, _: u32, _: bool) -> Result<String> {
            unreachable!("no statement was listed")
        }
    }

    #[tokio::test]
    async fn an_unread_statement_reset_leaves_the_statements_whole() {
        let owner = crate::reads::fixture_owner();
        let mut probe = decode_probe(&Row::from_fields([]), "db.example.com", owner).probe;
        (probe.version_num, probe.privileged) = (140_000, true);
        let relation = || statements_relation("public", owner.spec()).unwrap();
        let known =
            StatementInfo { reset_at: UtcInstant::parse("2026-10-01T00:00:00Z").unwrap(), eviction_rounds: None };
        for (info, state) in [
            (Ok(Some(known)), Some(SourceState::Collected)),
            (Ok(None), None),
            (Err(CollectionStop::TimedOut.error()), Some(SourceState::Unavailable)),
        ] {
            probe.statements = StatementsAccess::Usable { relation: relation(), info, parallel_workers: false };
            let mut reader = Reader { replies: vec![Ok(vec![]); 4].into(), ..Reader::default() };
            let read = workload::collect_workload(&NoPlans, &mut reader, &probe, &SnapshotOptions::default()).await;
            let mut coverage = Coverage::default();
            Statements::record(read, &probe, &mut coverage).unwrap();
            let outcomes = coverage.outcomes();
            let state_of = |source: &culprit_model::Source| source_outcome(&outcomes, source.name).map(|o| o.state);
            assert_eq!(state_of(&sources::STATEMENT_RESET), state);
            assert_eq!(state_of(&sources::STATEMENTS), Some(SourceState::Empty));
        }
    }

    /// Exact sizes wait for a lock. Without them the rows stay, and the scan says that their sizes are estimates.
    #[tokio::test]
    async fn sizes_that_are_only_estimates_are_a_gap_of_their_own() {
        let mut probe = decode_probe(&Row::from_fields([]), "", crate::reads::fixture_owner()).probe;
        probe.version_num = 160_000;
        let late = || Err(CollectionStop::TimedOut.error());
        let none = || Ok(vec![]);
        // The reads in their order: tables, their estimate if the first one was late, indexes and their exact sizes.
        for (replies, states) in [
            (vec![none(), none(), none()], [Some(SourceState::Empty); 3]),
            (
                vec![late(), none(), none(), none()],
                [Some(SourceState::Partial), Some(SourceState::Empty), Some(SourceState::Empty)],
            ),
            (
                vec![none(), none(), late()],
                [Some(SourceState::Partial), Some(SourceState::Empty), Some(SourceState::Empty)],
            ),
            (
                vec![none(), late()],
                [Some(SourceState::Empty), Some(SourceState::Empty), Some(SourceState::Unavailable)],
            ),
            (vec![late(), late(), late()], [None, Some(SourceState::Unavailable), Some(SourceState::Unavailable)]),
        ] {
            let mut reader = Reader { replies: replies.into(), ..Reader::default() };
            let mut coverage = Coverage::default();
            sized(&sources::TABLES, tables(&mut reader, probe.version_num).await, &mut coverage);
            sized(&sources::INDEXES, indexes(&mut reader, &probe).await, &mut coverage);
            assert!(reader.replies.is_empty());
            let outcomes = coverage.outcomes();
            let state = |source: &culprit_model::Source| source_outcome(&outcomes, source.name).map(|o| o.state);
            assert_eq!([&sources::SIZES, &sources::TABLES, &sources::INDEXES].map(state), states);
        }
    }

    /// Then no check takes an index that isn't in the list for one that doesn't exist.
    #[test]
    fn a_list_without_room_for_all_says_how_many_there_are() {
        let mut coverage = Coverage::default();
        let lacks = Some(culprit_model::coverage::SourcePart::FirstRows { of: Some(12_000) });
        let cut = Listed { rows: vec!["large", "old"], estimated: None, lacks };
        assert_eq!(sized(&sources::INDEXES, Ok(cut), &mut coverage), ["large", "old"]);
        let outcomes = coverage.outcomes();
        let list = source_outcome(&outcomes, sources::INDEXES.name).unwrap();
        let said = "Only the first 2 of the 12,000 rows of indexes were read. One read takes no more.";
        assert_eq!((list.state, list.reason.as_ref().unwrap().text()), (SourceState::Partial, said));
    }

    /// A read of the settings that ran out of time leaves the server's other reads to answer for themselves.
    #[tokio::test]
    async fn unread_settings_leave_the_other_reads_of_the_server() {
        let mut probe = decode_probe(&Row::from_fields([]), "", crate::reads::fixture_owner()).probe;
        (probe.version_num, probe.privileged) = (160_000, true);
        let options = SnapshotOptions::default();
        let environment = Environment::Local;
        let scan = Scan {
            connection: "",
            environment,
            host: "",
            port: 5432,
            started: Instant::now(),
            probe,
            options: &options,
        };
        let mut replies = vec![Err(CollectionStop::TimedOut.error())];
        replies.extend(vec![Ok(vec![]); 30]);
        let mut reader = Reader { replies: replies.into(), ..Reader::default() };
        let read = scan.server(&mut reader).await;
        let mut coverage = Coverage::default();
        ServerEvidence::record(Ok(read), &mut coverage);
        let outcomes = coverage.outcomes();
        let state = |source: &culprit_model::Source| source_outcome(&outcomes, source.name).map(|o| o.state);
        assert_eq!(state(&sources::SETTINGS), Some(SourceState::Unavailable));
        for source in [&sources::CHECKPOINTS, &sources::CONNECTIONS] {
            assert_eq!(state(source), Some(SourceState::Collected), "{}", source.name);
        }
    }

    /// Its server withholds these. Everything else is empty.
    struct Login(Option<&'static str>);

    #[async_trait::async_trait]
    impl QueryRead for Login {
        async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
            if sql != crate::family::catalog::withheld_sql() {
                return Ok(vec![]);
            }
            let Some(withheld) = self.0 else { return Err(CollectionStop::TimedOut.error()) };
            let told = |kind| (String::from(kind), Some(if kind == withheld { "t" } else { "f" }.into()));
            Ok(vec![Row::from_fields(["tables", "filtered", "sequences"].map(told))])
        }
    }

    /// No sequence near its end and no bloated table would be good news, if the login could see all of them.
    #[tokio::test]
    async fn an_empty_list_of_a_login_that_may_not_see_everything_is_no_proof() {
        use SourceState::{Collected, Empty, Partial};
        for (withheld, bloat, sequences) in [
            (Some(""), Collected, Empty),
            (Some("tables"), Partial, Empty),
            (Some("filtered"), Partial, Empty),
            (Some("sequences"), Collected, Partial),
            (None, Partial, Partial),
        ] {
            let mut probe = decode_probe(&Row::from_fields([]), "", crate::reads::fixture_owner()).probe;
            (probe.version_num, probe.privileged) = (160_000, true);
            (probe.now, probe.database) = ("2026-12-27T00:00:00Z".into(), "shop".into());
            let options = SnapshotOptions::default();
            let scan = Scan {
                connection: "",
                environment: Environment::Local,
                host: "localhost",
                port: 5432,
                started: Instant::now(),
                probe,
                options: &options,
            };
            let late = || CollectionStop::TimedOut.error();
            let read = Observations {
                workload: Ok(None),
                schema: Err(late()),
                server: Err(late()),
                allocations: (None, Coverage::default()),
                checked: CheckedAnswers::default(),
            };
            let jobs = async { unreachable!("nobody asked for the jobs") };
            let scan = scan.finish(&mut Login(withheld), read, jobs).await.unwrap();
            let outcomes = &scan.input.base().fields().sources;
            let state = |source: &culprit_model::Source| source_outcome(outcomes, source.name).unwrap().state;
            assert_eq!(state(&sources::BLOAT_ESTIMATE), bloat, "{withheld:?}");
            assert_eq!(state(&sources::SEQUENCE_CAPACITY), sequences, "{withheld:?}");
        }
    }

    #[tokio::test]
    async fn a_statement_read_that_ran_out_of_time_is_a_gap_and_a_cancelled_one_ends_the_scan() {
        let probe = decode_probe(&Row::from_fields([]), "", crate::reads::fixture_owner()).probe;
        for (stop, ends) in [
            (CollectionStop::TimedOut, false),
            (CollectionStop::Cancelled, true),
            (CollectionStop::CancellationUnconfirmed, true),
        ] {
            let mut coverage = Coverage::default();
            let read = Statements::record(Err(stop.error()), &probe, &mut coverage);
            assert_eq!(read.is_err(), ends);
            let outcome = coverage.outcomes().iter().find(|o| o.source == sources::STATEMENTS.name).map(|o| o.state);
            assert_eq!(outcome, (!ends).then_some(SourceState::Unavailable));
        }
    }

    async fn server_queries(version: u32, privileged: bool) -> Vec<String> {
        let mut probe = decode_probe(&Row::from_fields([]), "", crate::reads::fixture_owner()).probe;
        (probe.version_num, probe.privileged) = (version, privileged);
        let options = SnapshotOptions::default();
        let scan = Scan {
            connection: "",
            environment: Environment::Local,
            host: "",
            port: 5432,
            started: Instant::now(),
            probe,
            options: &options,
        };
        let mut reader = Reader { replies: vec![Ok(vec![]); 40].into(), ..Reader::default() };
        scan.server(&mut reader).await;
        reader.calls
    }

    #[tokio::test]
    async fn audit_settings_are_queried_from_version_9_5_even_without_full_session_visibility() {
        for (version, supported) in [(90_499, false), (90_500, true), (160_000, true)] {
            let queries = server_queries(version, false).await;
            assert_eq!(queries.iter().any(|sql| sql == crate::audit_trail::SQL), supported, "{version}");
        }
    }

    #[tokio::test]
    async fn only_a_login_that_sees_every_session_counts_the_unencrypted_ones() {
        for privileged in [true, false] {
            let queries = server_queries(160_000, privileged).await;
            let count = crate::probe::unencrypted_sessions_sql(160_000);
            assert_eq!(queries.iter().filter(|sql| **sql == count).count(), usize::from(privileged));
        }
    }

    #[tokio::test]
    async fn a_count_of_unencrypted_sessions_is_one_number_or_an_error() {
        let row = |count: Option<&str>| Row::from_fields([("unencrypted_sessions".into(), count.map(Into::into))]);
        for (reply, count) in [
            (Ok(vec![row(Some("0"))]), Some(0)),
            (Ok(vec![row(Some("3"))]), Some(3)),
            (Ok(vec![row(None)]), None),
            (Ok(vec![]), None),
            (Err(CollectionStop::TimedOut.error()), None),
        ] {
            let mut reader = Reader { replies: [reply].into(), ..Reader::default() };
            assert_eq!(unencrypted_sessions(&mut reader, 160_000).await.ok(), count);
        }
    }

    #[tokio::test]
    async fn statement_families_are_recorded_as_they_were_read() {
        let owner = crate::reads::fixture_owner();
        let mut probe = decode_probe(&Row::from_fields([]), "db.example.com", owner).probe;
        probe.version_num = 130_000;
        probe.privileged = true;
        probe.statements = StatementsAccess::Usable {
            relation: statements_relation("public", owner.spec()).unwrap(),
            info: Ok(None),
            parallel_workers: false,
        };
        let families = |count: usize| {
            let family = |n: usize| {
                Row::from_fields(
                    [("key", n.to_string()), ("variants", "5".into())].map(|(name, value)| (name.into(), Some(value))),
                )
            };
            Ok((0..count).map(family).collect::<Vec<_>>())
        };
        for (families, state) in [
            (families(0), SourceState::Empty),
            (families(15), SourceState::Collected),
            (families(16), SourceState::Partial),
            (Err(CollectionStop::TimedOut.error()), SourceState::Unavailable),
        ] {
            let replies = [Ok(vec![]), Ok(vec![]), Ok(vec![]), families];
            let mut reader = Reader { replies: replies.into(), ..Reader::default() };
            let read = workload::collect_workload(&NoPlans, &mut reader, &probe, &SnapshotOptions::default()).await;
            let mut coverage = Coverage::default();
            assert!(Statements::record(read, &probe, &mut coverage).unwrap().workload.is_some());
            let (_, _, _, outcomes) = coverage.into_parts();
            assert_eq!(source_outcome(&outcomes, sources::QUERY_FAMILIES.name).unwrap().state, state);
        }
    }
}
