use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    Capability, CounterStart, Coverage, Engine, Environment, Error, ErrorCode, NativeQueryIdentity, Profile, Roster,
    SectionProvenance, ServerInfo, SharedResourceIdentity, SignalScope, SnapshotBase, SnapshotBaseFields, Source,
    SourceState, TelemetryInterval, UtcInstant,
    catalog::{ColumnInfo, ForeignKey, IndexStat, Setting, TableStat},
    catalog_key,
    coverage::sources,
    engine_access::CheckPlans,
    plan::deadlock::RepeatedDeadlock,
    resources::{Pressure, Signal, SignalUnit},
    wait_resources::RepeatedWait,
    workload::{
        PlanVariant, QueryStat, Workload,
        family::{FamilyBasis, FamilyMember, FollowedAs, RecordedPeriod, RecordedWork, StatementFamily, StatementId},
        sampled::SampledHour,
        share::{
            CallPattern, ComparedStatement, ContendedTime, ContendedWait, EarlierHours, FollowedStatement, GrowingWork,
            RankedStatements, RecordedShare, WorkMeasure,
        },
    },
};

use super::{counted_for, profile};
use crate::{
    Contributed, Contributions, Scan, SharedCheck, captured::Captured, engine_policy::AnalysisPolicies,
    evidence::requirements::EvidencePolicy, outlook::EarlierLevels, statements_beside::StatementsBeside,
};

/// Where every table lives unless a test says otherwise.
pub(super) const SCHEMA: &str = "app";
const DATABASE: &str = "orders";

/// Describe a scan, then [`admit`](Self::admit) it the way production does.
#[derive(Clone)]
pub struct ScanFixture {
    pub(super) engine: Engine,
    fields: SnapshotBaseFields,
    outcomes: BTreeMap<&'static str, SourceState>,
    unread: Vec<&'static str>,
    /// How the reader of this engine proves since when the usage of its tables and indexes is counted.
    dates_by: Option<CounterStart>,
}

impl ScanFixture {
    pub const TAKEN_AT: &'static str = "2026-10-11T12:00:00Z";
    pub const WINDOW_START: &'static str = "2026-10-01T12:00:00Z";
    pub const WINDOW_HOURS: f64 = 240.0;

    /// An empty scan of an engine that supports every shared check.
    pub fn healthy() -> Self {
        Self::of(&profile::PROFILE)
    }

    /// The same empty scan of an owner's own engine.
    pub fn of(profile: &'static Profile) -> Self {
        let engine = Roster::new([profile], &[]).unwrap().require(profile.id).unwrap();
        let fields = SnapshotBaseFields {
            id: "00000000-0000-0000-0000-000000000001".into(),
            connection: "fixture".into(),
            environment: Environment::Development,
            taken_at: UtcInstant::parse(Self::TAKEN_AT).unwrap(),
            duration_ms: 10.0,
            server: ServerInfo {
                engine: engine.id(),
                product: "fixture".into(),
                version: "20.0".into(),
                edition: None,
                cloud: None,
                platform: None,
                database: DATABASE.into(),
                database_size_bytes: None,
                started_at: Some(Self::WINDOW_START.into()),
                read_only_session: true,
                capabilities: Vec::new(),
                missing: Vec::new(),
            },
            identity: None,
            runtime_populations: None,
            workload: Some(workload()),
            query_families: Vec::new(),
            tables: Vec::new(),
            indexes: Vec::new(),
            columns: Vec::new(),
            foreign_keys: Vec::new(),
            missing_indexes: Vec::new(),
            statistics: Vec::new(),
            constraints: Vec::new(),
            histograms: None,
            settings: Vec::new(),
            waits: Vec::new(),
            resources: Vec::new(),
            pressure: Some(Pressure {
                signals: Vec::new(),
                oldest_transaction: None,
                files: Vec::new(),
                unlisted_files: Vec::new(),
                replicas: Vec::new(),
                cpus: None,
                numa_nodes: None,
                limits: None,
            }),
            deadlocks: None,
            evictions_before: None,
            sizes_before: None,
            scan_request: None,
            notes: Vec::new(),
            sources: Vec::new(),
            closed: Vec::new(),
        };
        let dates_by = Some(CounterStart::ServerStart);
        Self { engine, fields, outcomes: BTreeMap::new(), unread: Vec::new(), dates_by }
    }

    /// An empty scan of a shipped engine. Whether its reader dates the counters, and how, is for its test to say.
    pub fn shipped(profile: &'static Profile) -> Self {
        Self { dates_by: None, ..Self::of(profile) }
    }

    /// The reader of this engine dates the usage of each table and index: it is counted since the fixture's window began.
    pub fn dating_counters(mut self, by: CounterStart) -> Self {
        self.dates_by = Some(by);
        self
    }

    /// The usage of every table so far was counted for these hours.
    pub fn counted_for(self, hours: f64) -> Self {
        let from = self.dates_by.and_then(|by| counted_for(hours, Self::TAKEN_AT, by));
        self.with(|fields| fields.tables.iter_mut().for_each(|table| table.counted_from.clone_from(&from)))
    }

    /// Change anything the shorter methods don't cover.
    pub fn with(mut self, change: impl FnOnce(&mut SnapshotBaseFields)) -> Self {
        change(&mut self.fields);
        self
    }

    pub fn workload(self, change: impl FnOnce(&mut Workload)) -> Self {
        self.with(|fields| change(fields.workload.get_or_insert_with(workload)))
    }

    /// A small table with a primary key and quiet counters.
    pub fn table(self, name: &str, change: impl FnOnce(&mut TableStat)) -> Self {
        let mut row = table(name);
        row.counted_from = self.dates_by.and_then(|by| counted_for(Self::WINDOW_HOURS, Self::TAKEN_AT, by));
        change(&mut row);
        self.with(|fields| fields.tables.push(row))
    }

    /// A small index that the workload uses.
    pub fn index(self, table: &str, name: &str, columns: &[&str], change: impl FnOnce(&mut IndexStat)) -> Self {
        let mut row = index(table, name, columns);
        row.counters_since = self.dates_by.map(|_| Self::WINDOW_START.into());
        change(&mut row);
        self.with(|fields| fields.indexes.push(row))
    }

    pub fn column(self, table: &str, name: &str, data_type: &str) -> Self {
        self.with(|fields| {
            fields.columns.push(ColumnInfo {
                schema: SCHEMA.into(),
                table: table.into(),
                name: name.into(),
                data_type: data_type.into(),
                nullable: false,
                default: None,
                generated: false,
                ordinal: fields.columns.len() as u32 + 1,
            });
        })
    }

    /// `child.column` references `parent.id`.
    pub fn foreign_key(self, child: &str, column: &str, parent: &str, change: impl FnOnce(&mut ForeignKey)) -> Self {
        let mut key = ForeignKey {
            name: format!("fk_{child}_{column}"),
            schema: SCHEMA.into(),
            table: child.into(),
            columns: vec![column.into()],
            ref_schema: SCHEMA.into(),
            ref_table: parent.into(),
            ref_columns: vec!["id".into()],
            delete_rule: None,
        };
        change(&mut key);
        self.with(|fields| fields.foreign_keys.push(key))
    }

    /// A statement that ran 1,000 times for 1 ms each. What it adds up to after the change is added to the workload's
    /// totals, so statements share the database time that [`other_work`](Self::other_work) leaves.
    pub fn query(self, id: &str, text: &str, change: impl FnOnce(&mut QueryStat)) -> Self {
        let mut row = query(id, text);
        change(&mut row);
        self.workload(|workload| {
            workload.total_time_ms += row.total_time_ms;
            workload.total_executions += row.executions;
            workload.query_count += 1.0;
            workload.queries.push(row);
        })
    }

    /// Database time spent by statements the scan doesn't list.
    pub fn other_work(self, total_time_ms: f64) -> Self {
        self.workload(|workload| workload.total_time_ms += total_time_ms)
    }

    /// In one hour, the source recorded this statement under each of these IDs. The queries of the scan with the same
    /// IDs are this statement.
    pub fn recorded_statement(self, hash: &str, members: &[(&str, RecordedWork)]) -> Self {
        self.recorded_family(hash, members, |_| {})
    }

    /// The same, but nobody knows whether its queries are one statement.
    pub fn recorded_hash(self, hash: &str, members: &[(&str, RecordedWork)]) -> Self {
        self.recorded_family(hash, members, |family| {
            family.id = StatementId::HashOnly { hash: hash.into(), schema: None };
            (family.basis, family.text_digest) = (FamilyBasis::QueryHashOnly, None);
        })
    }

    /// How long the statements of the last 24 hours waited for each other, of so much run time.
    pub fn contended(self, read: u16, elapsed_ms: f64, waits: Vec<ContendedWait>) -> Self {
        self.workload(|workload| {
            ranked(workload).contended = Some(ContendedTime { hours: 24, read, elapsed_ms, waits })
        })
    }

    /// What grew from week to week. The same comparison says how long the statements waited for each other.
    pub fn growing(self, growing: Vec<GrowingWork>) -> Self {
        self.contended(24, 0.0, Vec::new()).workload(|workload| ranked(workload).growing = Some(growing))
    }

    /// The last recorded statement goes on under this ID.
    pub fn goes_on_as(self, id: StatementId) -> Self {
        self.workload(|workload| {
            let ranked = ranked(workload);
            let statement = ranked.statements.last().expect("a recorded statement").id.clone();
            ranked.followed.push(FollowedStatement { statement, followed: FollowedAs::Statement { id } });
        })
    }

    /// What was read about the last recorded statement in the hours before.
    pub fn compared(self, measure: WorkMeasure, earlier: EarlierHours) -> Self {
        self.workload(|workload| {
            let ranked = ranked(workload);
            let statement = ranked.statements.last().expect("a recorded statement").id.clone();
            ranked.compared.push(ComparedStatement { statement, measure, earlier, over_day: None, is_incident: false });
        })
    }

    /// What the last comparison says about the whole day.
    pub fn over_day(self, share: RecordedShare) -> Self {
        self.workload(|workload| ranked(workload).compared.last_mut().expect("a comparison").over_day = Some(share))
    }

    /// The last recorded statement ran this query as often as all its others.
    pub fn equal_calls(self, query: &str, hours: u16, calls_per_hour: f64) -> Self {
        self.workload(|workload| {
            let ranked = ranked(workload);
            let statement = ranked.statements.last().expect("a recorded statement").id.clone();
            let query = NativeQueryIdentity { query_id: query.into(), qualifiers: BTreeMap::new() };
            ranked.call_patterns.push(CallPattern { statement, query, hours, calls_per_hour });
        })
    }

    pub fn recorded_family(
        self,
        hash: &str,
        members: &[(&str, RecordedWork)],
        change: impl FnOnce(&mut StatementFamily),
    ) -> Self {
        let member = |(id, work): &(&str, RecordedWork)| FamilyMember {
            query: NativeQueryIdentity { query_id: (*id).into(), qualifiers: BTreeMap::new() },
            object: None,
            object_lookup: None,
            plans: Vec::new(),
            periods: vec![recorded_hour(work.clone())],
        };
        let text_digest = "0".repeat(64);
        let mut statement = StatementFamily {
            id: StatementId::HashAndText { hash: hash.into(), schema: None, text_digest: text_digest.clone() },
            basis: FamilyBasis::VerifiedDefinition,
            text_digest: Some(text_digest),
            differs_in: BTreeSet::new(),
            also_in_callers: false,
            members: members.iter().map(member).collect(),
            omitted: None,
        };
        change(&mut statement);
        assert!(statement.is_valid(), "a statement that no source could record");
        members.iter().fold(self, |scan, (_, work)| scan.recorded_elsewhere(work)).workload(|workload| {
            let is_member = |query: &&mut QueryStat| members.iter().any(|(id, _)| query.id == *id);
            for query in workload.queries.iter_mut().filter(is_member) {
                query.statement = Some(statement.id.clone());
            }
            ranked(workload).statements.push(statement);
        })
    }

    /// What the source recorded in the same hour for statements that aren't listed.
    pub fn recorded_elsewhere(self, work: &RecordedWork) -> Self {
        self.workload(|workload| ranked(workload).whole[0].work.add(work))
    }

    pub fn setting(self, name: &str, value: &str) -> Self {
        self.with(|fields| {
            fields.settings.push(Setting {
                name: name.into(),
                value: value.into(),
                default_value: None,
                scope: "server".into(),
            });
        })
    }

    pub fn pressure(self, change: impl FnOnce(&mut Pressure)) -> Self {
        self.with(|fields| change(fields.pressure.as_mut().expect("a fixture has pressure")))
    }

    pub fn signal(self, key: &str, value: f64, unit: SignalUnit) -> Self {
        self.pressure(|pressure| pressure.signals.push(Signal::new(key, "", value, unit, SignalScope::Now)))
    }

    /// A total that the server has counted since the fixture's window began.
    pub fn total(self, key: &str, value: f64, unit: SignalUnit) -> Self {
        let from = self.dates_by.and_then(|by| counted_for(Self::WINDOW_HOURS, Self::TAKEN_AT, by));
        self.pressure(|pressure| {
            let total = Signal::new(key, "", value, unit, SignalScope::SinceStartup);
            pressure.signals.push(Signal { counted_from: from, ..total });
        })
    }

    /// What reading a source gave, instead of a complete read. The rows a test already added stay: a failed read
    /// with rows is a test's own mistake, except where that is the case it checks.
    pub fn source(mut self, name: &'static str, state: SourceState) -> Self {
        self.outcomes.insert(name, state);
        self
    }

    /// The scan never mentions this source, as when its engine has no such read.
    pub fn unread(mut self, name: &'static str) -> Self {
        self.unread.push(name);
        self
    }

    /// Settle the coverage and assemble the scan with Model's own constructor.
    pub fn admit(mut self) -> FixtureScan {
        let missing = std::mem::take(&mut self.fields.server.missing);
        let lacks = |capability: &Capability| missing.iter().any(|gap| gap.capability == *capability);
        let have = CAPABILITIES.iter().copied().filter(|capability| !lacks(capability)).collect();
        let mut coverage = Coverage::with(have, missing);
        for (name, rows) in read_rows(&self.fields) {
            if !self.outcomes.contains_key(name) && !self.unread.contains(&name) {
                coverage.completed(&source(name), rows);
            }
        }
        for (name, state) in std::mem::take(&mut self.outcomes) {
            match state {
                // An error about a right would say the same for each of these sources, because their names stand nowhere else.
                SourceState::Unavailable => {
                    coverage.source_failed(&source(name), &Error::new(ErrorCode::QueryFailed, format!("{name} denied")))
                }
                state => coverage.recorded(&source(name), state, Some(format!("{name}: {state:?}").into())),
            }
        }
        FixtureScan {
            base: SnapshotBase::assemble(self.fields, coverage).unwrap(),
            engine: self.engine,
            roster: Roster::new([self.engine.spec()], &[]).unwrap(),
            policies: AnalysisPolicies::default(),
            contributions: Contributions::default(),
        }
    }
}

/// The parts a composition lends to a check: the assembled scan, its roster and its owner's policies.
pub struct FixtureScan {
    base: SnapshotBase,
    engine: Engine,
    roster: Roster,
    policies: AnalysisPolicies,
    contributions: Contributions,
}

impl FixtureScan {
    pub fn with_policies(mut self, policies: AnalysisPolicies) -> Self {
        self.policies = policies;
        self
    }

    /// What was read of its limits in the hours and days before.
    pub fn with_earlier_levels(mut self, levels: EarlierLevels) -> Self {
        self.contributions.earlier_levels = Some(levels);
        self
    }

    pub fn with_repeated_waits(mut self, waits: impl IntoIterator<Item = RepeatedWait>) -> Self {
        self.contributions.repeated_waits = Some(waits.into_iter().collect());
        self
    }

    pub fn with_repeated_deadlocks(mut self, deadlocks: impl IntoIterator<Item = RepeatedDeadlock>) -> Self {
        self.contributions.repeated_deadlocks = Some(deadlocks.into_iter().collect());
        self
    }

    pub fn with_sampled_hours(mut self, hours: impl IntoIterator<Item = SampledHour>) -> Self {
        self.contributions.sampled_hours = Some(hours.into_iter().collect());
        self
    }

    /// All of the evidence is about this server, not about one database.
    pub fn about_server(mut self, server: SharedResourceIdentity) -> Self {
        self.contributions.whole_server = Some(server);
        self
    }

    /// It's what a saved capture of this source brought.
    pub fn saved_from(mut self, source: &'static str) -> Self {
        self.contributions.captured = Some(Captured::new(&[source], [], &EvidencePolicy::default()));
        self
    }

    pub fn with_statements_beside(mut self, statements: StatementsBeside) -> Self {
        self.contributions.statements_beside = Some(statements);
        self
    }

    pub fn with_plans_of_day(mut self, query: &str, plans: Vec<PlanVariant>) -> Self {
        self.contributions.plans_of_day.get_or_insert_default().insert(query.into(), plans);
        self
    }

    /// The same scan of the same owner with other shared rows.
    pub(super) fn with_base(&self, base: SnapshotBase) -> Self {
        Self {
            base,
            engine: self.engine,
            roster: Roster::new([self.engine.spec()], &[]).unwrap(),
            policies: self.policies.clone(),
            contributions: self.contributions.clone(),
        }
    }

    pub fn base(&self) -> &SnapshotBase {
        &self.base
    }

    pub fn engine(&self) -> Engine {
        self.engine
    }

    pub fn roster(&self) -> &Roster {
        &self.roster
    }

    pub fn policies(&self) -> &AnalysisPolicies {
        &self.policies
    }

    pub fn contributions(&self) -> &Contributions {
        &self.contributions
    }

    pub fn plans(&self) -> CheckPlans<'_> {
        CheckPlans::new(&self.roster)
    }

    /// Open the scan through the same admission a check gets in production, on an engine that opted in to every check.
    pub fn scan(&self) -> Scan<'_> {
        self.scan_opted_in(SharedCheck::ALL)
    }

    /// The scan on an engine that opted in to only these checks.
    pub fn scan_opted_in(&self, checks: &'static [SharedCheck]) -> Scan<'_> {
        self.roster.admit_value(&self.base).unwrap();
        let mut scan = Scan::open(&self.base, self.engine, &self.contributions, &self.policies).unwrap();
        scan.opt_in_checks = checks;
        scan
    }

    pub fn origin(&self) -> SectionProvenance {
        let fields = self.base.fields();
        SectionProvenance {
            engine: self.engine.id(),
            scan_id: Some(fields.id.clone()),
            database: fields.identity.clone(),
            taken_at: fields.taken_at.clone(),
        }
    }

    /// Evidence an owner measured in this very scan.
    pub fn contributed<T>(&self, value: T) -> Contributed<T> {
        Contributed::new(self.origin(), value)
    }
}

const CAPABILITIES: &[Capability] = &[
    Capability::IntervalHistory,
    Capability::StatementStats,
    Capability::QueryPlans,
    Capability::TableStats,
    Capability::IndexUsage,
    Capability::MissingIndexes,
    Capability::Statistics,
    Capability::WaitStats,
    Capability::ResourceUsage,
    Capability::Sessions,
    Capability::EstimatedPlans,
];

/// The shared sources with the rows each one filled, so an empty read and a read with rows are told apart.
fn read_rows(fields: &SnapshotBaseFields) -> [(&'static str, usize); 15] {
    let queries = fields.workload.as_ref().map_or(0, |workload| workload.queries.len());
    let pressure = fields.pressure.as_ref();
    [
        (sources::WORKLOAD, queries),
        (sources::QUERY_WAITS, queries),
        (sources::QUERY_COSTS, queries),
        (sources::QUERY_ERRORS, queries),
        (sources::QUERY_FAMILIES, fields.query_families.len()),
        (sources::TABLES, fields.tables.len()),
        (sources::TABLE_STORAGE, fields.tables.len()),
        (sources::INDEXES, fields.indexes.len()),
        (sources::COLUMNS, fields.columns.len()),
        (sources::FOREIGN_KEYS, fields.foreign_keys.len()),
        (sources::STATISTICS, fields.statistics.len()),
        (sources::CONSTRAINTS, fields.constraints.len()),
        (sources::SETTINGS, fields.settings.len()),
        (sources::FILE_LATENCY, pressure.map_or(0, |pressure| pressure.files.len())),
        (sources::REPLICATION, pressure.map_or(0, |pressure| pressure.replicas.len())),
    ]
}

fn source(name: &'static str) -> Source {
    Source { name, reads: catalog_key!("engine.query_log.source.reads"), delivers: &[], needs: &[] }
}

fn workload() -> Workload {
    Workload {
        population: None,
        population_catalog: None,
        source: "fixture-workload".into(),
        kind: None,
        windowed: true,
        log: None,
        window_start: Some(ScanFixture::WINDOW_START.into()),
        window_end: Some(ScanFixture::TAKEN_AT.into()),
        window_hours: Some(ScanFixture::WINDOW_HOURS),
        total_time_ms: 0.0,
        total_cpu_ms: None,
        recorded_totals: None,
        contributors: None,
        total_executions: 0.0,
        query_count: 0.0,
        queries: Vec::new(),
        timeline: None,
        untracked_time_ms: None,
        hourly_time_ms: None,
        min_logged_ms: None,
        history_inputs: Vec::new(),
        counter_set: None,
        eviction_rounds: None,
        source_label: None,
    }
}

fn ranked(workload: &mut Workload) -> &mut RankedStatements {
    workload.contributors.get_or_insert_with(|| RankedStatements {
        whole: vec![recorded_hour(RecordedWork::nothing())],
        statements: Vec::new(),
        omitted: None,
        compared: Vec::new(),
        call_patterns: Vec::new(),
        followed: Vec::new(),
        contended: None,
        growing: None,
    })
}

fn recorded_hour(work: RecordedWork) -> RecordedPeriod {
    let interval = TelemetryInterval {
        native_id: "71".into(),
        from: "2026-10-11T10:00:00Z".into(),
        until: "2026-10-11T11:00:00Z".into(),
    };
    RecordedPeriod::one(interval, work)
}

fn query(id: &str, text: &str) -> QueryStat {
    QueryStat {
        recompile_on_execution: None,
        text_is_cut: false,
        native_identity: None,
        native_plan_identity: None,
        statement: None,
        requests: None,
        resolved_write_target: None,
        id: id.into(),
        query_hash: None,
        text: text.into(),
        parameters: None,
        object_name: None,
        executions: 1_000.0,
        total_time_ms: 1_000.0,
        mean_time_ms: 1.0,
        max_time_ms: None,
        stddev_time_ms: None,
        cpu_time_ms: None,
        rows: None,
        logical_reads: None,
        physical_reads: None,
        temporary_work: None,
        first_seen: None,
        last_seen: None,
        plans: Vec::new(),
        variant_family: None,
        plan: None,
        waits: Vec::new(),
        waits_coverage: None,
        trend: None,
        spread: None,
        costs: None,
        rows_affected: None,
        plan_id: None,
        plan_history: None,
    }
}

fn table(name: &str) -> TableStat {
    TableStat {
        schema: SCHEMA.into(),
        name: name.into(),
        rows: Some(1_000.0),
        total_bytes: Some(96.0 * 1024.0),
        data_bytes: Some(64.0 * 1024.0),
        index_bytes: Some(32.0 * 1024.0),
        has_primary_key: true,
        is_heap: Some(false),
        seq_scans: Some(0.0),
        seq_rows_read: Some(0.0),
        index_scans: Some(1_000.0),
        inserts: Some(0.0),
        updates: Some(0.0),
        deletes: Some(0.0),
        dead_rows: Some(0.0),
        modifications_since_analyze: Some(0.0),
        last_vacuum: None,
        last_analyze: None,
        forwarded_records: None,
        xid_age: None,
        forwarded_fetches: None,
        storage: None,
        in_row_bytes: None,
        lob_bytes: Some(0.0),
        overflow_bytes: None,
        partition_of: None,
        counters_since: None,
        counted_from: None,
        unfinished_index_operation: None,
        kind: None,
        definition: None,
    }
}

fn index(table: &str, name: &str, columns: &[&str]) -> IndexStat {
    IndexStat {
        schema: SCHEMA.into(),
        table: table.into(),
        name: name.into(),
        kind: "btree".into(),
        columns: columns.iter().map(|&column| column.into()).collect(),
        include: Vec::new(),
        filter: None,
        is_unique: false,
        is_primary_key: false,
        is_exclusion: false,
        is_clustered: false,
        is_disabled: false,
        state: None,
        maintained: None,
        has_statistics: None,
        size_bytes: Some(32.0 * 1024.0),
        reads: Some(1_000.0),
        writes: Some(0.0),
        seeks: Some(1_000.0),
        scans: Some(0.0),
        lookups: Some(0.0),
        last_read: None,
        definition: None,
        created_at_latest: None,
        unread_days: None,
        partition_of: None,
        opclasses: None,
        counters_since: None,
        filter_facts: None,
        missing_parts: None,
    }
}
