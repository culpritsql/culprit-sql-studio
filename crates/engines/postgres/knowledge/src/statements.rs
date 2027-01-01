//! PostgreSQL statement identities, counters, distributions, costs, and layouts.
pub mod recorded;
pub mod workload;

use crate::family::{
    CULPRIT_TAG, QuotedRelation, iso_micros,
    statement_selection::{Amount, Selection, Work, listing},
    statements as family,
};
use crate::instance::{Metadata, StatementCatalog};
use crate::row_helpers::{integer, invalid, number as opt_number, opt_text, text};
use crate::scan::pressure::statements_io_column;
use culprit_check_kit::statement_changes::CounterEpoch;
use culprit_model::{
    Counter, Error, ErrorCode, MeasurementScope, NativeQueryIdentity, ObservationBounds, Profile, ResetMarker, Result,
    UtcInstant,
    native_counters::{MeasurementValue, exact_count},
    runtime_measurement::{RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    time::canonical_time,
    workload::{ParallelWorkerCounts, QueryCosts, StatementTemporaryWork},
};
use culprit_protocol::{
    CollectionStop, CountedHistory, CountedNumbers, CountedSource, NativeRow, StatementCounterSample,
    StatementDistribution,
};
use std::ops::RangeInclusive;

pub const PG_WORKERS_REQUESTED: &str = "postgres.parallel-workers-requested";
pub const PG_WORKERS_LAUNCHED: &str = "postgres.parallel-workers-launched";

pub const TEMP_READ_BLOCKS: (&str, RuntimeMetricKey) = ("temp_blks_read", RuntimeMetricKey::TemporaryBlocksRead);
pub const TEMP_WRITTEN_BLOCKS: (&str, RuntimeMetricKey) =
    ("temp_blks_written", RuntimeMetricKey::TemporaryBlocksWritten);
pub const TEMP_READ_TIME_COLUMN: &str = "temp_blk_read_time";
pub const TEMP_WRITE_TIME_COLUMN: &str = "temp_blk_write_time";
const TEMP_BLOCK_BYTES: &str = "temp_block_bytes";
/// Since when the server counts an entry. Version 1.11 of the extension brought it.
const ENTRY_START: &str = "stats_since";

/// The control file of a cluster has an ID, and a cluster that is set up again gets another one. Only within one of them
/// does the ID of a statement stay the same, because it's made from the tables' numbers. Its address says which of its
/// servers counted, so that the work of a standby isn't added to the one of its primary.
pub static HOURS: CountedSource = CountedSource {
    name: crate::paged_capture::POSTGRES_STATEMENT_COUNTERS_SOURCE,
    history: CountedHistory::of_server,
    numbers: CountedNumbers::SinceReadBefore,
};

struct MetricSpec {
    column: &'static str,
    key: RuntimeMetricKey,
    unit: RuntimeMetricUnit,
    integer: bool,
}

pub struct Layout {
    pub total: &'static str,
    pub mean: &'static str,
    pub max: &'static str,
    pub stddev: &'static str,
    pub min: &'static str,
    pub io: &'static str,
    pub since: Option<&'static str>,
    pub toplevel: bool,
    pub temp_read_time: bool,
    pub temp_write_time: bool,
    pub parallel_workers: bool,
    /// Version 1.8 of the extension renamed the times, and brought those of planning and the log.
    pub plans_and_log: bool,
}

impl Layout {
    pub fn for_version(version: u32) -> Self {
        if version < 130_000 {
            return Self::legacy();
        }
        Self {
            total: "total_exec_time",
            mean: "mean_exec_time",
            max: "max_exec_time",
            stddev: "stddev_exec_time",
            min: "min_exec_time",
            io: statements_io_column(version),
            since: (version >= 170_000).then_some("stats_since"),
            toplevel: version >= 140_000,
            temp_read_time: version >= 150_000,
            temp_write_time: version >= 150_000,
            parallel_workers: false,
            plans_and_log: true,
        }
    }

    pub fn legacy() -> Self {
        Self {
            total: "total_time",
            mean: "mean_time",
            max: "max_time",
            stddev: "stddev_time",
            min: "min_time",
            io: "(blk_read_time + blk_write_time)",
            since: None,
            toplevel: false,
            temp_read_time: false,
            temp_write_time: false,
            parallel_workers: false,
            plans_and_log: false,
        }
    }

    pub fn detect(catalog: &StatementCatalog, version: u32) -> Result<Self> {
        let mut layout = if catalog.columns.contains("total_exec_time") {
            Self::for_version(version.max(130_000))
        } else {
            Self::legacy()
        };
        layout.since = catalog.columns.contains("stats_since").then_some("stats_since");
        layout.toplevel = catalog.columns.contains("toplevel");
        layout.temp_read_time = catalog.columns.contains(TEMP_READ_TIME_COLUMN);
        layout.temp_write_time = catalog.columns.contains(TEMP_WRITE_TIME_COLUMN);
        if [
            "userid",
            "dbid",
            "queryid",
            "query",
            "calls",
            "rows",
            layout.total,
            layout.mean,
            layout.max,
            layout.stddev,
            layout.min,
        ]
        .iter()
        .all(|column| catalog.columns.contains(*column))
        {
            Ok(layout)
        } else {
            Err(invalid())
        }
    }
}

/// The same native columns feed exact exported counters and the scan's statement-resource projection.
/// Resource totals may include planning and execution; a zero timer does not establish historical timing coverage.
/// https://www.postgresql.org/docs/current/pgstatstatements.html
pub fn temporary_work(row: &impl NativeRow) -> Result<Option<StatementTemporaryWork>> {
    let read_blocks = family::integer(row, TEMP_READ_BLOCKS.0)?;
    let written_blocks = family::integer(row, TEMP_WRITTEN_BLOCKS.0)?;
    let read_time_ms = family::nonnegative(row, TEMP_READ_TIME_COLUMN)?;
    let write_time_ms = family::nonnegative(row, TEMP_WRITE_TIME_COLUMN)?;
    if read_blocks.is_none() && written_blocks.is_none() && read_time_ms.is_none() && write_time_ms.is_none() {
        return Ok(None);
    }
    let bytes_per_block =
        opt_text(row, TEMP_BLOCK_BYTES).map(|value| value.parse::<u32>().map_err(|_| invalid())).transpose()?;
    let work = StatementTemporaryWork::BlockIo {
        source: "pg_stat_statements".into(),
        bytes_per_block,
        read_blocks,
        written_blocks,
        read_time_ms,
        write_time_ms,
    };
    if work.is_valid() { Ok(Some(work)) } else { Err(invalid()) }
}

pub fn temporary_projection(layout: &Layout) -> String {
    let mut columns = [TEMP_READ_BLOCKS.0, TEMP_WRITTEN_BLOCKS.0]
        .into_iter()
        .map(|column| format!("sum({column})::text AS {column}"))
        .collect::<Vec<_>>();
    for (column, available) in
        [(TEMP_READ_TIME_COLUMN, layout.temp_read_time), (TEMP_WRITE_TIME_COLUMN, layout.temp_write_time)]
    {
        columns.push(if available {
            format!("sum({column}) AS {column}")
        } else {
            format!("NULL::float8 AS {column}")
        });
    }
    columns.push(format!("pg_catalog.current_setting('block_size', true)::integer AS {TEMP_BLOCK_BYTES}"));
    columns.join(", ")
}

fn metrics(block_bytes: u32, layout: &Layout) -> Vec<MetricSpec> {
    use RuntimeMetricKey as Key;
    use RuntimeMetricUnit as Unit;
    let pages = Unit::Pages { bytes_per_page: block_bytes };
    let mut specs = vec![
        MetricSpec { column: "calls", key: Key::Executions, unit: Unit::Count, integer: true },
        MetricSpec { column: "rows", key: Key::Rows, unit: Unit::Count, integer: true },
        MetricSpec { column: layout.total, key: Key::Duration, unit: Unit::Milliseconds, integer: false },
        MetricSpec { column: "wal_bytes", key: Key::LogBytes, unit: Unit::Bytes, integer: true },
    ];
    for (column, key, unit, integer) in [
        ("shared_blks_hit", "shared-block-hits", pages, true),
        ("shared_blks_read", "shared-block-reads", pages, true),
        ("shared_blks_dirtied", "shared-blocks-dirtied", pages, true),
        ("shared_blks_written", "shared-blocks-written", pages, true),
        ("local_blks_hit", "local-block-hits", pages, true),
        ("local_blks_read", "local-block-reads", pages, true),
        ("local_blks_dirtied", "local-blocks-dirtied", pages, true),
        ("local_blks_written", "local-blocks-written", pages, true),
        ("plans", "plans", Unit::Count, true),
        ("total_plan_time", "planning-duration", Unit::Milliseconds, false),
        ("wal_records", "wal-records", Unit::Count, true),
        ("wal_fpi", "wal-full-page-images", Unit::Count, true),
        ("blk_read_time", "io-read-time", Unit::Milliseconds, false),
        ("blk_write_time", "io-write-time", Unit::Milliseconds, false),
        ("shared_blk_read_time", "shared-io-read-time", Unit::Milliseconds, false),
        ("shared_blk_write_time", "shared-io-write-time", Unit::Milliseconds, false),
        ("local_blk_read_time", "local-io-read-time", Unit::Milliseconds, false),
        ("local_blk_write_time", "local-io-write-time", Unit::Milliseconds, false),
        ("jit_functions", "jit-functions", Unit::Count, true),
        ("jit_generation_time", "jit-generation-time", Unit::Milliseconds, false),
        ("jit_inlining_count", "jit-inlining-count", Unit::Count, true),
        ("jit_inlining_time", "jit-inlining-time", Unit::Milliseconds, false),
        ("jit_optimization_count", "jit-optimization-count", Unit::Count, true),
        ("jit_optimization_time", "jit-optimization-time", Unit::Milliseconds, false),
        ("jit_emission_count", "jit-emission-count", Unit::Count, true),
        ("jit_emission_time", "jit-emission-time", Unit::Milliseconds, false),
        ("jit_deform_count", "jit-deform-count", Unit::Count, true),
        ("jit_deform_time", "jit-deform-time", Unit::Milliseconds, false),
        ("parallel_workers_to_launch", "parallel-workers-requested", Unit::Count, true),
        ("parallel_workers_launched", "parallel-workers-launched", Unit::Count, true),
    ] {
        specs.push(MetricSpec { column, key: Key::Native(format!("postgres.{key}")), unit, integer });
    }
    for (column, key) in [TEMP_READ_BLOCKS, TEMP_WRITTEN_BLOCKS] {
        specs.push(MetricSpec { column, key, unit: pages, integer: true });
    }
    for (column, key) in
        [(TEMP_READ_TIME_COLUMN, Key::TemporaryReadTime), (TEMP_WRITE_TIME_COLUMN, Key::TemporaryWriteTime)]
    {
        specs.push(MetricSpec { column, key, unit: Unit::Milliseconds, integer: false });
    }
    specs
}

pub fn catalog(meta: &Metadata) -> Result<&StatementCatalog> {
    if !meta.full_visibility {
        return Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
    }
    meta.statements
        .as_ref()
        .ok_or_else(|| Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))
}

const LATER: u32 = u32::MAX;
/// The columns of `pg_stat_statements` and the versions 1.x of the extension that have them. A profile admits only a view
/// with all columns of its version, so an incomplete installation never counts as measured. A version that came after the
/// last one here counts as that one, so a new release of the server is read if it still has all of these columns.
/// PostgreSQL 15 and 16 bring version 1.10, 17 brings 1.11, 18 brings 1.12 and 19 brings 1.13.
const GUARDED_COLUMNS: &[(RangeInclusive<u32>, &[&str])] = &[
    (
        9..=LATER,
        &[
            "userid",
            "dbid",
            "toplevel",
            "queryid",
            "query",
            "plans",
            "total_plan_time",
            "min_plan_time",
            "max_plan_time",
            "mean_plan_time",
            "stddev_plan_time",
            "calls",
            "total_exec_time",
            "min_exec_time",
            "max_exec_time",
            "mean_exec_time",
            "stddev_exec_time",
            "rows",
            "shared_blks_hit",
            "shared_blks_read",
            "shared_blks_dirtied",
            "shared_blks_written",
            "local_blks_hit",
            "local_blks_read",
            "local_blks_dirtied",
            "local_blks_written",
            "temp_blks_read",
            "temp_blks_written",
            "wal_records",
            "wal_fpi",
            "wal_bytes",
        ],
    ),
    (9..=10, &["blk_read_time", "blk_write_time"]),
    (
        10..=LATER,
        &[
            "temp_blk_read_time",
            "temp_blk_write_time",
            "jit_functions",
            "jit_generation_time",
            "jit_inlining_count",
            "jit_inlining_time",
            "jit_optimization_count",
            "jit_optimization_time",
            "jit_emission_count",
            "jit_emission_time",
        ],
    ),
    (
        11..=LATER,
        &[
            "shared_blk_read_time",
            "shared_blk_write_time",
            "local_blk_read_time",
            "local_blk_write_time",
            "jit_deform_count",
            "jit_deform_time",
            "stats_since",
            "minmax_stats_since",
        ],
    ),
    (12..=LATER, &["wal_buffers_full", "parallel_workers_to_launch", "parallel_workers_launched"]),
    (13..=LATER, &["generic_plan_calls", "custom_plan_calls"]),
];

/// The columns that this version of the extension has. None for one before the first in the list.
pub fn guarded_columns(extension: &str) -> Option<Vec<&'static str>> {
    let minor = extension.strip_prefix("1.")?.parse::<u32>().ok()?;
    let columns: Vec<_> = GUARDED_COLUMNS
        .iter()
        .filter(|(versions, _)| versions.contains(&minor))
        .flat_map(|(_, names)| names.iter().copied())
        .collect();
    (!columns.is_empty()).then_some(columns)
}

pub fn validate_guarded_counters(meta: &Metadata, max_entries: u32) -> Result<()> {
    let catalog = catalog(meta)?;
    let known = catalog.extension_version.as_deref().and_then(guarded_columns);
    if !known.is_some_and(|names| names.iter().all(|name| catalog.columns.contains(*name)))
        || !catalog.max_entries.is_some_and(|entries| (1..=max_entries).contains(&entries))
    {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    Layout::detect(catalog, meta.version)?;
    Ok(())
}

/// All rows in one pg_stat_statements snapshot belong to one database and one postmaster.
/// The per-entry stats_since witness can predate the postmaster after statistics are restored.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StatementOwner<'a> {
    database_oid: u32,
    started_at: &'a str,
    /// Whether the server says since when it counts each entry. Before version 1.11 of the extension it doesn't, so an
    /// entry that was evicted and came back looks like one that stayed.
    pub(crate) knows_starts: bool,
}

impl StatementOwner<'_> {
    fn require(self, meta: &Metadata) -> Result<()> {
        if self.database_oid != meta.database_oid
            || self.started_at != canonical_time(&meta.started_at)?
            || self.knows_starts != catalog(meta)?.columns.contains(ENTRY_START)
        {
            return Err(invalid());
        }
        Ok(())
    }
}

pub fn validate_guarded_sample(sample: &StatementCounterSample, meta: &Metadata) -> Result<()> {
    guarded_sample_owner(sample)?.require(meta)
}

/// Native collection and retained interpretation admit the same reset and extrema evidence.
pub(crate) fn guarded_sample_owner(sample: &StatementCounterSample) -> Result<StatementOwner<'_>> {
    let owner = guarded_entry(&sample.identity, sample.observed_at.as_str())?;
    if sample.member.is_some()
        || sample.scope != MeasurementScope::Database
        || match &sample.reset {
            ResetMarker::At(at) => sample.identity.qualifiers.get(ENTRY_START) != Some(at),
            ResetMarker::Unknown => owner.knows_starts,
            ResetMarker::Generation(_) => true,
        }
        || sample.distributions.iter().any(|distribution| match &distribution.extrema_reset {
            ResetMarker::At(at) => ObservationBounds::new(at, sample.observed_at.as_str()).is_none(),
            ResetMarker::Unknown => owner.knows_starts,
            ResetMarker::Generation(_) => true,
        })
    {
        return Err(invalid());
    }
    Ok(owner)
}

pub fn validate_guarded_definition(
    identity: &NativeQueryIdentity,
    observed_at: &str,
    meta: &Metadata,
    observed_from: Option<&str>,
) -> Result<()> {
    let observed_at = canonical_time(observed_at)?;
    guarded_entry(identity, &observed_at)?.require(meta)?;
    if observed_from.is_some_and(|from| ObservationBounds::new(from, &observed_at).is_none()) {
        return Err(invalid());
    }
    Ok(())
}

fn guarded_entry<'a>(identity: &'a NativeQueryIdentity, observed_at: &str) -> Result<StatementOwner<'a>> {
    let since = identity.qualifiers.get(ENTRY_START);
    let started_at = identity.qualifiers.get("postmaster_started_at").ok_or_else(invalid)?;
    let database_oid = entry_oid(identity, "dbid").ok_or_else(invalid)?;
    if entry_oid(identity, "userid").is_none()
        || *started_at != canonical_time(started_at)?
        || !matches!(identity.qualifiers.get("toplevel").map(String::as_str), Some("true" | "false"))
        || ObservationBounds::new(started_at, observed_at).is_none()
    {
        return Err(invalid());
    }
    if let Some(since) = since
        && (*since != canonical_time(since)? || ObservationBounds::new(since, observed_at).is_none())
    {
        return Err(invalid());
    }
    Ok(StatementOwner { database_oid, started_at, knows_starts: since.is_some() })
}

fn entry_oid(identity: &NativeQueryIdentity, field: &str) -> Option<u32> {
    let value = identity.qualifiers.get(field)?;
    let id = value.parse::<u32>().ok()?;
    (id != 0 && id.to_string() == *value).then_some(id)
}

pub(crate) fn is_top_level(identity: &NativeQueryIdentity) -> bool {
    identity.qualifiers.get("toplevel").map(String::as_str) == Some("true")
}

pub fn query(
    meta: &Metadata,
    definitions: bool,
    listed: Option<&str>,
    limit: usize,
    max_sql_bytes: usize,
    profile: &Profile,
) -> Result<String> {
    let catalog = catalog(meta)?;
    PointRead { catalog, version: meta.version, database_oid: meta.database_oid, block_bytes: meta.block_bytes }.sql(
        definitions,
        listed,
        limit,
        max_sql_bytes,
        profile,
    )
}

const READ_AND_WRITTEN_BLOCKS: [&str; 4] =
    ["shared_blks_read", "shared_blks_written", "local_blks_read", "local_blks_written"];

/// The work by which a statement gets into a read.
pub fn selected_work(meta: &Metadata) -> Result<Work> {
    let catalog = catalog(meta)?;
    Ok(work(&Layout::detect(catalog, meta.version)?, |column| catalog.columns.contains(column)))
}

fn work(layout: &Layout, has: impl Fn(&str) -> bool) -> Work {
    // Only the names of the counters count here, and they don't depend on the size of a block.
    let counters = metrics(0, layout);
    let amount = |names: &[&str]| -> Amount {
        let counters = counters.iter().filter(|counter| names.contains(&counter.column) && has(counter.column));
        counters.map(|counter| (counter.column, counter.key.clone())).collect()
    };
    Work {
        time: amount(&[layout.total, "total_plan_time"]),
        others: [
            amount(&["calls"]),
            amount(&READ_AND_WRITTEN_BLOCKS),
            amount(&["wal_bytes"]),
            amount(&[TEMP_READ_BLOCKS.0, TEMP_WRITTEN_BLOCKS.0]),
        ],
    }
}

/// The counters whose sums a server with more statements than a read may list gives for all of them.
fn summed_columns(catalog: &StatementCatalog, layout: &Layout) -> Vec<&'static str> {
    let names = ["calls", "rows", layout.total, "total_plan_time", "wal_bytes"];
    let blocks = [READ_AND_WRITTEN_BLOCKS[0], READ_AND_WRITTEN_BLOCKS[1], TEMP_READ_BLOCKS.0, TEMP_WRITTEN_BLOCKS.0];
    names.into_iter().chain(blocks).filter(|name| catalog.columns.contains(*name)).collect()
}

/// Whether a server can have more statements than a read may list. Without the setting nobody knows.
pub fn may_exceed(meta: &Metadata, listed: u32) -> Result<bool> {
    Ok(catalog(meta)?.max_entries.is_none_or(|entries| entries > listed))
}

pub fn survey_sql(meta: &Metadata, listed: u32, profile: &Profile) -> Result<String> {
    let catalog = catalog(meta)?;
    let sums = summed_columns(catalog, &Layout::detect(catalog, meta.version)?);
    let function = QuotedRelation::qualified(profile, &catalog.schema, "pg_stat_statements")?;
    Ok(selected_work(meta)?.survey_sql(&function, meta.database_oid, listed, &sums))
}

/// What the listing of a server with more statements asks for, without the amounts that only a survey can give.
pub fn declared_condition(meta: &Metadata) -> Result<String> {
    selected_work(meta)?.declared_condition()
}

/// None if the server has no more statements than the read may list.
pub fn selection(survey: &impl NativeRow, meta: &Metadata, listed: u32) -> Result<Option<Selection>> {
    let layout = Layout::detect(catalog(meta)?, meta.version)?;
    selected_work(meta)?.selection(survey, listed, totals(survey, meta.block_bytes, &layout)?)
}

struct PointRead<'a> {
    catalog: &'a StatementCatalog,
    version: u32,
    database_oid: u32,
    block_bytes: u32,
}
impl PointRead<'_> {
    fn sql(
        self,
        definitions: bool,
        listed: Option<&str>,
        limit: usize,
        max_sql_bytes: usize,
        profile: &Profile,
    ) -> Result<String> {
        let Self { catalog, version, database_oid, block_bytes } = self;
        let layout = Layout::detect(catalog, version)?;
        let mut columns = family::entry_columns(true, layout.toplevel);
        for name in ["stats_since", "minmax_stats_since"] {
            if catalog.columns.contains(name) {
                columns.push(family::clock_column(&format!("s.{name}"), name));
            }
        }
        if definitions {
            columns.extend(family::DefinitionColumn::Query.columns(max_sql_bytes));
        } else {
            if catalog.info {
                columns.extend(family::epoch_columns(profile, &catalog.schema)?);
            }
            for spec in metrics(block_bytes, &layout) {
                if catalog.columns.contains(spec.column) {
                    columns.push(format!("s.{0}::text AS {0}", spec.column));
                }
            }
            for name in [
                layout.mean,
                layout.min,
                layout.max,
                layout.stddev,
                "mean_plan_time",
                "min_plan_time",
                "max_plan_time",
                "stddev_plan_time",
            ] {
                if catalog.columns.contains(name) {
                    columns.push(format!("s.{name}::text AS {name}"));
                }
            }
        }
        let function = QuotedRelation::qualified(profile, &catalog.schema, "pg_stat_statements")?;
        Ok(family::point_sql(
            &function,
            database_oid,
            None,
            definitions.then_some(layout.total),
            &columns,
            listed,
            limit,
        ))
    }
}

/// The layout that a server of this version brings, installed under an example schema. The guard above admits it from 14
/// on. Versions 1.7 and 1.8 of the extension don't tell a statement of a client from one inside a function.
pub(crate) fn shipped_catalog(version: u32) -> StatementCatalog {
    let extension = match version / 10_000 {
        ..=12 => "1.7",
        13 => "1.8",
        14 => "1.9",
        15 | 16 => "1.10",
        17 => "1.11",
        18 => "1.12",
        _ => "1.13",
    };
    let (old, oldest) = (version < 140_000, version < 130_000);
    let known = guarded_columns(if old { "1.9" } else { extension }).into_iter().flatten();
    let columns = known
        .filter(|name| !old || *name != "toplevel")
        .filter(|name| !oldest || !(name.starts_with("wal_") || name.contains("plan")))
        .map(|name| if oldest { name.replace("_exec_time", "_time") } else { name.into() });
    StatementCatalog {
        schema: "public".into(),
        columns: columns.collect(),
        info: !old,
        extension_version: Some(extension.into()),
        max_entries: None,
    }
}

pub fn entry_identity(
    native: family::StatementIdentity,
    database_oid: &str,
    started_at: &str,
    stats_since: Option<&str>,
) -> Result<NativeQueryIdentity> {
    if native.database_oid.to_string() != database_oid {
        return Err(CollectionStop::InvalidPage.error());
    }
    let mut identity = native.qualified("dbid");
    identity.qualifiers.insert("postmaster_started_at".into(), canonical_time(started_at)?);
    if let Some(since) = stats_since {
        identity.qualifiers.insert(ENTRY_START.into(), canonical_time(since)?);
    }
    Ok(identity)
}

/// Scan and exported points keep the same native entry dimensions. This is content identity, not permission,
/// acquisition ownership or a claim that an older source without stats_since exposes a reset witness.
pub fn scan_identity(row: &impl NativeRow) -> Result<NativeQueryIdentity> {
    let database_oid = integer(row, "dbid")?.to_string();
    let started_at = text(row, "postmaster_started_at")?;
    let native = family::identity(row)?;
    entry_identity(native, &database_oid, &started_at, row.value("stats_since").flatten())
}

fn observed_at(row: &impl NativeRow) -> Result<UtcInstant> {
    UtcInstant::try_from(text(row, "observed_at")?).map_err(|_| invalid())
}

fn totals(row: &impl NativeRow, block_bytes: u32, layout: &Layout) -> Result<Vec<StatementCounter>> {
    let mut totals = vec![];
    for spec in metrics(block_bytes, layout) {
        if row.value(spec.column).flatten().is_none() {
            continue;
        }
        let total = if spec.integer {
            MeasurementValue::Integer(family::integer(row, spec.column)?.ok_or_else(invalid)?)
        } else {
            MeasurementValue::Real(family::nonnegative(row, spec.column)?.ok_or_else(invalid)?)
        };
        totals.push(StatementCounter { key: spec.key, unit: spec.unit, total });
    }
    Ok(totals)
}

/// What each row of a read says about the counters of all statements. Before version 1.9 the extension doesn't say it.
pub fn counter_epoch(row: &impl NativeRow, meta: &Metadata) -> Result<CounterEpoch> {
    if catalog(meta)?.info { family::counter_epoch(row) } else { Ok(CounterEpoch::UNKNOWN) }
}

pub fn counters(row: &impl NativeRow, meta: &Metadata) -> Result<StatementCounterSample> {
    let layout = Layout::detect(catalog(meta)?, meta.version)?;
    let totals = totals(row, meta.block_bytes, &layout)?;
    let reset = family::reset_marker(row, "stats_since")?;
    let extrema_reset = family::reset_marker(row, "minmax_stats_since")?;
    let mut distributions = vec![];
    for (key, mean, min, max, stddev) in [
        (RuntimeMetricKey::Duration, layout.mean, layout.min, layout.max, layout.stddev),
        (
            RuntimeMetricKey::Native("postgres.planning-duration".into()),
            "mean_plan_time",
            "min_plan_time",
            "max_plan_time",
            "stddev_plan_time",
        ),
    ] {
        let count_column = if key == RuntimeMetricKey::Duration { "calls" } else { "plans" };
        if opt_text(row, count_column).is_some_and(|value| value == "0") {
            continue;
        }
        if let Some(average) = family::nonnegative(row, mean)? {
            distributions.push(StatementDistribution {
                statistics: RuntimeMetric {
                    minimum: family::nonnegative(row, min)?.map(MeasurementValue::Real),
                    maximum: family::nonnegative(row, max)?.map(MeasurementValue::Real),
                    standard_deviation: family::nonnegative(row, stddev)?,
                    ..RuntimeMetric::average(key, RuntimeMetricUnit::Milliseconds, average)
                },
                reset: reset.clone(),
                extrema_reset: extrema_reset.clone(),
            });
        }
    }
    let native = family::identity(row)?;
    let identity =
        entry_identity(native, &meta.database_oid.to_string(), &meta.started_at, row.value("stats_since").flatten())?;
    let sample = StatementCounterSample {
        member: None,
        scope: MeasurementScope::Database,
        identity,
        observed_at: observed_at(row)?,
        reset,
        totals,
        distributions,
    };
    if !sample.is_valid() {
        return Err(invalid());
    }
    Ok(sample)
}

pub fn definition(row: &impl NativeRow, meta: &Metadata) -> Result<family::CapturedStatement> {
    let statement = family::definition(row, family::DefinitionColumn::Query.alias())?;
    let identity = entry_identity(
        statement.identity,
        &meta.database_oid.to_string(),
        &meta.started_at,
        row.value("stats_since").flatten(),
    )?;
    statement.capture("dbid", identity)
}

/// A PostgreSQL `pg_stat_statements` aggregation subquery constructed solely from a [`QuotedRelation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementsBase(String);

impl StatementsBase {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for StatementsBase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for StatementsBase {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for StatementsBase {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Every selected row remains one native userid/dbid/queryid/top-level entry and counter lifetime.
/// Query text is still the native representative for that entry, never another role's preferred text.
pub fn aggregated_base(relation: &QuotedRelation, c: &Layout) -> StatementsBase {
    let toplevel = if c.toplevel { " AND toplevel" } else { "" };
    let extrema = |aggregate: &str, column: &str| {
        let value = format!("{aggregate}({column})");
        if let Some(since) = c.since {
            format!("CASE WHEN bool_and(minmax_stats_since = {since}) THEN {value} END")
        } else {
            value
        }
    };
    StatementsBase(format!(
        "SELECT {identity}, (array_agg(query ORDER BY {total} DESC))[1] AS query, sum(calls) AS calls,
                sum({total}) AS total_ms, sum({total}) / nullif(sum(calls), 0)::float8 AS mean_ms,
                {maximum} AS max_ms, {minimum} AS min_ms,
                sqrt(greatest(sum(calls * ({stddev} ^ 2 + {mean} ^ 2)) / nullif(sum(calls), 0)::float8
                              - (sum({total}) / nullif(sum(calls), 0)::float8) ^ 2, 0)) AS stddev_ms,
                sum(rows) AS rows, sum(shared_blks_hit + shared_blks_read) AS reads, sum(shared_blks_read) AS phys,
                {temporary}{workers}, sum({io}) AS io_ms, count(*) AS entries, {work},
                (array_agg(query ORDER BY {total} DESC)
                   FILTER (WHERE pg_get_userbyid(userid) = session_user AND current_user = session_user))[1] AS own_query
         FROM {relation} s
         WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database()){toplevel}
           AND query NOT LIKE '%{tag}'
         GROUP BY {group}",
        identity = scan_identity_projection(c),
        group = scan_identity_group(c),
        tag = CULPRIT_TAG,
        total = c.total,
        mean = c.mean,
        maximum = extrema("max", c.max),
        minimum = extrema("min", c.min),
        stddev = c.stddev,
        io = c.io,
        work = work(c, |column| c.plans_and_log || !["total_plan_time", "wal_bytes"].contains(&column)).sums(),
        temporary = temporary_projection(c),
        workers = if c.parallel_workers {
            ", sum(parallel_workers_to_launch)::text AS parallel_workers_to_launch, sum(parallel_workers_launched)::text AS parallel_workers_launched"
        } else {
            ""
        },
    ))
}

/// Shared by the workload and its later optional costs read, so neither can regroup another role/reset into it.
pub fn scan_identity_projection(layout: &Layout) -> String {
    // Identity clocks retain the same native microseconds as metadata and exported entry/reset points.
    // The display-oriented iso_seconds truncates fractional seconds and must not merge distinct native lifetimes.
    let started = iso_micros("pg_catalog.pg_postmaster_start_time()");
    let since = layout.since.map(iso_micros).unwrap_or_else(|| "NULL::text".into());
    let top_key = if layout.toplevel { "toplevel::text" } else { "'unknown'" };
    let mut fields = vec![
        format!(
            "queryid::text || '/' || userid::text || '/' || dbid::text || '/' || {top_key} || '/' || coalesce({since}, 'unknown') || '/' || {started} AS id"
        ),
        "queryid::text AS queryid".into(),
        "userid::text AS userid".into(),
        "dbid::text AS dbid".into(),
        format!("{started} AS postmaster_started_at"),
        format!("{since} AS stats_since"),
    ];
    if layout.toplevel {
        fields.push("toplevel".into());
    }
    fields.join(", ")
}

pub fn scan_identity_group(layout: &Layout) -> String {
    let mut keys = vec!["queryid", "userid", "dbid"];
    if layout.toplevel {
        keys.push("toplevel");
    }
    if let Some(since) = layout.since {
        keys.push(since);
    }
    keys.join(", ")
}

pub fn statements_base(relation: &QuotedRelation, version_num: u32, parallel_workers: bool) -> StatementsBase {
    let mut layout = Layout::for_version(version_num);
    layout.parallel_workers = parallel_workers;
    aggregated_base(relation, &layout)
}

pub fn statements_base_legacy(relation: &QuotedRelation) -> StatementsBase {
    aggregated_base(relation, &Layout::legacy())
}

/// The report lists the statements by the time that they ran. Which ones it lists follows the same work as in a capture.
fn ranked_sql(base: &StatementsBase, requested: u32) -> String {
    format!(
        "WITH counted AS (SELECT * FROM ({base}) s WHERE id IS NOT NULL AND query <> '<insufficient privilege>')
         SELECT * FROM ({}) listed ORDER BY total_ms DESC",
        listing("counted", requested.max(1))
    )
}

/// The driver retains the existing hard wire cap while this read owns the ranked population.
pub async fn acquire_ranked<R, F>(
    base: &StatementsBase,
    requested: u32,
    query: impl FnOnce(String, usize) -> F,
) -> Result<Vec<R>>
where
    R: NativeRow,
    F: std::future::Future<Output = Result<Vec<R>>>,
{
    query(ranked_sql(base, requested), culprit_model::limits::MAX_RESULT_ROWS).await
}

pub fn parallel_workers(counters: &[StatementCounter]) -> Option<ParallelWorkerCounts> {
    let count = |name| {
        let counter =
            counters.iter().find(|counter| matches!(&counter.key, RuntimeMetricKey::Native(key) if key == name))?;
        (counter.unit == RuntimeMetricUnit::Count).then(|| counter.total.integer()).flatten()
    };
    let requested = count(PG_WORKERS_REQUESTED)?;
    let launched = count(PG_WORKERS_LAUNCHED)?;
    (launched <= requested)
        .then(|| ParallelWorkerCounts { requested: Counter::new(requested), launched: Counter::new(launched) })
}

/// The pg_stat_statements columns each version has: planning (13+), WAL (13+), JIT (15+, deform 17+).
/// Each aggregate is cast to text so bound array queries project cleanly without numeric driver coercion.
pub fn costs_columns(version_num: u32) -> Vec<&'static str> {
    let mut columns = Vec::new();
    if version_num >= 130_000 {
        columns.extend([
            "sum(calls)::text AS calls",
            "sum(rows)::text AS rows",
            "sum(total_plan_time)::text AS plan_ms",
            "sum(plans)::text AS plans",
            "sum(wal_bytes)::text AS wal_bytes",
            "sum(wal_fpi)::text AS wal_fpi",
            "sum(wal_records)::text AS wal_records",
        ]);
    }
    if version_num >= 170_000 {
        columns.push(
            "sum(jit_generation_time + jit_inlining_time + jit_optimization_time + jit_emission_time + jit_deform_time)::text AS jit_ms",
        );
        columns.push("sum(jit_functions)::text AS jit_functions");
    } else if version_num >= 150_000 {
        columns.push(
            "sum(jit_generation_time + jit_inlining_time + jit_optimization_time + jit_emission_time)::text AS jit_ms",
        );
        columns.push("sum(jit_functions)::text AS jit_functions");
    }
    columns
}

fn costs_scope(toplevel: bool) -> String {
    format!(
        "dbid = (SELECT oid FROM pg_database WHERE datname = current_database()){}",
        if toplevel { " AND toplevel" } else { "" }
    )
}

/// Query per-statement planning, WAL, and JIT costs for query IDs bound as `$1::bigint[]`.
pub fn statement_costs_sql(
    relation: &QuotedRelation,
    version_num: u32,
    toplevel: bool,
    identity_projection: &str,
    identity_group: &str,
) -> Option<String> {
    let columns = costs_columns(version_num);
    if columns.is_empty() {
        return None;
    }
    let columns = columns.join(", ");
    let scope = costs_scope(toplevel);
    let requested = "queryid = ANY($1::bigint[])";
    let selected = |source: &str, predicate: &str| {
        format!("SELECT {identity_projection}, {columns} FROM {source} WHERE {predicate} GROUP BY {identity_group}")
    };
    if version_num < 170_000 {
        return Some(selected(relation.as_str(), &format!("{scope} AND {requested}")));
    }

    // PG17 exposes per-entry reset clocks. Read the selected costs and their database denominator
    // from one population, without materializing query text or returning unrelated entries.
    Some(format!(
        "WITH population AS MATERIALIZED (
             SELECT {identity_group}, calls, rows, total_plan_time, plans, wal_bytes, wal_fpi, wal_records,
                    jit_generation_time, jit_inlining_time, jit_optimization_time, jit_emission_time,
                    jit_deform_time, jit_functions
             FROM {relation} WHERE {scope}
         )
         SELECT selected.*, totals.*
         FROM ({entries}) selected CROSS JOIN (SELECT {totals} FROM population) totals",
        entries = selected("population", requested),
        totals = wal_total_projection(),
    ))
}

fn wal_total_projection() -> String {
    format!(
        "sum(wal_bytes)::text AS wal, {} AS reset_from, {} AS reset_until,
         (count(*) FILTER (WHERE stats_since IS NULL))::text AS unknown_reset",
        iso_micros("min(stats_since)"),
        iso_micros("max(stats_since)"),
    )
}

/// A busy entry can advance while plans are collected. Do not mix its new WAL, planning or JIT
/// totals with the earlier execution and affected-row counts used by shared checks.
fn matches_ranked_counters(query: &crate::scan::PostgresStatement, row: &impl NativeRow) -> bool {
    let count = |field| row.value(field).flatten().and_then(exact_count).map(|value| value as f64);
    count("calls") == Some(query.executions) && query.rows.is_none_or(|rows| count("rows") == Some(rows))
}

/// The entry and its database denominator must come from the same materialized population.
fn matching_database_wal(identity: &NativeQueryIdentity, row: &impl NativeRow) -> Option<f64> {
    let since = identity.qualifiers.get("stats_since")?;
    let reset = |field| canonical_time(row.value(field).flatten()?).ok();
    if row.value("unknown_reset").flatten()? != "0"
        || reset("reset_from").as_ref() != Some(since)
        || reset("reset_until").as_ref() != Some(since)
    {
        return None;
    }
    let total_bytes = opt_number(row, "wal")?;
    let own = opt_number(row, "wal_bytes")?;
    (total_bytes > 0.0 && (0.0..=total_bytes).contains(&own)).then_some(total_bytes)
}

/// Optional cost enrichment cannot repair a changed or missing native entry. Different user/reset/process rows
/// remain independent even when their numeric queryid or representative SQL text happens to match.
pub(crate) fn attach_cost_rows<R: NativeRow>(queries: &mut [crate::scan::PostgresStatement], rows: &[R]) -> Result<()> {
    let mut by_identity = std::collections::HashMap::new();
    for row in rows {
        let identity = scan_identity(row)?;
        if by_identity.insert(identity.native().key()?, row).is_some() {
            return Err(CollectionStop::InvalidPage.error());
        }
    }
    for query in queries {
        let Some(identity) = &query.native_identity else { continue };
        let Some(&row) = by_identity.get(&identity.native().key()?) else { continue };
        if !matches_ranked_counters(query, row) {
            continue;
        }
        let denominator = matching_database_wal(identity, row);
        let costs = statement_costs(query.costs.take().unwrap_or_default(), |name| opt_number(row, name), denominator);
        query.costs = (!costs.is_empty()).then_some(costs);
    }
    Ok(())
}

// Preserve measured zeroes: no JIT or WAL is evidence too. Missing columns on older versions stay unknown.
fn statement_costs(mut costs: QueryCosts, number: impl Fn(&str) -> Option<f64>, total_wal: Option<f64>) -> QueryCosts {
    // Zero plans means track_planning is off, not free planning.
    costs.plans = number("plans").filter(|n| *n > 0.0);
    costs.plan_ms = costs.plans.and(number("plan_ms"));
    costs.log_bytes = number("wal_bytes");
    costs.log_share = match (costs.log_bytes, total_wal) {
        (Some(own), Some(all)) if all > 0.0 => Some((own / all).min(1.0)),
        _ => None,
    };
    costs.log_full_pages = costs.log_bytes.and(number("wal_fpi"));
    costs.jit_functions = number("jit_functions");
    costs.jit_ms = costs.jit_functions.and(number("jit_ms"));
    costs
}

#[cfg(test)]
mod parallel_worker_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::{QueryIdGeneration, SourcePartition};

    #[test]
    fn measured_zero_costs_survive_but_unsupported_costs_remain_unknown() {
        let costs = statement_costs(Default::default(), |_| Some(0.0), Some(500.0));
        assert_eq!(costs.log_bytes, Some(0.0));
        assert_eq!(costs.log_share, Some(0.0));
        assert_eq!(costs.log_full_pages, Some(0.0));
        assert_eq!(costs.jit_functions, Some(0.0));
        assert_eq!(costs.jit_ms, Some(0.0));
        assert_eq!(costs.plan_ms, None, "disabled planning instrumentation is still unknown");
        assert!(!costs.is_empty());
        let unavailable = statement_costs(costs, |_| None, None);
        assert!(unavailable.is_empty(), "a missing column must not inherit an older measurement");
        let no_wal = statement_costs(Default::default(), |_| Some(0.0), Some(0.0));
        assert_eq!(no_wal.log_share, None, "zero total WAL has no defined share");
    }

    #[test]
    fn cost_columns_follow_the_version() {
        assert!(costs_columns(120_000).is_empty());
        assert!(costs_columns(130_000).iter().any(|c| c.contains("total_plan_time")));
        assert!(!costs_columns(140_000).iter().any(|c| c.contains("jit")));
        assert!(costs_columns(150_000).iter().any(|c| c.contains("jit_emission_time")));
        assert!(costs_columns(170_000).iter().any(|c| c.contains("jit_deform_time")));
    }

    /// A scan has places for the statements that wrote the most log. An older version of the extension doesn't count that, nor
    /// the time for plans, and a question for a counter that is missing would bring no statements at all.
    #[test]
    fn a_scan_weighs_the_log_and_the_plans_only_where_the_extension_counts_them() {
        let relation = crate::probe::statements_relation("public", &culprit_postgres_portable::PROFILE).unwrap();
        for version in [130_000, 150_000, 180_000] {
            let sql = statements_base(&relation, version, false);
            assert!(sql.contains("sum(s.total_exec_time+s.total_plan_time)::float8 AS w0"), "{sql}");
            assert!(sql.contains("sum(s.wal_bytes)::float8 AS w3"), "{sql}");
        }
        let old = statements_base_legacy(&relation);
        assert!(!old.contains("total_plan_time") && !old.contains("wal_bytes"), "{old}");
        assert!(old.contains("sum(s.total_time)::float8 AS w0") && old.contains("sum(s.calls)::float8 AS w1"), "{old}");
        assert!(old.contains("sum(0)::float8 AS w3"), "{old}");
    }

    #[test]
    fn statement_sql_builders_require_typed_relations_and_base_subqueries() {
        let normalize = |src: &str| {
            src.split("#[cfg(test)]")
                .next()
                .unwrap()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .replace("( ", "(")
        };
        let statements = normalize(include_str!("statements.rs"));
        let workload = normalize(include_str!("statements/workload.rs"));
        let recorded = normalize(include_str!("statements/recorded.rs"));
        let probe = normalize(include_str!("probe.rs"));
        let operational = normalize(include_str!("operational.rs"));
        assert!(
            statements.contains("pub fn aggregated_base(relation: &QuotedRelation,"),
            "aggregated_base must take &QuotedRelation"
        );
        assert!(
            statements.contains("pub async fn acquire_ranked<R, F>(base: &StatementsBase,"),
            "acquire_ranked must take &StatementsBase"
        );
        assert!(
            !statements.contains("format!(\"{}.pg_stat_statements\", quote_ident_for("),
            "statements::query must construct a QuotedRelation instead of ad-hoc format!"
        );
        assert!(workload.contains("pub fn totals_sql(base: &StatementsBase)"), "totals_sql must take &StatementsBase");
        assert!(
            workload.contains("pub fn families_sql(base: &StatementsBase)"),
            "families_sql must take &StatementsBase"
        );
        assert!(
            probe.contains("pub fn statements_access_sql(relation: &QuotedRelation)"),
            "statements_access_sql must take &QuotedRelation"
        );
        assert!(
            probe.contains("pub fn statements_info_sql(info_relation: &QuotedRelation,"),
            "statements_info_sql must take &QuotedRelation"
        );
        assert!(
            recorded.contains("QuotedRelation::qualified(") && !recorded.contains("FROM {schema}.pg_stat_statements"),
            "recorded::NativeColumns::query must build its relation via QuotedRelation"
        );
        assert!(
            operational.contains("QuotedRelation::qualified(") && !operational.contains("FROM {namespace}.{name}"),
            "operational::branch must build its relation via QuotedRelation"
        );
    }

    #[test]
    fn a_statement_keeps_its_id_within_its_cluster_and_each_server_of_it_counts_for_itself() {
        let read = |address: &str| {
            let member = Some(crate::instance::endpoint(address, "5432", "-42").unwrap());
            (HOURS.history)(&SourcePartition::InstanceLocal { member, epoch: Some("start".into()) }).unwrap()
        };
        let (primary, standby) = (read("10.0.0.1"), read("10.0.0.2"));
        assert_eq!(primary.query_ids, QueryIdGeneration::Known { id: "-42".into() });
        assert_eq!(primary.query_ids, standby.query_ids);
        assert_ne!(primary.population, standby.population);
    }
}
