//! The counters of a database: its sessions, its conflicts on a standby, and the errors of its subscriptions.
#[cfg(any(test, feature = "native-test-support"))]
use crate::{
    family::scripted::Answers,
    fixtures::{
        replication_rows::native_row,
        scripted::{AT, COUNTED_SINCE},
    },
    memory,
    operational::{STATEMENTS_INFO_SOURCE, sources_of_any_version},
};
use crate::{
    family::{declared::Recipe, rights::OPEN},
    instance::{Metadata, MetadataCatalogs},
    operational::{
        CONFLICTS_SOURCE, SESSIONS_SOURCE, SUBSCRIPTIONS_SOURCE, Selection, decode, selected_query, selected_sources,
    },
    own_scans::DatabaseAnalysis,
    paged_capture::PageRow,
    reads::{
        PostgresDataset,
        declaration::{DeclaredRecipe, PagedRead, SHORT_LIST},
        native::memory::Access,
        page::{Answering, Asked, Form, NamesItsServer, Once, Page},
    },
};
use culprit_model::{Result, releases::Releases};
use culprit_protocol::{
    DatasetFields, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    text_query::Row,
};

pub struct Operational;

impl DeclaredRecipe for Operational {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.operational"),
        version: 3,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Releases::Every),
        on_standby: OnStandby::Answers,
        sources: &[SESSIONS_SOURCE, "pg_database", CONFLICTS_SOURCE, SUBSCRIPTIONS_SOURCE],
        limit: SHORT_LIST,
        rights: OPEN,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Read(DatabaseAnalysis::Counters);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(version: u32, _: bool) -> Answers {
        recorded_of(Selection::Database, version)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "native_name": "xact_commit", "value": { "value": "91204331" } })
    }
}

impl PagedRead for Operational {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::Operational;
    const PAGE: Page = Page {
        capture: "postgres-operational-state",
        catalogs: MetadataCatalogs::Operational,
        names_its_server: NamesItsServer::Always,
        measured_like: None,
        is_of_its_server: false,
        needs_full_visibility: false,
        sources: |server| sources(Selection::Database, server),
        source_of,
        is_whole: |_, _| true,
        same_server: Metadata::same_source,
        servers: |server| {
            let restricted = Metadata { counter_member_access: false, ..server.clone() };
            [server, restricted].map(|server| (server, Access::Unsupported)).into()
        },
        form: Form::Once(Once {
            sql: |asked| sql(Selection::Database, asked),
            parameter: None,
            decode: |row, answering| counters(Selection::Database, row, answering),
        }),
    };
}

pub(super) fn sources(selection: Selection, server: &Metadata) -> Vec<String> {
    selected_sources(server, selection).into_iter().map(str::to_owned).collect()
}

pub(super) fn source_of(row: &PageRow) -> Option<&str> {
    if let PageRow::Counters(source, _) = row { Some(source) } else { None }
}

pub(super) fn sql(selection: Selection, asked: &Asked<'_>) -> Result<String> {
    selected_query(asked.server, asked.limit, selection, asked.memory, asked.profile)
}

pub(super) fn counters(selection: Selection, row: &Row, answering: &Answering<'_>) -> Result<PageRow> {
    decode(row, answering.server, selection).map(|(source, counters)| PageRow::Counters(source, counters))
}

/// The server has the one only with an extension, and the login may not always read the other.
#[cfg(any(test, feature = "native-test-support"))]
const NOT_ALWAYS: [&str; 2] = [STATEMENTS_INFO_SOURCE, memory::SOURCE_NAME];

#[cfg(any(test, feature = "native-test-support"))]
pub(super) fn recorded_of(selection: Selection, version: u32) -> Answers {
    let sources: Vec<_> = sources_of_any_version(selection).filter(|source| view_since(source) <= version).collect();
    let asks_for = |source: &str| format!("SELECT '{source}'::text");
    // The statement with the most of them comes first, because its text also has the parts of the others.
    [[true, true], [true, false], [false, true], [false, false]].into_iter().fold(Answers::default(), |answers, has| {
        let left_out = |source: &str| NOT_ALWAYS.iter().zip(has).any(|(one, has)| *one == source && !has);
        let asked = NOT_ALWAYS.iter().zip(has).filter(|(_, has)| *has).map(|(source, _)| asks_for(source));
        let rows = sources
            .iter()
            .filter(|source| !left_out(source))
            .map(|source| native_row(source, "", recorded_row(source)));
        answers.to([asks_for(sources[0]), ") native_health ".to_owned()].into_iter().chain(asked), rows)
    })
}

/// The first version whose statement asks for the view.
#[cfg(any(test, feature = "native-test-support"))]
fn view_since(source: &str) -> u32 {
    match source {
        "pg_stat_wal" => 140_000,
        memory::SOURCE_NAME => memory::MIN_VERSION,
        SUBSCRIPTIONS_SOURCE => 150_000,
        "pg_stat_io" => 160_000,
        "pg_stat_checkpointer" => 170_000,
        _ => 0,
    }
}

/// https://www.postgresql.org/docs/18/monitoring-stats.html
#[cfg(any(test, feature = "native-test-support"))]
fn recorded_row(source: &str) -> serde_json::Value {
    use serde_json::json;
    let member = json!({"address": "127.0.0.1", "port": "5432", "system_identifier": "42"});
    match source {
        SESSIONS_SOURCE => json!({
            "datid": "16384", "datname": "shop", "numbackends": 14, "xact_commit": 91_204_331, "xact_rollback": 1_204,
            "blks_read": 310_224, "blks_hit": 812_004_551, "deadlocks": 0, "checksum_failures": 0,
            "checksum_last_failure": null, "session_time": 9_120_441_310.5, "sessions": 20_411, "sessions_abandoned": 3,
            "sessions_fatal": 0, "sessions_killed": 0, "stats_reset": COUNTED_SINCE, "counter_observed_at": AT,
            "native_postmaster_started_at": "2026-11-14T00:00:00Z", "native_server_version_num": "180000",
            "native_block_bytes": "8192",
        }),
        "pg_database" => json!({"datname": "shop", "xid_age": 1_204_331, "mxid_age": 311}),
        CONFLICTS_SOURCE => json!({
            "datid": "16384", "datname": "shop", "confl_lock": 1, "confl_deadlock": 0, "stats_reset": COUNTED_SINCE,
            "counter_observed_at": AT, "in_recovery": false, "counter_member": member,
        }),
        SUBSCRIPTIONS_SOURCE => json!({
            "subid": "16500", "subname": "orders_sub", "apply_error_count": 3, "sync_error_count": 0,
            "stats_reset": null, "counter_observed_at": AT, "in_recovery": false, "counter_member": member,
        }),
        "pg_stat_archiver" => json!({
            "archived_count": 4_211, "last_archived_wal": "000000010000001700000042", "last_archived_time": AT,
            "failed_count": 0, "last_failed_wal": null, "last_failed_time": null, "stats_reset": COUNTED_SINCE,
        }),
        "pg_stat_bgwriter" => {
            json!({"buffers_clean": 88_120, "buffers_alloc": 9_310_204, "stats_reset": COUNTED_SINCE})
        }
        "pg_stat_checkpointer" => {
            json!({"num_timed": 8_630, "buffers_written": 5_120_774, "stats_reset": COUNTED_SINCE})
        }
        "pg_stat_wal" => {
            json!({"wal_records": 912_004_113, "wal_bytes": 98_412_004_113_u64, "stats_reset": COUNTED_SINCE})
        }
        "pg_stat_io" => json!({
            "backend_type": "client backend", "object": "relation", "context": "normal", "reads": 310_224,
            "read_time": 0.0, "stats_reset": COUNTED_SINCE,
        }),
        STATEMENTS_INFO_SOURCE => json!({"dealloc": 0, "stats_reset": COUNTED_SINCE}),
        memory::SOURCE_NAME => json!({
            "name": "Buffer Blocks", "off": "8421504", "size": "134217728", "allocated_size": "134217728",
        }),
        other => panic!("nobody knows what {other} answers"),
    }
}
