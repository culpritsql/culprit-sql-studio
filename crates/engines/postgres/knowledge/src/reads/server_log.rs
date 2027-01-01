//! The failures in the server's log, read through the connection that the collector has anyway.
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::{
    scripted::Answers,
    server_log::{StructuredFormat, connection::log_server::recorded},
};
use crate::{
    family::{
        declared::Recipe,
        server_log::connection::{self, FollowedLog, Gaps, LISTS_LOG, READS_LOG, ServerLog},
    },
    native_failures::PostgresLogFailureObservation,
    own_scans::DatabaseAnalysis,
    reads::{
        declaration::{CONTEXT_QUERIES, DeclaredRecipe, Fills, OwnRead, TELEMETRY, check_release},
        native::{instance, metadata},
    },
};
use culprit_model::{
    Result, SharedResourceIdentity,
    SharedResourceKind::Instance,
    catalog_key,
    coverage::sources::NATIVE_FAILURES,
    derived_diagnosis::EvidenceUse,
    error::{DeclaredRight, SourceRefusal, SwitchOn},
    plan::MAX_NATIVE_FAILURE_OBSERVATIONS,
    releases::Releases,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, DatasetFields, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    followed_log::LogPositions,
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    text_query::QueryRead,
};

/// The context and the server before and after the log, and what the log asks.
const QUERIES: u32 = CONTEXT_QUERIES + 2 + connection::MOST_QUERIES;
const LIMIT: CollectionBudget = CollectionBudget {
    max_snapshot_rows: MAX_NATIVE_FAILURE_OBSERVATIONS as u32,
    page_rows: 256,
    page_bytes: connection::PAGE_BYTES,
    total_bytes: connection::CAPTURE_BYTES,
    max_pages: 64,
    max_queries: QUERIES,
    ..TELEMETRY
};
const RIGHTS: &[DeclaredRight] = &[LISTS_LOG[0], READS_LOG[0]];
/// Where the guide has the steps that a gap names.
const GUIDE: &str = "docs/collector.md";

const GAPS: Gaps = Gaps {
    switched_off: || {
        let configuration = "logging_collector = on, log_destination = 'jsonlog', log_timezone = 'UTC'";
        let words = catalog_key!("provider.postgres.server_log.switched_off");
        SourceRefusal::switched_off_until("log_destination", SwitchOn::new(words, None, configuration))
    },
    without_function: || {
        let words = catalog_key!("provider.postgres.server_log.without_function");
        SourceRefusal::switched_off_until("culprit.read_log", SwitchOn::new(words, None, GUIDE))
    },
};

/// The errors that the server wrote into its log since the last read.
pub struct NativeFailures;

impl DeclaredRecipe for NativeFailures {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.native-failures"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Shared(Instance)],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::NotYet("nobody has measured it yet on a server with many log files or with a fast one"),
        // A standby writes a log of its own.
        on_standby: OnStandby::Answers,
        sources: &[NATIVE_FAILURES],
        limit: LIMIT,
        rights: RIGHTS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        recorded(&recorded_log(), StructuredFormat::Json)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!([{ "sql_state": "53200" }, { "offset": recorded_log().len() }])
    }
}

impl OwnRead for NativeFailures {
    const FILLS: Fills = Fills::Dataset(DatasetFields::NativeFailures);
    fn statements(_: &CollectionBudget, version: &u32) -> Result<Vec<String>> {
        let mut statements = vec![
            crate::instance::metadata_sql(crate::instance::MetadataCatalogs::Activity),
            crate::instance::instance_sql(*version)?,
        ];
        statements.extend(connection::statements());
        Ok(statements)
    }
}

/// What a read of the log has, and of which server.
pub struct LogRead {
    pub server: SharedResourceIdentity,
    /// When this run of the server began. An entry from before belongs to another one.
    pub epoch: String,
    pub observed_from: String,
    pub observed_until: String,
    pub log: FollowedLog<Box<PostgresLogFailureObservation>>,
}

/// `positions` is `None` outside of a collector. Then the read has the newest entries.
pub async fn capture<R: QueryRead>(
    reader: &mut R,
    (host, port): (&str, u16),
    budget: &CollectionBudget,
    approved: Option<Releases>,
    positions: Option<&dyn LogPositions>,
) -> Result<LogRead> {
    budget.validate()?;
    let before = metadata::activity(reader, host, port).await?;
    check_release(approved, before.version)?;
    let server = instance::read(reader, before.version).await?;
    let name = serde_json::to_string(&server.identity).map_err(|_| CollectionStop::InvalidPage.error())?;
    let log = ServerLog { server: &name, epoch: &before.started_at, positions, gaps: GAPS };
    let log = log.follow(reader, budget, |failure| failure).await?;
    // Behind a pooler, the next statement can go to another server. Its log has other bytes at the same place.
    let after = metadata::activity(reader, host, port).await?;
    let last = instance::read(reader, after.version).await?;
    if !after.same_activity_source(&before) || last.identity != server.identity {
        return Err(CollectionStop::SourceChanged.error());
    }
    let (observed_from, observed_until) = (before.at, last.observed_at);
    Ok(LogRead { server: server.identity, epoch: before.started_at, observed_from, observed_until, log })
}

/// The server writes an entry in one line, with its time first. The statement and the texts of the error have a value of a
/// customer. The second entry is a deadlock on a server that logs no statement beside an error, and its text still has
/// those of both sessions.
#[cfg(any(test, feature = "native-test-support"))]
pub(super) fn recorded_log() -> String {
    use culprit_protocol::declared_reads::test_support::CUSTOMER_VALUE;
    let circle = format!(
        "Process 539 waits for ShareLock on transaction 839; blocked by process 545.\n\
         Process 545 waits for ShareLock on transaction 838; blocked by process 539.\n\
         Process 539: UPDATE items SET note = '{CUSTOMER_VALUE}' WHERE id = 1\n\
         Process 545: DELETE FROM items WHERE note = '{CUSTOMER_VALUE}'"
    );
    let out_of_memory = serde_json::json!({
        "state_code": "53200", "message": format!("out of memory: {CUSTOMER_VALUE}"),
        "detail": format!("Failed on {CUSTOMER_VALUE}."),
        "statement": format!("SELECT id FROM items WHERE note = '{CUSTOMER_VALUE}'"),
    });
    let deadlock = serde_json::json!({ "state_code": "40P01", "message": "deadlock detected", "detail": circle });
    let entry = |(line, own): (usize, serde_json::Value)| {
        let session = serde_json::json!({
            "user": "app", "dbname": "shop", "pid": 539, "session_id": "6915c000.21b", "line_num": line + 7,
            "session_start": "2026-11-14 11:30:00 UTC", "vxid": "4/42", "txid": 838,
            "query_id": -9_007_199_254_740_993_i64, "backend_type": "client backend", "remote_host": "client.invalid",
            "remote_port": "54320", "application_name": "shop", "error_severity": "ERROR",
        });
        let fields = [session.to_string(), own.to_string()].map(|part| part[1..part.len() - 1].to_owned()).join(",");
        format!("{{\"timestamp\":\"2026-11-14 12:00:0{line}.000 UTC\",{fields}}}\n")
    };
    [out_of_memory, deadlock].into_iter().enumerate().map(entry).collect()
}

#[cfg(test)]
mod tests;
