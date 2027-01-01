//! Native backend-cache and SLRU reads and their exact retained counters.
use std::collections::BTreeSet;

use crate::backend_activity::HostSession;
use crate::retention::{MAX_TRANSACTION_METADATA_RETAINERS, RetentionObservation, RetentionSnapshot};
use culprit_model::{
    ActivityKey, Counter, Error, MeasurementScope, ObservationBounds, Result, SourceState,
    coverage::{SourcePart, WhyPartial},
    identity::BlockingRequestState,
    ids::valid_evidence_key,
    resources::{CleanupHolder, CleanupHorizon},
    time::canonical_time,
};
use culprit_protocol::{
    CollectionStop, NativeReadContext, NativeRow,
    activity::{ActivityLock, RequestPoint},
    declared_reads::{NestedTexts, ReadRow, Shared, Texts},
};
use family_knowledge::{activity::metadata_query, iso_micros};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod answer;
pub mod continuation;
mod incident;
pub use answer::TransactionMetadataAnswer;
pub use incident::SlruOriginal;
pub mod report;
mod slru_comparison;
#[cfg(test)]
pub(crate) mod test_support;
use culprit_protocol::ActivityWaitClass;
pub use slru_comparison::{PostgresSlruChange, PostgresSlruChangeGap, PostgresSlruCounterChange, SlruEndpoint};

/// Native wait-family semantics supplied by the provider, never inferred from arbitrary lock counts or SQL.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum TransactionMetadataWait {
    Subtransaction,
    MultiXact,
}
impl TransactionMetadataWait {
    pub fn from_class(class: ActivityWaitClass) -> Option<Self> {
        match class {
            ActivityWaitClass::SubtransactionMetadata => Some(Self::Subtransaction),
            ActivityWaitClass::MultiTransactionMetadata => Some(Self::MultiXact),
            _ => None,
        }
    }
    pub const fn class(self) -> ActivityWaitClass {
        match self {
            Self::Subtransaction => ActivityWaitClass::SubtransactionMetadata,
            Self::MultiXact => ActivityWaitClass::MultiTransactionMetadata,
        }
    }
}

pub fn native_wait_class(native: Option<&str>) -> Option<ActivityWaitClass> {
    match native {
        Some("LWLock: SubtransSLRU" | "LWLock: SubtransBuffer") => Some(ActivityWaitClass::SubtransactionMetadata),
        Some(
            "LWLock: MultiXactMemberSLRU"
            | "LWLock: MultiXactMemberBuffer"
            | "LWLock: MultiXactOffsetSLRU"
            | "LWLock: MultiXactOffsetBuffer"
            | "LWLock: MultiXactGen"
            | "LWLock: MultiXactTruncation",
        ) => Some(ActivityWaitClass::MultiTransactionMetadata),
        _ => None,
    }
}

pub const POSTGRES_TRANSACTION_METADATA_SOURCE: &str = "postgres-transaction-metadata";
pub const MAX_TRANSACTION_METADATA_BACKENDS: usize = 32;
/// One initial wait and one independently qualified continuation per episode.
pub const MAX_TRANSACTION_METADATA_OBSERVATIONS: usize = 2;

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

pub struct NativeBackendCache {
    pub backend_id: u32,
    pub cached_subxids: Option<u32>,
    pub overflowed: Option<bool>,
}

impl NativeBackendCache {
    pub fn decode(row: &impl NativeRow) -> Result<Self> {
        let backend_id = row
            .value("native_backend_id")
            .flatten()
            .ok_or_else(invalid)?
            .parse::<u64>()
            .map_err(|_| invalid())?
            .try_into()
            .map_err(|_| invalid())?;
        let cached_subxids = optional_u32(row, "native_cached_subxids")?;
        let overflowed = optional_flag(row, "native_overflowed")?;
        if backend_id > i32::MAX as u32 || cached_subxids.is_some() != overflowed.is_some() {
            return Err(invalid());
        }
        Ok(Self { backend_id, cached_subxids, overflowed })
    }
}

pub fn slru_names(version: u32) -> [&'static str; 3] {
    PostgresSlruKind::ALL.map(|kind| {
        let (legacy, current) = kind.names();
        if version < 170_000 { legacy } else { current }
    })
}
/// Output/lookup bounds do not bound internal backend-status or SLRU snapshot work. The longer a transaction is open, the
/// more snapshots look up its subtransactions, so the oldest ones come first after the session that waits.
pub fn query(version: u32, focus_pid: u32, limit: usize) -> Result<String> {
    if version < 160_000 || focus_pid == 0 || !(1..=MAX_TRANSACTION_METADATA_BACKENDS + 1).contains(&limit) {
        return Err(invalid());
    }
    let names = slru_names(version).map(|name| format!("'{name}'")).join(",");
    let ctes = format!(
        r#"backend_cache AS MATERIALIZED (
        SELECT bid AS native_backend_id,pg_catalog.pg_stat_get_backend_pid(bid) AS native_pid,
        pg_catalog.pg_stat_get_backend_start(bid) AS native_backend_start,
        pg_catalog.pg_stat_get_backend_dbid(bid) AS native_database_oid,
        pg_catalog.pg_stat_get_backend_xact_start(bid) AS native_transaction_start,
        cache.subxact_count AS native_cached_subxids,cache.subxact_overflowed AS native_overflowed
        FROM pg_catalog.pg_stat_get_backend_idset() AS backend(bid)
        CROSS JOIN LATERAL pg_catalog.pg_stat_get_backend_subxact(bid) AS cache(subxact_count,subxact_overflowed)
        WHERE pg_catalog.pg_stat_get_backend_dbid(bid)=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
        AND pg_catalog.pg_stat_get_backend_pid(bid)<>pg_catalog.pg_backend_pid()
    ),slru_points AS MATERIALIZED (
        SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.to_jsonb(s) ORDER BY s.native_name),'[]'::jsonb)::text AS native_slrus
        FROM (SELECT name AS native_name,{} AS observed_at,{} AS stats_reset,blks_zeroed::text AS blocks_zeroed,
            blks_hit::text AS blocks_hit,blks_read::text AS blocks_read,blks_written::text AS blocks_written,
            blks_exists::text AS blocks_exists,flushes::text AS flushes,truncates::text AS truncates
            FROM pg_catalog.pg_stat_slru WHERE name IN ({names})) s
    ),"#,
        iso_micros("pg_catalog.clock_timestamp()"),
        iso_micros("stats_reset")
    );
    let selection = format!(
        r#"SELECT a.*,c.native_backend_id,c.native_cached_subxids,c.native_overflowed
        FROM pg_catalog.pg_stat_activity a JOIN backend_cache c
        ON c.native_pid=a.pid AND c.native_backend_start=a.backend_start AND c.native_database_oid=a.datid
        AND c.native_transaction_start IS NOT DISTINCT FROM a.xact_start
        WHERE a.backend_type='client backend' AND (a.pid={focus_pid} OR c.native_overflowed IS TRUE)
        ORDER BY (a.pid={focus_pid}) DESC,a.xact_start,a.pid"#
    );
    Ok(metadata_query(
        crate::backend_activity::view_columns(version),
        ",a.native_backend_id::text AS native_backend_id,a.native_cached_subxids::text AS native_cached_subxids,a.native_overflowed::text AS native_overflowed,(SELECT native_slrus FROM slru_points) AS native_slrus",
        &selection,
        limit,
        &ctes,
    ))
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum PostgresSlruKind {
    Subtransaction,
    MultiXactMember,
    MultiXactOffset,
}
impl PostgresSlruKind {
    const ALL: [Self; 3] = [Self::Subtransaction, Self::MultiXactMember, Self::MultiXactOffset];

    fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::Subtransaction => ("Subtrans", "subtransaction"),
            Self::MultiXactMember => ("MultiXactMember", "multixact_member"),
            Self::MultiXactOffset => ("MultiXactOffset", "multixact_offset"),
        }
    }
}

/// A cluster-shared point of cumulative operations. stats_reset is independent of the process epoch.
/// These totals are neither an interval rate nor I/O owned by any observed request.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[engine_owners(fixed = culprit_postgres_portable::ID)]
pub struct PostgresSlruCounters {
    pub kind: PostgresSlruKind,
    pub native_name: String,
    pub observed_at: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub stats_reset: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocks_zeroed: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocks_hit: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocks_read: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocks_written: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocks_exists: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub flushes: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub truncates: Option<Counter>,
}
impl PostgresSlruCounters {
    pub fn is_valid(&self) -> bool {
        let (legacy_name, current_name) = self.kind.names();
        (self.native_name == legacy_name || self.native_name == current_name)
            && canonical_time(&self.observed_at).is_ok()
            && self.stats_reset.as_deref().is_none_or(|reset| canonical_time(reset).is_ok())
            && [
                self.blocks_zeroed,
                self.blocks_hit,
                self.blocks_read,
                self.blocks_written,
                self.blocks_exists,
                self.flushes,
                self.truncates,
            ]
            .into_iter()
            .flatten()
            .all(|value| i64::try_from(value.get()).is_ok())
    }
}

fn optional_u32(row: &impl NativeRow, name: &str) -> Result<Option<u32>> {
    row.value(name)
        .ok_or_else(invalid)?
        .map(|raw| {
            Counter::parse(raw)
                .ok()
                .and_then(|value| i32::try_from(value.get()).ok())
                .map(|value| value as u32)
                .ok_or_else(invalid)
        })
        .transpose()
}

fn optional_flag(row: &impl NativeRow, name: &str) -> Result<Option<bool>> {
    match row.value(name) {
        Some(None) => Ok(None),
        Some(Some("t" | "true" | "on" | "1")) => Ok(Some(true)),
        Some(Some("f" | "false" | "off" | "0")) => Ok(Some(false)),
        Some(Some(_)) => Err(invalid()),
        None => Err(invalid()),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SlruRow {
    native_name: String,
    observed_at: String,
    #[serde(deserialize_with = "Option::deserialize")]
    stats_reset: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    blocks_zeroed: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    blocks_hit: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    blocks_read: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    blocks_written: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    blocks_exists: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    flushes: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    truncates: Option<Counter>,
}
pub fn decode_slrus(raw: &str, version: u32) -> Result<Vec<PostgresSlruCounters>> {
    let values: Vec<SlruRow> = serde_json::from_str(raw).map_err(|_| invalid())?;
    if values.len() > 3 {
        return Err(invalid());
    }
    let names = slru_names(version);
    let mut kinds = BTreeSet::new();
    values
        .into_iter()
        .map(|row| {
            let index = names.iter().position(|name| *name == row.native_name).ok_or_else(invalid)?;
            let kind = PostgresSlruKind::ALL[index];
            let point = PostgresSlruCounters {
                kind,
                native_name: row.native_name,
                observed_at: canonical_time(&row.observed_at)?,
                stats_reset: row.stats_reset,
                blocks_zeroed: row.blocks_zeroed,
                blocks_hit: row.blocks_hit,
                blocks_read: row.blocks_read,
                blocks_written: row.blocks_written,
                blocks_exists: row.blocks_exists,
                flushes: row.flushes,
                truncates: row.truncates,
            };
            if !point.is_valid() || !kinds.insert(kind) {
                return Err(invalid());
            }
            Ok(point)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention::RetentionCoverage;
    use serde_json::json;

    /// Otherwise the report says that rows are missing although the request had ended, or the other way round.
    #[test]
    fn an_answer_that_lacks_something_says_whether_the_request_had_already_ended() {
        let said = |request_end| {
            let point = NativeTransactionPoint {
                observed_at: "2020-01-01T12:00:00Z".into(),
                database_oid: "42".into(),
                database: "shop".into(),
                focus: test_support::waiting_key(),
                request_end,
                caches: vec![],
                cache_rows: 0,
                cache_limited: false,
                slrus: vec![],
                retention: RetentionSnapshot {
                    holders: vec![],
                    sources: vec![],
                    coverage: RetentionCoverage { native_sources: vec![], qualified_horizons: vec![] },
                },
                retainer_rows: 0,
                retainer_limited: false,
            };
            NativeTransactionPoint::coverage(Some(&point)).why_partial
        };
        assert_eq!(said(BlockingRequestState::SameStatement), Some(WhyPartial::LeftOut));
        for ended in [BlockingRequestState::Changed, BlockingRequestState::Missing] {
            assert_eq!(said(ended), Some(WhyPartial::RequestsGone));
        }
    }

    #[test]
    fn original_slru_uses_its_native_names_clocks_and_exact_counter_digits() {
        let record = json!({
            "native_name": "subtransaction",
            "observed_at": "2026-01-02T03:04:05.000001Z",
            "stats_reset": "2026-01-02T00:00:00Z",
            "blocks_zeroed": "0",
            "blocks_hit": "9223372036854775807",
            "blocks_read": null, "blocks_written": null, "blocks_exists": null,
            "flushes": null, "truncates": null,
        });
        let input = |row: &serde_json::Value| serde_json::to_string(&[row]).unwrap();
        let points = decode_slrus(&input(&record), 180_000).unwrap();
        assert_eq!(points[0].observed_at, "2026-01-02T03:04:05.000001000Z");
        assert_eq!(points[0].stats_reset.as_deref(), Some("2026-01-02T00:00:00Z"));
        assert_eq!(points[0].blocks_hit, Some(Counter::new(9_223_372_036_854_775_807)));
        assert_eq!(points[0].blocks_read, None);
        let wire = serde_json::to_vec(&points[0]).unwrap();
        assert_eq!(serde_json::from_slice::<PostgresSlruCounters>(&wire).unwrap(), points[0]);
        assert!(decode_slrus(&input(&record), 160_000).is_err());
        assert!(decode_slrus(&serde_json::to_string(&[&record, &record]).unwrap(), 180_000).is_err());
        let mut malformed = record;
        malformed["blocks_hit"] = json!("9223372036854775808");
        assert!(decode_slrus(&input(&malformed), 180_000).is_err());
    }
}

/// The host lends the validated actor rather than reconstructing native identity from display text.
pub trait TransactionActor {
    fn transaction_witness(&self) -> Option<ActorWitness<'_>>;
    fn transaction_database_matches(&self, database: &str) -> bool;
}

pub struct ActorWitness<'a> {
    pub key: &'a ActivityKey,
    pub database_oid: Option<&'a str>,
    pub backend_type: Option<&'a str>,
    pub idle: bool,
    pub statement_available: bool,
}
/// Backend-ID is a native statistics index, distinct from the PID/session generation carried by actor.
/// Overflow describes the top-level transaction's cache, not the statement that generated its children.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct PostgresSubtransactionCache<Actor> {
    pub backend_id: u32,
    pub actor: Actor,
    #[serde(deserialize_with = "Option::deserialize")]
    pub transaction_started_at: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub cached_subxids: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub overflowed: Option<bool>,
}
impl<Actor> PostgresSubtransactionCache<Actor> {
    pub fn map_actor<Bound>(self, bind: impl FnOnce(Actor) -> Bound) -> PostgresSubtransactionCache<Bound> {
        PostgresSubtransactionCache {
            actor: bind(self.actor),
            backend_id: self.backend_id,
            transaction_started_at: self.transaction_started_at,
            cached_subxids: self.cached_subxids,
            overflowed: self.overflowed,
        }
    }
}

impl<Actor: TransactionActor> PostgresSubtransactionCache<Actor> {
    pub fn is_valid(&self) -> bool {
        let Some(actor) = self.actor.transaction_witness() else { return false };
        self.backend_id <= i32::MAX as u32
            && self.cached_subxids.is_none_or(|count| count <= i32::MAX as u32)
            && actor
                .key
                .session
                .id
                .parse::<u32>()
                .is_ok_and(|pid| pid > 0 && pid <= i32::MAX as u32 && pid.to_string() == actor.key.session.id)
            && canonical_time(&actor.key.session.generation).is_ok()
            && actor.key.request.as_ref().is_none_or(|request| canonical_time(&request.generation).is_ok())
            && actor.backend_type == Some("client backend")
            && self.cached_subxids.is_some() == self.overflowed.is_some()
            && self.transaction_started_at.as_deref().is_none_or(|at| canonical_time(at).is_ok())
            && actor.key.transaction.as_deref().is_none_or(|at| Some(at) == self.transaction_started_at.as_deref())
            && (!actor.idle || !actor.statement_available)
    }
}

/// One selected native read. The bounded backend roster is confined to the selected database; it cannot
/// establish absence of overflow elsewhere in the cluster, or identify the exact cause of an SLRU wait.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct PostgresTransactionMetadata<Actor> {
    pub observed_at: String,
    pub database_oid: String,
    pub database: String,
    pub focus: ActivityKey,
    pub request_end: BlockingRequestState,
    pub caches: Vec<PostgresSubtransactionCache<Actor>>,
    pub cache_rows: u32,
    pub cache_limited: bool,
    pub slrus: Vec<PostgresSlruCounters>,
    pub retention: RetentionSnapshot,
    pub retainer_rows: u32,
    pub retainer_limited: bool,
}
pub type NativeTransactionPoint = PostgresTransactionMetadata<crate::backend_activity::BackendPoint>;

pub struct TransactionRead {
    pub context: culprit_protocol::NativeReadContext,
    pub point: Option<Box<NativeTransactionPoint>>,
}

impl<N: HostSession, L: ActivityLock> ReadRow for PostgresTransactionMetadata<RequestPoint<N, L>> {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["caches/*/actor/**"],
        asked: &[],
        record: |point, fields| {
            for (index, cache) in point.caches.iter().enumerate() {
                fields.add_request(format_args!("caches/{index}/actor"), &cache.actor);
            }
        },
        mask: |point, grammar| {
            point.caches.iter_mut().for_each(|cache| cache.actor.redact_for_grammar(grammar));
        },
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        Self::key(self)
    }
    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }
}

impl<Actor: TransactionActor> PostgresTransactionMetadata<Actor> {
    pub fn map_actors<Bound: TransactionActor>(
        self,
        mut bind: impl FnMut(Actor) -> Bound,
    ) -> PostgresTransactionMetadata<Bound> {
        PostgresTransactionMetadata {
            observed_at: self.observed_at,
            database_oid: self.database_oid,
            database: self.database,
            focus: self.focus,
            request_end: self.request_end,
            caches: self.caches.into_iter().map(|cache| cache.map_actor(&mut bind)).collect(),
            cache_rows: self.cache_rows,
            cache_limited: self.cache_limited,
            slrus: self.slrus,
            retention: self.retention,
            retainer_rows: self.retainer_rows,
            retainer_limited: self.retainer_limited,
        }
    }

    pub fn coverage(point: Option<&Self>) -> culprit_model::StateSourceCoverage {
        let mut coverage = culprit_model::StateSourceCoverage::collected(
            POSTGRES_TRANSACTION_METADATA_SOURCE.into(),
            u32::from(point.is_some()),
        )
        .with_part(point.and_then(Self::why_partial).map(SourcePart::Because));
        if point.is_some_and(|point| point.cache_limited || point.retainer_limited) {
            coverage.stopped = Some(CollectionStop::RowLimit);
        }
        coverage
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        culprit_model::Digest::id(&("postgres-transaction-metadata-point-v1", &self.focus, &self.observed_at))
            .map(culprit_model::Digest::into_string)
            .map_err(|_| culprit_model::locate_error!(invalid()))
    }
    pub fn is_valid(&self) -> bool {
        let mut backends = BTreeSet::new();
        let mut sessions = BTreeSet::new();
        let mut slrus = BTreeSet::new();
        canonical_time(&self.observed_at).is_ok()
            && self.database_oid.parse::<u32>().is_ok_and(|oid| oid > 0 && oid.to_string() == self.database_oid)
            && valid_evidence_key(&self.database)
            && self.focus.is_valid()
            && self.focus.request.is_some()
            && matches!(
                self.request_end,
                BlockingRequestState::SameStatement | BlockingRequestState::Changed | BlockingRequestState::Missing
            )
            && self.caches.len() <= MAX_TRANSACTION_METADATA_BACKENDS
            && self.cache_rows as usize >= self.caches.len()
            && self.cache_rows as usize <= MAX_TRANSACTION_METADATA_BACKENDS + 1
            && self.cache_limited == (self.cache_rows as usize > self.caches.len())
            && self.caches.iter().all(|row| {
                row.actor.transaction_witness().is_some_and(|actor| {
                    row.is_valid()
                        && (actor.key == &self.focus || row.overflowed == Some(true))
                        && backends.insert(row.backend_id)
                        && sessions.insert(&actor.key.session)
                        && row.actor.transaction_database_matches(&self.database)
                        && actor.database_oid == Some(self.database_oid.as_str())
                })
            })
            && self
                .caches
                .iter()
                .any(|row| row.actor.transaction_witness().is_some_and(|actor| actor.key == &self.focus))
            && self.slrus.len() <= 3
            && self.slrus.iter().all(|row| row.is_valid() && slrus.insert(row.kind))
            && self.retention.is_valid()
            && self.retention.holders.len() <= MAX_TRANSACTION_METADATA_RETAINERS
            && self.retainer_rows as usize >= self.retention.holders.len()
            && self.retainer_rows as usize <= MAX_TRANSACTION_METADATA_RETAINERS + 1
            && self.retainer_limited == (self.retainer_rows as usize > self.retention.holders.len())
            && self.retention.holders.iter().all(|holder| holder.fits_database_capture(&self.database))
    }
    /// Select the exact native session fact from this point, without constructing a request or acquiring SQL.
    /// The source/receipt owner still authenticates this point's database, member, epoch and observation bounds.
    /// A partial native roster may retain a positive holder; it never establishes a unique global oldest.
    pub fn xmin_retaining_session(&self, observed: &RetentionObservation) -> Option<&RetentionObservation> {
        if !self.is_valid() || !self.retention.coverage.qualified_horizons.contains(&CleanupHorizon::Data) {
            return None;
        }
        let holder = self.retention.holders.iter().find(|holder| *holder == observed)?;
        let session = holder.session.as_ref()?;
        (holder.holder == CleanupHolder::Session
            && holder.scope == MeasurementScope::Database
            && holder.database.as_deref() == Some(self.database.as_str())
            && holder.horizons.iter().any(|horizon| horizon.protects.contains(&CleanupHorizon::Data))
            && self.retention.sources.iter().any(|source| {
                source.source == holder.source && matches!(source.state, SourceState::Collected | SourceState::Partial)
            })
            && session
                .id
                .parse::<u32>()
                .is_ok_and(|pid| pid > 0 && pid <= i32::MAX as u32 && pid.to_string() == session.id)
            && canonical_time(&session.generation).is_ok()
            && ObservationBounds::new(&session.generation, &holder.observed_at).is_some())
        .then_some(holder)
    }
    /// Reuse the native actor, role, owner and time proof during capture and report replay.
    pub fn matches_execution(&self, execution: &NativeReadContext) -> bool {
        execution.has_qualified_local_owner()
            && execution.database_writable.is_some()
            && execution.target.database().is_some_and(|db| db.engine == crate::ID && db.database == self.database)
            && self.is_valid()
            && ObservationBounds::new(&execution.observed_from, &execution.observed_until).is_some_and(|bounds| {
                bounds.contains(&self.observed_at)
                    && self.slrus.iter().all(|row| bounds.contains(&row.observed_at))
                    && self.retention.holders.iter().all(|holder| bounds.contains(&holder.observed_at))
            })
    }

    pub fn matches_result(&self, execution: &NativeReadContext, state: SourceState) -> bool {
        self.matches_execution(execution) && (state != SourceState::Collected || self.observation_is_complete())
    }

    pub fn overflowed_backends(&self) -> Vec<culprit_model::NativeActivityIdentity> {
        self.caches
            .iter()
            .filter(|cache| cache.overflowed == Some(true))
            .filter_map(|cache| cache.actor.transaction_witness().map(|witness| witness.key.session.clone()))
            .collect()
    }

    /// Complete only within this documented selected profile, never a cluster-wide culprit census.
    fn why_partial(&self) -> Option<WhyPartial> {
        if self.observation_is_complete() {
            None
        } else if self.request_end == BlockingRequestState::SameStatement {
            Some(WhyPartial::LeftOut)
        } else {
            Some(WhyPartial::RequestsGone)
        }
    }

    pub fn observation_is_complete(&self) -> bool {
        self.is_valid()
            && !self.cache_limited
            && !self.retainer_limited
            && self.slrus.len() == 3
            && self.caches.iter().all(|cache| cache.overflowed.is_some())
            && self.request_end == BlockingRequestState::SameStatement
            && self
                .retention
                .sources
                .iter()
                .all(|source| matches!(source.state, SourceState::Collected | SourceState::Empty))
    }
}
