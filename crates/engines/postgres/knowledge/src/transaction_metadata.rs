//! Native backend-cache and SLRU reads and their exact retained counters.
use std::collections::BTreeSet;

use culprit_model::{Counter, Error, Result, time::canonical_time};
use culprit_protocol::{CollectionStop, NativeRow};
use family_knowledge::{activity::metadata_query, iso_micros};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const POSTGRES_TRANSACTION_METADATA_SOURCE: &str = "postgres-transaction-metadata";
pub const MAX_TRANSACTION_METADATA_BACKENDS: usize = 32;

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
/// Output/lookup bounds do not bound internal backend-status or SLRU snapshot work.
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
        ORDER BY (a.pid={focus_pid}) DESC,a.pid"#
    );
    Ok(metadata_query(
        true,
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
    pub blocks_zeroed: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocks_hit: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocks_read: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocks_written: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocks_exists: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub flushes: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub truncates: Option<String>,
}
impl PostgresSlruCounters {
    pub fn is_valid(&self) -> bool {
        let (legacy_name, current_name) = self.kind.names();
        (self.native_name == legacy_name || self.native_name == current_name)
            && canonical_time(&self.observed_at).is_ok()
            && self.stats_reset.as_deref().is_none_or(|reset| canonical_time(reset).is_ok())
            && [
                &self.blocks_zeroed,
                &self.blocks_hit,
                &self.blocks_read,
                &self.blocks_written,
                &self.blocks_exists,
                &self.flushes,
                &self.truncates,
            ]
            .into_iter()
            .flatten()
            .all(|value| value.parse::<i64>().is_ok_and(|parsed| parsed >= 0 && parsed.to_string() == *value))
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
    blocks_zeroed: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    blocks_hit: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    blocks_read: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    blocks_written: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    blocks_exists: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    flushes: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    truncates: Option<String>,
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
    use serde_json::json;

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
        assert_eq!(points[0].blocks_hit.as_deref(), Some("9223372036854775807"));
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
