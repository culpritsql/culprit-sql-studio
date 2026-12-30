//! Driver execution for PostgreSQL replication scan; SQL and context validation live in Knowledge.
use super::*;
use crate::{family::rights::ALL_STATS, replication as knowledge};
use culprit_model::{Platform, SourceFailure, StateSourceCoverage};
use culprit_protocol::{MAX_REPLICATION_OBSERVATIONS, ObservationReadContext};
use std::time::SystemTime;

pub struct Acquired {
    pub replicas: Vec<Replica>,
    pub snapshot: ReplicationRead,
    pub complete_visibility: bool,
    pub profile_unavailable: bool,
}

pub async fn acquire<R: QueryRead>(reader: &mut R, platform: Option<Platform>) -> Result<Acquired> {
    let from = SystemTime::now();
    let row = one(reader, &knowledge::scan_context_sql()).await?;
    let before = knowledge::decode_scan_context(&row)?;
    let profile_unavailable = before.standby && platform == Some(Platform::AmazonAurora);
    let observations = if profile_unavailable {
        // Keep the existing Aurora standby policy; PostgreSQL recovery functions do not establish Aurora apply lag.
        Vec::new()
    } else {
        let rows = reader
            .query(
                &query(
                    before.version,
                    before.standby,
                    &before.database_oid,
                    before.replay_pause_access,
                    MAX_REPLICATION_OBSERVATIONS + 1,
                )?,
                MAX_REPLICATION_OBSERVATIONS + 1,
            )
            .await?;
        if rows.len() > MAX_REPLICATION_OBSERVATIONS {
            return Err(CollectionStop::RowLimit.error());
        }
        rows.iter().map(decode).collect::<Result<Vec<_>>>()?
    };
    let sources = super::sources(before.standby);
    let mut keys = std::collections::BTreeSet::new();
    for row in &observations {
        knowledge::validate_scan_context(row, &before)?;
        if !sources.contains(&row.source) || !keys.insert((&row.source, &row.sample.key)) {
            return Err(invalid());
        }
    }
    let complete_visibility = before.full_visibility
        && observations
            .iter()
            .all(|row| row.sample.measurements.properties.get("full_visibility").map(String::as_str) == Some("true"));
    let sources = sources
        .into_iter()
        .map(|source| {
            if profile_unavailable {
                return StateSourceCoverage::not_applicable(source);
            }
            let records = observations.iter().filter(|row| row.source == source).count() as u32;
            StateSourceCoverage::observed(source, records, complete_visibility)
                .with_failure((!complete_visibility).then(|| SourceFailure::missing(ALL_STATS)))
        })
        .collect();
    let snapshot =
        ReplicationRead { context: ObservationReadContext::collector(from, SystemTime::now())?, sources, observations };
    let replicas = snapshot
        .observations
        .iter()
        .filter(|row| knowledge::concerns_database(&row.sample))
        .filter_map(|row| project(&row.sample))
        .collect();
    Ok(Acquired { replicas, snapshot, complete_visibility, profile_unavailable })
}
