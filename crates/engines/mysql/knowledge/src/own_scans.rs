//! What a saved capture of MySQL or MariaDB says about a database, for a scan that runs without a server.

use crate::{
    MysqlCheck,
    capture_dataset::MysqlCaptureDataset,
    connection_clients,
    facts::MysqlFact,
    galera::{ClusterHealth, MARIADB_GALERA_SOURCE, MariadbGaleraPoint},
    group_replication::{
        MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE, MysqlGroupMember, MysqlGroupReplicationPoint,
    },
    incidents::group_member,
    innodb_transactions::read_views,
    operations::{
        FILES, GLOBAL_STATUS, INNODB_HISTORY_LENGTH, INNODB_METRICS, METADATA_LOCKS, TABLE_IO, TRANSACTIONS, WAITS,
    },
    paged_capture::MysqlSnapshotKind,
    reads::sources::{CLUSTER_HEALTH, FILE_LATENCY, TABLE_WRITES, TABLES},
    saved_cluster::{self, Lasting},
    scan::{
        counted::{date_signals, since_start},
        pressure::{PICOS_PER_MS, oldest_saved_transaction, readings::PressureReadings},
        project_channel,
        signals::file_io,
    },
};
use culprit_check_kit::{SharedCheck, storage::storage_rows};
use culprit_model::{
    Capability, Result, Source as DeclaredSource, SourceState, StateSourceCoverage, UtcInstant,
    coverage::read_outcome,
    derived_diagnosis::EvidenceUse,
    error_detail::DeliveryProblem,
    locate_error,
    native_counters::{MeasurementValue, NativeCounterSet, counter_number},
    resources::{FileIo, Pressure, Replica},
};
use culprit_protocol::{
    DatasetFields::{self, *},
    captured_snapshot::OperationalSource,
    saved_scan::{
        CaptureSubject, CopyFact, OnlyLive, RowUse, RowsBySource, SavedCapture, SavedIndexReads, SavedRow, SavedScans,
        SavedSource, ScanAnswer, ScanParts, ScanRead, ScanSources, ScanUse, rows_by_source,
    },
};
use std::{collections::HashMap, convert::Infallible};

/// A live scan reads the written rows beside the tables, and the tables stand for both. A saved capture has only the
/// written rows. They are what its checks of the tables need, with the tables from another capture.
const SAVED_TABLE_WRITES: DeclaredSource = DeclaredSource { delivers: TABLES.delivers, ..TABLE_WRITES };

impl<Observed, Read, Focus, Source, Row: SavedRow + 'static> SavedScans<Source, Row>
    for MysqlFact<Observed, Read, Focus>
where
    Self: 'static,
    Source: OperationalSource<Row> + 'static,
{
    type Recorded = Infallible;
    type Catalog = Self;

    fn use_in_scan(source: SavedSource<MysqlCaptureDataset>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::DeadlockHistory => ScanUse::Shared,
            SavedSource::Activity => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
            SavedSource::QueryHistory | SavedSource::ResourceHistory => ScanUse::NotCollected,
            SavedSource::Snapshot(dataset) => match dataset {
                StatementCounters | Settings | Sequences | Tables | Indexes | Columns | Statistics | ForeignKeys
                | CheckConstraints | Triggers | Partitions => ScanUse::Shared,
                StatementDefinitions | Objects => ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures),
                CurrentRequestWork | NativeFailures => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
                Jobs => ScanUse::EvidenceOnly(EvidenceUse::Report),
                Operational => ScanUse::Read(ScanRead::Rows(operational)),
                Cleanup => ScanUse::Read(ScanRead::Rows(cleanup)),
                Replication => ScanUse::Read(ScanRead::Copies(copy)),
                ReadableSecondaryRecovery | MaintenanceProgress | RetainedPlans => ScanUse::NotCollected,
                Native(dataset) => match dataset {
                    // A node, a group, the workers and the log of a server belong to no database.
                    MysqlCaptureDataset::Galera
                    | MysqlCaptureDataset::GroupReplication
                    | MysqlCaptureDataset::ThreadPool
                    | MysqlCaptureDataset::ConflictLosers
                    | MysqlCaptureDataset::GroupMemberLog => ScanUse::NotCollected,
                    MysqlCaptureDataset::SessionMemory | MysqlCaptureDataset::ReplicaWriters => {
                        ScanUse::EvidenceOnly(EvidenceUse::Incidents)
                    }
                    MysqlCaptureDataset::RuntimeDistributions => ScanUse::EvidenceOnly(EvidenceUse::Report),
                },
            },
        }
    }

    fn use_for_a_server(source: SavedSource<MysqlCaptureDataset>) -> Option<ScanAnswer<Self, Source, Row>> {
        let SavedSource::Snapshot(dataset) = source else { return None };
        match dataset {
            Native(MysqlCaptureDataset::Galera) => Some(ScanUse::Read(ScanRead::Facts(node::<_, _, _, _, Row>))),
            Native(MysqlCaptureDataset::GroupReplication) => {
                Some(ScanUse::Read(ScanRead::Facts(group::<_, _, _, _, Row>)))
            }
            // They answer an incident about a member.
            Native(MysqlCaptureDataset::GroupMemberLog | MysqlCaptureDataset::ConflictLosers) => {
                Some(ScanUse::EvidenceOnly(EvidenceUse::Incidents))
            }
            // An incident starts when one of its groups stands still.
            Native(MysqlCaptureDataset::ThreadPool) => Some(ScanUse::EvidenceOnly(EvidenceUse::Incidents)),
            _ => None,
        }
    }

    fn supplies(source: SavedSource<MysqlCaptureDataset>) -> &'static [DeclaredSource] {
        match source {
            SavedSource::Snapshot(Operational) => &[FILE_LATENCY, SAVED_TABLE_WRITES],
            SavedSource::Snapshot(Native(MysqlCaptureDataset::Galera | MysqlCaptureDataset::GroupReplication)) => {
                &[CLUSTER_HEALTH]
            }
            _ => &[],
        }
    }

    fn only_live(capability: Capability) -> Option<OnlyLive> {
        match capability {
            Capability::QueryPlans => Some(OnlyLive::NoSavedPlans),
            Capability::IndexUsage => Some(OnlyLive::NoSavedIndexReads),
            _ => None,
        }
    }

    fn index_reads() -> Option<SavedIndexReads> {
        None
    }

    fn rows(source: SavedSource<MysqlCaptureDataset>, _: CaptureSubject) -> RowsBySource {
        let SavedSource::Snapshot(dataset) = source else { return RowsBySource::new() };
        let declared = match dataset {
            Operational => MysqlSnapshotKind::Operational.sources(),
            Cleanup => MysqlSnapshotKind::Cleanup.sources(),
            Replication => MysqlSnapshotKind::Replication.sources(),
            Native(MysqlCaptureDataset::Galera) => vec![MARIADB_GALERA_SOURCE],
            Native(MysqlCaptureDataset::GroupReplication) => {
                vec![MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE]
            }
            _ => Vec::new(),
        };
        rows_by_source(declared, DECIDED)
    }

    /// The host sums up its captures with those of the other engines.
    fn shown_as_recorded(
        _: DatasetFields<MysqlCaptureDataset>,
        _: &SavedCapture<'_, Self, Source, Row>,
    ) -> Result<Option<Vec<Self>>> {
        Ok(None)
    }
}

/// Only the captures with more than one source are here. One source has the answer of its dataset.
const DECIDED: &[(&str, RowUse)] = &[
    (GLOBAL_STATUS, RowUse::Judged(&[SharedCheck::WorkerPressure.name(), MysqlCheck::RowLockWaits.name()])),
    (INNODB_METRICS, RowUse::Judged(&[SharedCheck::HeldCleanup.name()])),
    // They say who is responsible for what the counters beside them show.
    (connection_clients::SOURCE, RowUse::EvidenceOnly(EvidenceUse::Incidents)),
    (read_views::SOURCE, RowUse::EvidenceOnly(EvidenceUse::Incidents)),
    (FILES, RowUse::Judged(&[SharedCheck::SlowStorage.name()])),
    (WAITS, RowUse::Judged(&[MysqlCheck::MetadataLockWaits.name()])),
    (TABLE_IO, RowUse::Judged(&[SharedCheck::OverIndexed.name()])),
    (MYSQL_GROUP_MEMBERS_SOURCE, RowUse::Judged(&[MysqlCheck::ClusterHealth.name()])),
    (MYSQL_GROUP_STATISTICS_SOURCE, RowUse::Judged(&[MysqlCheck::ClusterHealth.name()])),
];

/// The counters of the whole server that a finding of these checks rests on, each with its source.
const JUDGED_COUNTERS: &[(&str, &str, &[&str])] = &[
    // For how long the server has counted.
    (GLOBAL_STATUS, "Uptime", &[MysqlCheck::RowLockWaits.name(), MysqlCheck::MetadataLockWaits.name()]),
    (GLOBAL_STATUS, "Innodb_row_lock_waits", &[MysqlCheck::RowLockWaits.name()]),
    (GLOBAL_STATUS, "Innodb_row_lock_time", &[MysqlCheck::RowLockWaits.name()]),
    (WAITS, METADATA_LOCKS, &[MysqlCheck::MetadataLockWaits.name()]),
    (INNODB_METRICS, INNODB_HISTORY_LENGTH, &[SharedCheck::HeldCleanup.name()]),
];

type Fact<Observed, Read, Focus> = MysqlFact<Observed, Read, Focus>;
type OwnRows<'a, Observed, Read, Focus, Source> =
    SavedCapture<'a, Fact<Observed, Read, Focus>, Source, Fact<Observed, Read, Focus>>;

fn node<Observed, Read, Focus, Source, Row>(
    capture: &OwnRows<'_, Observed, Read, Focus, Source>,
) -> Result<ScanParts<Fact<Observed, Read, Focus>, Infallible>>
where
    Source: OperationalSource<Row>,
{
    fn point<Observed, Read, Focus>(fact: &Fact<Observed, Read, Focus>) -> Option<&MariadbGaleraPoint> {
        if let MysqlFact::MariadbGalera(point) = fact { Some(point) } else { None }
    }
    let now = capture.rows.iter().find_map(|&(position, fact)| Some((position, point(fact)?)));
    let before = capture.before.as_ref().and_then(|before| before.rows.iter().copied().find_map(point));
    let lasting = now.map(|(_, now)| saved_cluster::of_node(now, before));
    let mut parts = judged::<_, _, Row>(capture, MARIADB_GALERA_SOURCE, usize::from(now.is_some()), lasting)?;
    parts.about_the_server.extend(now.map(|(position, _)| position));
    Ok(parts)
}

fn group<Observed, Read, Focus, Source, Row>(
    capture: &OwnRows<'_, Observed, Read, Focus, Source>,
) -> Result<ScanParts<Fact<Observed, Read, Focus>, Infallible>>
where
    Source: OperationalSource<Row>,
{
    fn member<Observed, Read, Focus>(fact: &Fact<Observed, Read, Focus>) -> Option<&MysqlGroupMember> {
        let MysqlFact::MysqlGroupReplication(point) = fact else { return None };
        if let MysqlGroupReplicationPoint::Member(member) = point.as_ref() { Some(member) } else { None }
    }
    let members: Vec<_> = capture.rows.iter().filter_map(|&(position, fact)| Some((position, member(fact)?))).collect();
    let now: Vec<_> = members.iter().map(|&(_, member)| member).collect();
    let before = capture.before.as_ref().filter(|before| before.complete);
    let before = before.map(|before| before.rows.iter().copied().filter_map(member).collect::<Vec<_>>());
    let lasting = (!now.is_empty()).then(|| saved_cluster::of_group(&now, before.as_deref()));
    let is_small = lasting.as_ref().is_some_and(Lasting::is_too_small);
    let mut parts = judged::<_, _, Row>(capture, MYSQL_GROUP_MEMBERS_SOURCE, now.len(), lasting)?;
    // How many there are is what the rows of a small group show.
    let shows = |member| is_small || !group_member::recovered(member);
    parts.about_the_server.extend(members.iter().filter(|(_, member)| shows(member)).map(|(position, _)| *position));
    Ok(parts)
}

/// `source` is what the capture calls the read that the check asks for.
fn judged<Own, Source, Row>(
    capture: &SavedCapture<'_, Own, Source, Own>,
    source: &str,
    rows: usize,
    lasting: Option<Lasting>,
) -> Result<ScanParts<Own, Infallible>>
where
    Own: From<ClusterHealth>,
    Source: OperationalSource<Row>,
{
    let invalid = || locate_error!(DeliveryProblem::Integrity.error());
    let sources = &capture.source.operational_header().ok_or_else(invalid)?.sources;
    let read = sources.iter().find(|read| read.source == source).ok_or_else(invalid)?;
    let read = StateSourceCoverage { source: CLUSTER_HEALTH.name.into(), ..read.clone() };
    let mut outcome = read_outcome(&read, rows, capture.complete)?;
    if outcome.state == SourceState::Collected && lasting.as_ref().is_some_and(|lasting| lasting.unconfirmed) {
        outcome.state = SourceState::Partial;
        outcome.reason = Some(saved_cluster::missing_confirmation());
    }
    let mut parts = ScanParts::new(ScanSources::Explained(vec![outcome]));
    parts.facts.extend(lasting.and_then(|lasting| lasting.health).map(Own::from));
    Ok(parts)
}

fn copy<Own>(fact: CopyFact<'_, Own>) -> Option<Replica> {
    let CopyFact::Counted(row) = fact else { return None };
    project_channel(&row.measurements)
}

/// The waits for locks since the start, the undo logs that wait for purge, how long each file took, and the rows
/// written to each table.
fn operational<Own, Source: OperationalSource<Row>, Row: SavedRow>(
    capture: &SavedCapture<'_, Own, Source, Row>,
) -> Result<ScanParts<Own, Infallible>> {
    let mut readings =
        PressureReadings::from_saved(capture.counters_of(GLOBAL_STATUS), capture.counters_of(INNODB_METRICS));
    let locks = capture.counters_of(WAITS).find(|waits| waits.identity.id == METADATA_LOCKS);
    readings.metadata_lock_ms = locks.and_then(|locks| Some(rounded(locks, "wait-time")? / PICOS_PER_MS));
    let invalid = || locate_error!(DeliveryProblem::Integrity.error());
    let header = capture.source.operational_header().ok_or_else(invalid)?;
    let from = readings.started_at(&UtcInstant::parse(&header.observed_until)?).map(since_start);
    let outcomes = header.sources.iter().map(|read| {
        let rows = capture.rows().filter(|row| row.sample().source.as_str() == read.source).count();
        // What a live scan calls these reads.
        let name = match read.source.as_str() {
            FILES => FILE_LATENCY.name,
            TABLE_IO => TABLE_WRITES.name,
            own => own,
        };
        read_outcome(&StateSourceCoverage { source: name.into(), ..read.clone() }, rows, capture.complete)
    });
    let mut parts = ScanParts::new(ScanSources::Explained(outcomes.collect::<Result<_>>()?));
    // A read that gave no signal leaves the pressure unknown. An empty one would pass for a quiet server.
    parts.pressure = Some(readings.into_pressure()).filter(|pressure| !pressure.signals.is_empty());
    if let Some((pressure, from)) = parts.pressure.as_mut().zip(from.as_ref()) {
        date_signals(pressure, from);
    }
    for &(position, row) in &capture.rows {
        let (source, counter) = (row.sample().source.as_str(), row.counters().map(|counted| &*counted.identity.id));
        let judged = JUDGED_COUNTERS.iter().filter(|(of, name, _)| *of == source && Some(*name) == counter);
        parts.about_a_check.extend(judged.flat_map(|(.., checks)| *checks).map(|check| (*check, position)));
    }
    let files = capture.rows.iter().filter(|(_, row)| row.sample().source.as_str() == FILES);
    let files: Vec<_> = files.filter_map(|&(row, saved)| Some((row, saved_file(saved.counters()?)))).collect();
    if !files.is_empty() {
        // Files belong to the server, so their subject names no database.
        parts.about = storage_rows("", files.iter().map(|(row, file)| (*row, file)));
        parts.pressure.get_or_insert_default().keep_files(files.into_iter().map(|(_, file)| file).collect());
    }
    let tables = capture.rows.iter().filter(|(_, row)| row.sample().source.as_str() == TABLE_IO);
    let mut written = HashMap::new();
    for (position, table) in tables.filter_map(|&(position, row)| Some((position, row.counters()?))) {
        let schema = table.identity.qualifiers.get("schema").ok_or_else(invalid)?;
        parts.about.push((format!("{schema}.{}", table.identity.id), position));
        let rows = |name| counter_number(table, name);
        written.insert(table.identity.id.clone(), (rows("inserts"), rows("updates"), rows("deletes")));
    }
    if !written.is_empty() {
        parts.catalog = Some(Box::new(move |catalog| {
            catalog.each_table(&mut |table| {
                table.counted_from.clone_from(&from);
                if let Some(rows) = written.get(&table.name) {
                    (table.inserts, table.updates, table.deletes) = *rows;
                }
            });
        }));
    }
    Ok(parts)
}

fn saved_file(counters: &NativeCounterSet) -> FileIo {
    let event = counters.properties.get("event_name").map_or("", String::as_str);
    file_io(&counters.identity.id, event, |name| rounded(counters, name))
}

/// Picoseconds outgrow the numbers that a float holds exactly within hours. An average doesn't need the last digits.
fn rounded(counters: &NativeCounterSet, name: &str) -> Option<f64> {
    match counters.counters.iter().find(|counter| counter.key == name)?.value {
        MeasurementValue::Integer(count) => Some(count.get() as f64),
        MeasurementValue::Real(value) => Some(value),
    }
}

fn cleanup<Own, Source, Row: SavedRow>(
    capture: &SavedCapture<'_, Own, Source, Row>,
) -> Result<ScanParts<Own, Infallible>> {
    let mut parts = ScanParts::new(ScanSources::AsRead);
    let oldest = oldest_saved_transaction(capture.counters_of(TRANSACTIONS));
    parts.pressure = oldest.map(|oldest| Pressure { oldest_transaction: Some(oldest), ..Default::default() });
    Ok(parts)
}

#[cfg(test)]
mod tests;
