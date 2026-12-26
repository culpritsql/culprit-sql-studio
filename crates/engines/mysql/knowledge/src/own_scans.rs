//! What a saved capture of MySQL or MariaDB says about a database, for a scan that runs without a server.

use crate::{
    MysqlCheck,
    capture_dataset::MysqlCaptureDataset,
    facts::MysqlFact,
    galera::{ClusterHealth, MARIADB_GALERA_SOURCE, MariadbGaleraPoint},
    group_replication::{
        MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE, MysqlGroupMember, MysqlGroupReplicationPoint,
    },
    incidents::group_recovered,
    operations::{FILES, GLOBAL_STATUS, INNODB_METRICS, TABLE_IO, TRANSACTIONS, WAITS},
    paged_capture::MysqlSnapshotKind,
    reads::sources::{CLUSTER_HEALTH, FILE_LATENCY},
    saved_cluster::{self, Lasting},
    scan::{
        pressure::{oldest_saved_transaction, readings::PressureReadings},
        project_channel,
        signals::file_io,
    },
};
use culprit_check_kit::{SharedCheck, storage::storage_rows};
use culprit_model::{
    Result, Source as DeclaredSource, SourceState, StateSourceCoverage,
    coverage::read_outcome,
    derived_diagnosis::EvidenceUse,
    error_detail::DeliveryProblem,
    locate_error,
    native_counters::{MeasurementValue, NativeCounterSet},
    resources::{FileIo, Pressure, Replica},
};
use culprit_protocol::{
    DatasetFields::*,
    captured_snapshot::OperationalSource,
    saved_scan::{
        CaptureSubject, CopyFact, RowUse, RowsBySource, SavedCapture, SavedRow, SavedScans, SavedSource, ScanAnswer,
        ScanParts, ScanRead, ScanSources, ScanUse, rows_by_source,
    },
};
use std::convert::Infallible;

impl<Observed, Read, Focus, Source, Row: SavedRow + 'static> SavedScans<Source, Row>
    for MysqlFact<Observed, Read, Focus>
where
    Self: 'static,
    Source: OperationalSource<Row> + 'static,
{
    type Recorded = Infallible;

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
                    // A node and a group belong to no database.
                    MysqlCaptureDataset::Galera | MysqlCaptureDataset::GroupReplication => ScanUse::NotCollected,
                    MysqlCaptureDataset::SessionMemory => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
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
            // MariaDB's thread pool. An incident starts when one of its groups stands still.
            Operational => Some(ScanUse::EvidenceOnly(EvidenceUse::Incidents)),
            _ => None,
        }
    }

    fn supplies(source: SavedSource<MysqlCaptureDataset>) -> &'static [DeclaredSource] {
        match source {
            SavedSource::Snapshot(Operational) => &[FILE_LATENCY],
            SavedSource::Snapshot(Native(MysqlCaptureDataset::Galera | MysqlCaptureDataset::GroupReplication)) => {
                &[CLUSTER_HEALTH]
            }
            _ => &[],
        }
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
}

/// Only the captures with more than one source are here. One source has the answer of its dataset.
const DECIDED: &[(&str, RowUse)] = &[
    (GLOBAL_STATUS, RowUse::Judged(&[SharedCheck::WorkerPressure.name(), MysqlCheck::RowLockWaits.name()])),
    (INNODB_METRICS, RowUse::Judged(&[SharedCheck::HeldCleanup.name()])),
    (FILES, RowUse::Judged(&[SharedCheck::SlowStorage.name()])),
    (WAITS, RowUse::AwaitsCheck(&[])),
    (TABLE_IO, RowUse::AwaitsCheck(&[])),
    (MYSQL_GROUP_MEMBERS_SOURCE, RowUse::Judged(&[MysqlCheck::ClusterHealth.name()])),
    (MYSQL_GROUP_STATISTICS_SOURCE, RowUse::Judged(&[MysqlCheck::ClusterHealth.name()])),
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
    let mut parts = judged::<_, _, Row>(capture, MYSQL_GROUP_MEMBERS_SOURCE, now.len(), lasting)?;
    let absent = members.iter().filter(|(_, member)| !group_recovered(member));
    parts.about_the_server.extend(absent.map(|(position, _)| *position));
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

/// The row locks since the start, the undo logs that wait for purge, and how long each file took.
fn operational<Own, Source: OperationalSource<Row>, Row: SavedRow>(
    capture: &SavedCapture<'_, Own, Source, Row>,
) -> Result<ScanParts<Own, Infallible>> {
    let readings =
        PressureReadings::from_saved(capture.counters_of(GLOBAL_STATUS), capture.counters_of(INNODB_METRICS));
    let invalid = || locate_error!(DeliveryProblem::Integrity.error());
    let sources = &capture.source.operational_header().ok_or_else(invalid)?.sources;
    let outcomes = sources.iter().map(|read| {
        let rows = capture.rows().filter(|row| row.sample().source.as_str() == read.source).count();
        // A live scan reads the files under the name that all engines share.
        let name = if read.source == FILES { FILE_LATENCY.name } else { read.source.as_str() };
        read_outcome(&StateSourceCoverage { source: name.into(), ..read.clone() }, rows, capture.complete)
    });
    let mut parts = ScanParts::new(ScanSources::Explained(outcomes.collect::<Result<_>>()?));
    // A read that gave no signal leaves the pressure unknown. An empty one would pass for a quiet server.
    parts.pressure = Some(readings.into_pressure()).filter(|pressure| !pressure.signals.is_empty());
    let files = capture.rows.iter().filter(|(_, row)| row.sample().source.as_str() == FILES);
    let files: Vec<_> = files.filter_map(|&(row, saved)| Some((row, saved_file(saved.counters()?)))).collect();
    if !files.is_empty() {
        // Files belong to the server, so their subject names no database.
        parts.about = storage_rows("", files.iter().map(|(row, file)| (*row, file)));
        parts.pressure.get_or_insert_default().keep_files(files.into_iter().map(|(_, file)| file).collect());
    }
    Ok(parts)
}

fn saved_file(counters: &NativeCounterSet) -> FileIo {
    let event = counters.properties.get("event_name").map_or("", String::as_str);
    // Picoseconds outgrow the numbers that a float holds exactly within hours. An average doesn't need the last digits.
    file_io(&counters.identity.id, event, |name| {
        match counters.counters.iter().find(|counter| counter.key == name)?.value {
            MeasurementValue::Integer(count) => Some(count.get() as f64),
            MeasurementValue::Real(value) => Some(value),
        }
    })
}

fn cleanup<Own, Source, Row: SavedRow>(
    capture: &SavedCapture<'_, Own, Source, Row>,
) -> Result<ScanParts<Own, Infallible>> {
    let mut parts = ScanParts::new(ScanSources::AsRead);
    let oldest = oldest_saved_transaction(capture.counters_of(TRANSACTIONS));
    parts.pressure = oldest.map(|oldest| Pressure { oldest_transaction: Some(oldest), ..Default::default() });
    Ok(parts)
}
