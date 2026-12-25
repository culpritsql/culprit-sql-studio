//! What a saved capture of MySQL or MariaDB says about a database, for a scan that runs without a server.

use crate::{
    capture_dataset::MysqlCaptureDataset,
    check_list::MysqlCheck,
    facts::MysqlFact,
    operations::{GLOBAL_STATUS, INNODB_METRICS, TRANSACTIONS},
    scan::{
        pressure::{oldest_saved_transaction, readings::PressureReadings},
        project_channel,
    },
};
use culprit_check_kit::ListedCheck;
use culprit_model::{
    Result,
    derived_diagnosis::EvidenceUse,
    resources::{Pressure, Replica},
};
use culprit_protocol::{
    DatasetFields::*,
    saved_scan::{
        CopyFact, SavedCapture, SavedRow, SavedScans, SavedSource, ScanAnswer, ScanParts, ScanRead, ScanSources,
        ScanUse, ServerRead,
    },
};
use std::convert::Infallible;

impl<Observed, Read, Focus, Source: 'static, Row: SavedRow + 'static> SavedScans<Source, Row>
    for MysqlFact<Observed, Read, Focus>
where
    Self: 'static,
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
                    MysqlCaptureDataset::Galera | MysqlCaptureDataset::GroupReplication => {
                        ScanUse::awaits([MysqlCheck::ClusterHealth.id()])
                    }
                    MysqlCaptureDataset::SessionMemory => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
                    MysqlCaptureDataset::RuntimeDistributions => ScanUse::EvidenceOnly(EvidenceUse::Report),
                },
            },
        }
    }

    fn read_of_a_server(_: SavedSource<MysqlCaptureDataset>) -> Option<ServerRead<Self, Source, Row>> {
        None
    }
}

fn copy<Own>(fact: CopyFact<'_, Own>) -> Option<Replica> {
    let CopyFact::Counted(row) = fact else { return None };
    project_channel(&row.measurements)
}

/// The row locks since the start, and the undo logs that wait for purge.
fn operational<Own, Source, Row: SavedRow>(
    capture: &SavedCapture<'_, Own, Source, Row>,
) -> Result<ScanParts<Own, Infallible>> {
    let readings =
        PressureReadings::from_saved(capture.counters_of(GLOBAL_STATUS), capture.counters_of(INNODB_METRICS));
    let mut parts = ScanParts::new(ScanSources::AsRead);
    // A read that gave no signal leaves the pressure unknown. An empty one would pass for a quiet server.
    parts.pressure = Some(readings.into_pressure()).filter(|pressure| !pressure.signals.is_empty());
    Ok(parts)
}

fn cleanup<Own, Source, Row: SavedRow>(
    capture: &SavedCapture<'_, Own, Source, Row>,
) -> Result<ScanParts<Own, Infallible>> {
    let mut parts = ScanParts::new(ScanSources::AsRead);
    let oldest = oldest_saved_transaction(capture.counters_of(TRANSACTIONS));
    parts.pressure = oldest.map(|oldest| Pressure { oldest_transaction: Some(oldest), ..Default::default() });
    Ok(parts)
}
