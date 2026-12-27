//! PostgreSQL's facts in a host's scan, each by its name. The host checks the envelope of every one of them.

use super::{
    PostgresFact,
    rows::{FactIn, OwnRow},
};
use crate::{
    native_failures::log::PostgresLogFailuresSnapshot, retention::RetentionSnapshot,
    settings::cohort::PostgresSettingsRead, timescale::jobs::evidence::TimescaleJobsSnapshot,
};
use culprit_model::Result;
use culprit_protocol::{
    own_rows::HostSource,
    own_scan::{HostScan, Place, RowOf, ScanFacts},
};

/// The host's scan, as PostgreSQL sees it.
pub trait OwnScan: HostScan<Source: HostSource<Row: OwnRow>> + ScanFacts<FactIn<RowOf<Self>>> {}

impl<Scan> OwnScan for Scan where Scan: HostScan<Source: HostSource<Row: OwnRow>> + ScanFacts<FactIn<RowOf<Scan>>> {}

culprit_protocol::scan_places! {
    PostgresFact in OwnScan;
    SettingsRead(PostgresSettingsRead) => settings, edit settings_mut, set set_settings(Box<PostgresSettingsRead>);
    RetentionRead(RetentionSnapshot) => retention, edit retention_mut, set set_retention(RetentionSnapshot);
    LogFailures(PostgresLogFailuresSnapshot) at Place::Failures => log_failures;
}

/// What TimescaleDB's scheduler runs, and whether the read brought all of it.
pub fn timescale_jobs<Scan: OwnScan>(scan: &Scan) -> Option<(&TimescaleJobsSnapshot<RowOf<Scan>>, bool)> {
    match scan.place(Place::Jobs).ok()?? {
        PostgresFact::TimescaleJobs { snapshot, read_complete } => Some((snapshot, *read_complete)),
        _ => None,
    }
}

pub fn set_timescale_jobs<Scan: OwnScan>(
    scan: &mut Scan,
    jobs: Option<(Box<TimescaleJobsSnapshot<RowOf<Scan>>>, bool)>,
) -> Result<()> {
    let fact = jobs.map(|(snapshot, read_complete)| PostgresFact::TimescaleJobs { snapshot, read_complete });
    scan.fill(Place::Jobs, fact)
}
