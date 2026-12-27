//! What PostgreSQL's own facts of a scan say about whether the shared checks can judge it.

use crate::{
    facts::{
        rows::FactIn,
        scan::{OwnScan, settings},
    },
    settings::{cohort::PostgresSettingsRead, settings_problem},
};
use culprit_check_kit::{evidence::requirements::ScanEvidenceSource, own_gaps::OwnGaps};
use culprit_model::LocalizedText;
use culprit_protocol::own_scan::RowOf;

impl<Scan: OwnScan + ScanEvidenceSource> OwnGaps<Scan> for FactIn<RowOf<Scan>> {
    /// The read says whether it met a primary, and whether the server changed under it.
    fn settings_problem(scan: &Scan) -> Option<LocalizedText> {
        settings_problem(&PostgresSettingsRead::advice(settings(scan), scan.identity()), scan.sources())
    }

    /// The shared catalog holds everything that a judgement of an index needs here.
    fn index_catalog_problem(_: &Scan, _: &dyn Fn(&str, &str) -> bool) -> Option<LocalizedText> {
        None
    }

    /// PostgreSQL never repeats a statement by itself.
    fn counts_retries(_: &Scan, _: &str) -> bool {
        false
    }
}
