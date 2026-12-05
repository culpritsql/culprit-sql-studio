//! Validate the retained suspect-page declaration and its native rows.
use culprit_core::{
    Engine, Result, engine_ids,
    telemetry::{
        CollectionDescription, CollectionStop, MssqlDataset, SnapshotDataset, TelemetryRecord, retained_suspect_pages,
        suspect_page_context,
    },
};

pub(super) fn applies(owner: Engine, dataset: &SnapshotDataset) -> bool {
    owner.id() == engine_ids::MSSQL && *dataset == SnapshotDataset::Mssql(MssqlDataset::SuspectPages)
}

pub(super) fn check_description(source: &CollectionDescription) -> Result<()> {
    suspect_page_context(source).map(|_| ())
}

pub(super) fn check_record(source: &CollectionDescription, record: &TelemetryRecord) -> Result<()> {
    let bad_row = || CollectionStop::InvalidPage.error();
    let TelemetryRecord::Operational(row) = record else { return Err(bad_row()) };
    retained_suspect_pages(source, &[row], true).map(|_| ())
}
