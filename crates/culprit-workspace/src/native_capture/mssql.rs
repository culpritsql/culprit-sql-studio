//! Validate the retained suspect-page declaration and its native rows.
use culprit_core::{
    Engine, ObservationBody, Result, engine_ids,
    facts::{EngineFact, MssqlFact},
    telemetry::{
        CollectionDescription, CollectionStop, MssqlDataset, SnapshotDataset, TelemetryRecord, suspect_page_context,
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
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::SuspectPageHistory(point))) = &row.body else {
        return Err(bad_row());
    };
    if row.source != culprit_core::source_id::SUSPECT_PAGES || !point.fits_source(source) || point.key()? != row.key {
        return Err(bad_row());
    }
    Ok(())
}
