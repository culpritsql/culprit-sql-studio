//! A standalone settings report can only use the native acquisition carried by its own original.
//! Preserve the received row order and values. The native owner decides their applicability.
use super::projection::SettingSource;
use crate::{
    analytical::evidence::EvidenceDomain,
    original_projection::{
        ExportProjection, OriginalProjection,
        catalog::{CatalogSource, ReadOwner},
        invalid,
        references::verified_range,
        state::{SnapshotEnvelope, SnapshotRow, complete_catalog},
        validate_native_records,
    },
};
use culprit_model::{Result, locate_error, time::canonical_time};
use culprit_protocol::{
    DatasetFields, NativeReadContext, RetainedRecord, TelemetryStream, settings::SettingObservation,
};
use std::collections::BTreeSet;

pub struct RecordedSettings<'a, Row: RetainedRecord> {
    original: &'a dyn OriginalProjection<ExportProjection<Row>>,
    acquisition: &'a NativeReadContext,
    observed_until: &'a str,
    rows: Vec<&'a SettingObservation>,
    complete: bool,
}

impl<'a, Row: RetainedRecord> RecordedSettings<'a, Row>
where
    Row::Source: SettingSource,
    SettingObservation: SnapshotRow<Row>,
{
    pub fn read<D>(original: &'a dyn OriginalProjection<ExportProjection<Row>>) -> Result<Self>
    where
        D: EvidenceDomain<Row = Row, Source = Row::Source>,
    {
        let source = original.source();
        let header = SnapshotEnvelope::snapshot(source).ok_or_else(|| locate_error!(invalid()))?;
        let Some(ReadOwner::CatalogAcquisition(acquisition)) =
            CatalogSource::catalog_scope(source).and_then(|scope| scope.owner)
        else {
            return Err(locate_error!(invalid()));
        };
        if header.dataset != DatasetFields::Settings
            || !header.is_valid()
            || !source.has_settings_acquisition()
            || !acquisition.has_qualified_local_owner()
            || acquisition.database_writable.is_none()
            || &acquisition.target != source.target()
            || canonical_time(&header.observed_from)? != canonical_time(&acquisition.observed_from)?
            || canonical_time(&header.observed_until)? != canonical_time(&acquisition.observed_until)?
            || original.records().len() > header.records as usize
        {
            return Err(locate_error!(invalid()));
        }
        validate_native_records(source, original.records().iter().map(|row| row.row()))?;
        verified_range::<D>(original)?;
        let mut keys = BTreeSet::new();
        let mut rows = Vec::with_capacity(original.records().len());
        for record in original.records() {
            let (name, value) =
                SettingObservation::read(source, &record.row().record).ok_or_else(|| locate_error!(invalid()))?;
            if !keys.insert((&value.namespace, &value.name))
                || !header.accepts(TelemetryStream::SettingObservations, name)
            {
                return Err(locate_error!(invalid()));
            }
            rows.push(value);
        }
        Ok(Self {
            original,
            acquisition,
            observed_until: &header.observed_until,
            rows,
            complete: complete_catalog(original),
        })
    }

    pub fn original(&self) -> &'a dyn OriginalProjection<ExportProjection<Row>> {
        self.original
    }

    pub fn acquisition(&self) -> &'a NativeReadContext {
        self.acquisition
    }

    pub fn observed_until(&self) -> &'a str {
        self.observed_until
    }

    pub fn rows(&self) -> impl ExactSizeIterator<Item = &'a SettingObservation> + '_ {
        self.rows.iter().copied()
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }
}
