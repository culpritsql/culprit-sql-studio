//! A standalone settings report can only use the native acquisition carried by its own original.
//! Preserve the received row order and values. The native owner decides their applicability.
use super::projection::{SettingSource, SettingUse, project};
use crate::{
    analytical::evidence::EvidenceDomain,
    original_projection::{
        OriginalProjection,
        catalog::{CatalogSource, ReadOwner},
        invalid,
        references::verified_range,
        state::{SnapshotEnvelope, SnapshotRow, complete_catalog},
        validate_native_records,
    },
};
use culprit_model::{Result, locate_error, time::canonical_time};
use culprit_protocol::{
    CollectionTarget, DatasetFields, NativeReadContext, RetainedRecord, StateSnapshotDescription, TelemetryStream,
    settings::{RecordedConfiguration, RecordedConfigurationCoverage, SettingObservation},
};
use std::collections::BTreeSet;

/// The rows come from one complete read of the settings. Its server or its database is known, and so is whether the
/// database accepted changes. Settings can be compared across a restart, so nobody needs to know since when it ran.
fn is_one_read<Dataset: PartialEq>(
    header: &StateSnapshotDescription<DatasetFields<Dataset>>,
    acquisition: &NativeReadContext,
    target: &CollectionTarget,
    rows: usize,
) -> Result<bool> {
    let owner_is_known = acquisition.has_qualified_local_owner() || acquisition.names_its_database();
    Ok(owner_is_known
        && header.dataset == DatasetFields::Settings
        && header.is_valid()
        && acquisition.database_writable.is_some()
        && &acquisition.target == target
        && canonical_time(&header.observed_from)? == canonical_time(&acquisition.observed_from)?
        && canonical_time(&header.observed_until)? == canonical_time(&acquisition.observed_until)?
        && rows <= header.records as usize)
}

pub struct RecordedSettings<'a, Row: RetainedRecord> {
    original: &'a OriginalProjection<'a, Row>,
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
    pub fn read<D>(original: &'a OriginalProjection<'a, Row>) -> Result<Self>
    where
        D: EvidenceDomain<Row = Row, Source = Row::Source>,
    {
        let source = original.source();
        let header = SnapshotEnvelope::snapshot(source)
            .filter(|_| source.has_settings_acquisition())
            .ok_or_else(|| locate_error!(invalid()))?;
        let Some(ReadOwner::CatalogAcquisition(acquisition)) =
            CatalogSource::catalog_scope(source).and_then(|scope| scope.owner)
        else {
            return Err(locate_error!(invalid()));
        };
        if !is_one_read(header, acquisition, source.target(), original.records().len())? {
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

    /// Settings decoded individually keep all usable values. Missing or
    /// inapplicable observations prevent a complete configuration verdict.
    pub fn project_rows(&self) -> RecordedConfiguration {
        let source = self.original.source();
        let owner = source.target().engine();
        let mut settings = Vec::with_capacity(self.rows.len());
        let mut complete = self.complete && !self.rows.is_empty();
        for row in self.rows() {
            match project(source, row, &owner, SettingUse::Advice) {
                Ok(Some(setting)) => settings.push(setting),
                Ok(None) | Err(_) => complete = false,
            }
        }
        let coverage =
            if complete { RecordedConfigurationCoverage::Complete } else { RecordedConfigurationCoverage::Partial };
        RecordedConfiguration { settings, coverage }
    }

    pub fn original(&self) -> &'a OriginalProjection<'a, Row> {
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

#[cfg(test)]
mod tests;
