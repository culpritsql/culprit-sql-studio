//! A native position names one cache entry, while an archive position
//! authenticates the canonical bytes. The two authorities cannot be exchanged.

use super::{CompletedSpillDefinitionRow, CompletedSpillReference, CompletedSpillRuntimeRow, ProjectedRow, invalid};
use crate::facts::snapshot::SnapshotSample;
use crate::plan_cache::runtime::{
    read::{StatementRecord, StatementSource, runtime_point},
    spills_report::native::observation_key,
};
use culprit_model::{Result, locate_error};
use culprit_protocol::{DiagnosticEvidenceRef, RetainedRecord, TelemetryStream};

pub struct SpillRecord<'a, S: StatementSource> {
    pub reference: CompletedSpillReference,
    original: Original<'a, S>,
}

enum Original<'a, S: StatementSource> {
    Captured(&'a S::Record),
    Native(&'a S::Runtime),
}

// The record borrows the native row. Copying a reference must not require a clonable reader or payload.
impl<S: StatementSource> Clone for SpillRecord<'_, S> {
    fn clone(&self) -> Self {
        let original = match self.original {
            Original::Captured(row) => Original::Captured(row),
            Original::Native(row) => Original::Native(row),
        };
        Self { reference: self.reference.clone(), original }
    }
}

impl<'a, S: StatementSource> SpillRecord<'a, S> {
    pub fn captured(reference: DiagnosticEvidenceRef, record: &'a S::Record) -> Result<Self> {
        if !matches!(record.stream(), TelemetryStream::OperationalSamples | TelemetryStream::ObjectDefinitions) {
            return Err(locate_error!(invalid()));
        }
        Ok(Self {
            reference: CompletedSpillReference::Captured { reference: Box::new(reference) },
            original: Original::Captured(record),
        })
    }

    pub fn native_runtime(read_key: String, row: &'a S::Runtime) -> Result<Self> {
        let reference = CompletedSpillReference::NativeRead { read_key, observation_key: observation_key(row)? };
        Ok(Self { reference, original: Original::Native(row) })
    }

    fn verified(&self, source: &S) -> Result<StatementRecord<'_, S::Runtime>> {
        match (&self.original, &self.reference) {
            (Original::Captured(record), CompletedSpillReference::Captured { reference }) => {
                reference.validate_canonical_record(source, *record).map_err(|_| locate_error!(invalid()))?;
                source
                    .original_statement(record)
                    .map_err(|_| locate_error!(invalid()))?
                    .ok_or_else(|| locate_error!(invalid()))
            }
            (Original::Native(row), CompletedSpillReference::NativeRead { observation_key: expected, .. })
                if *expected == observation_key(*row)? =>
            {
                Ok(StatementRecord::Runtime(row))
            }
            _ => Err(locate_error!(invalid())),
        }
    }

    pub(super) fn runtime(&self, source: &S) -> ProjectedRow<'_, CompletedSpillRuntimeRow<'_>> {
        let StatementRecord::Runtime(row) = self.verified(source)? else {
            return Err(locate_error!(invalid()));
        };
        let sample = runtime_point(source, row).ok_or_else(|| locate_error!(invalid()))?;
        let identity = row.sample_identity();
        Ok((identity.source.as_str(), identity.key, CompletedSpillRuntimeRow { reference: &self.reference, sample }))
    }

    pub(super) fn definition(&self, owner: &S) -> ProjectedRow<'_, CompletedSpillDefinitionRow<'_>> {
        let StatementRecord::Definition { source, key, statement } = self.verified(owner)? else {
            return Err(locate_error!(invalid()));
        };
        let (context, statement) = statement.statement();
        Ok((source, key, CompletedSpillDefinitionRow { context, statement, reference: &self.reference }))
    }
}
