use super::{
    CollectionDescription, CompletedSpillDefinitionRow, CompletedSpillReference, CompletedSpillRuntimeRow, Result,
    TelemetryRecord, invalid,
};
use culprit_model::locate_error;
use culprit_mssql::plan_cache::runtime::read::RuntimeSample;
use culprit_protocol::DiagnosticEvidenceRef;

/// The storage owner authenticates the original. Keep its exact row for canonical receipt checks.
pub struct CompletedSpillRecord<'a> {
    pub reference: CompletedSpillReference,
    original: Original<'a>,
}

impl AsRef<CompletedSpillReference> for CompletedSpillRecord<'_> {
    fn as_ref(&self) -> &CompletedSpillReference {
        &self.reference
    }
}

#[derive(Clone, Copy)]
enum Original<'a> {
    Captured(&'a TelemetryRecord),
    Native(&'a crate::Observation),
}

impl<'a> CompletedSpillRecord<'a> {
    pub fn captured(reference: DiagnosticEvidenceRef, record: &'a TelemetryRecord) -> Result<Self> {
        if !matches!(record, TelemetryRecord::Operational(_) | TelemetryRecord::ObjectDefinition(_)) {
            return Err(locate_error!(invalid()));
        }
        Ok(Self {
            reference: CompletedSpillReference::Captured { reference: Box::new(reference) },
            original: Original::Captured(record),
        })
    }

    pub fn native_runtime(read_key: String, row: &'a crate::Observation) -> Result<Self> {
        let original = Original::Native(row);
        let observation_key = original.native_key()?;
        Ok(Self { reference: CompletedSpillReference::NativeRead { read_key, observation_key }, original })
    }

    #[cfg(test)]
    pub(super) fn native_key(&self) -> Result<String> {
        self.original.native_key()
    }

    fn verified_key(&self, source: &CollectionDescription) -> Result<(&str, &str)> {
        match (self.original, &self.reference) {
            (Original::Captured(record), CompletedSpillReference::Captured { reference }) => {
                reference.validate_canonical_record(source, record).map_err(|_| locate_error!(invalid()))?;
                match record {
                    TelemetryRecord::Operational(row) => Ok((row.source.as_str(), &row.key)),
                    TelemetryRecord::ObjectDefinition(row) => Ok((&row.source, &row.key)),
                    _ => Err(locate_error!(invalid())),
                }
            }
            (Original::Native(row), CompletedSpillReference::NativeRead { observation_key, .. })
                if row.is_valid() && *observation_key == self.original.native_key()? =>
            {
                Ok((row.source.as_str(), &row.key))
            }
            _ => Err(locate_error!(invalid())),
        }
    }

    pub(super) fn runtime(&self, source: &CollectionDescription) -> Result<(&str, &str, CompletedSpillRuntimeRow<'_>)> {
        let (source, key) = self.verified_key(source)?;
        let (Original::Native(row) | Original::Captured(TelemetryRecord::Operational(row))) = self.original else {
            return Err(locate_error!(invalid()));
        };
        let sample = row.cached_runtime().ok_or_else(|| locate_error!(invalid()))?;
        Ok((source, key, CompletedSpillRuntimeRow { reference: &self.reference, sample }))
    }

    pub(super) fn definition(
        &self,
        source: &CollectionDescription,
    ) -> Result<(&str, &str, CompletedSpillDefinitionRow<'_>)> {
        let (name, key) = self.verified_key(source)?;
        let Original::Captured(TelemetryRecord::ObjectDefinition(record)) = self.original else {
            return Err(locate_error!(invalid()));
        };
        let native = record
            .fact
            .stored_mssql_statement(source)
            .map_err(|_| locate_error!(invalid()))?
            .ok_or_else(|| locate_error!(invalid()))?;
        let (context, statement) = native.statement();
        Ok((name, key, CompletedSpillDefinitionRow { context, statement, reference: &self.reference }))
    }
}

impl Original<'_> {
    fn native_key(self) -> Result<String> {
        match self {
            Self::Native(row) => culprit_mssql::plan_cache::runtime::spills_report::observation_key(row),
            Self::Captured(record) => {
                culprit_protocol::capture_digest(&record.native_identity()).map_err(|_| locate_error!(invalid()))
            }
        }
    }
}
