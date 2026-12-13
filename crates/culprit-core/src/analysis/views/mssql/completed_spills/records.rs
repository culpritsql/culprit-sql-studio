use super::{
    CollectionDescription, CompletedSpillDefinitionRow, CompletedSpillReference, CompletedSpillRuntimeRow,
    NativeDataset, ObjectDefinitionFact, Result, SnapshotDataset, TelemetryRecord, invalid,
};
use culprit_model::{locate_error, plan::digest};
use culprit_mssql::plan_cache::runtime::read::RuntimeSample;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity};

/// The storage owner authenticates the original. Keep its exact row for canonical receipt checks.
pub struct CompletedSpillRecord<'a> {
    pub reference: CompletedSpillReference,
    original: Original<'a>,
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

    pub(super) fn verified_key(&self, source: &CollectionDescription) -> Result<(&str, &str)> {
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

    pub(super) fn runtime(&self) -> Result<CompletedSpillRuntimeRow<'_>> {
        let (Original::Native(row) | Original::Captured(TelemetryRecord::Operational(row))) = self.original else {
            return Err(locate_error!(invalid()));
        };
        let sample = row.cached_runtime().ok_or_else(|| locate_error!(invalid()))?;
        Ok(CompletedSpillRuntimeRow { reference: &self.reference, sample })
    }

    pub(super) fn definition(
        &self,
        source: &CollectionDescription,
        dataset: SnapshotDataset,
    ) -> Result<CompletedSpillDefinitionRow<'_>> {
        let Original::Captured(TelemetryRecord::ObjectDefinition(record)) = self.original else {
            return Err(locate_error!(invalid()));
        };
        if !record.fact.native_plan_proofs_match(source) {
            return Err(locate_error!(invalid()));
        }
        let (context, statement) = match (&record.fact, dataset) {
            (
                ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlCachedDefinition(definition),
                )),
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)),
            ) => (&definition.context, &definition.statement),
            (
                ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlRetainedPlan(definition),
                )),
                SnapshotDataset::RetainedPlans,
            ) => (&definition.context, &definition.statement),
            _ => return Err(locate_error!(invalid())),
        };
        Ok(CompletedSpillDefinitionRow { context, statement, reference: &self.reference })
    }
}

impl Original<'_> {
    fn native_key(self) -> Result<String> {
        let identity = match self {
            Self::Native(row) => {
                NativeRecordIdentity::Operational { source: row.source.to_string(), key: row.key.clone() }
            }
            Self::Captured(record) => record.native_identity(),
        };
        serde_json::to_vec(&identity).map(|bytes| digest(&bytes)).map_err(|_| locate_error!(invalid()))
    }
}
