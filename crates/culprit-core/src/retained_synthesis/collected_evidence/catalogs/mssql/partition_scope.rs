//! One complete retained partition population must contain a coherent, dense native boundary roster per index.
use super::super::{CatalogContext, ObjectDefinitionFact, ObjectDefinitionRecord, OriginalProjection, TelemetryRecord};
use crate::evidence::NativeProjection;
use culprit_mssql::synthesis::partition_scope::MssqlPartitionScopeChecker;

impl CatalogContext {
    pub(in crate::retained_synthesis::collected_evidence::catalogs) fn partition_scope_is_complete(
        original: &dyn OriginalProjection<NativeProjection>,
    ) -> bool {
        let mut checker = MssqlPartitionScopeChecker::default();
        for row in original.records() {
            let TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
                fact:
                    ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlPartitionBoundary(value),
                    )),
                ..
            }) = &row.row().record
            else {
                return false;
            };
            if !checker.observe(value) {
                return false;
            }
        }
        checker.is_complete()
    }
}
