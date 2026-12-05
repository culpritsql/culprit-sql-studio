//! Catalog structure and estimates only. DocDB is not a PostgreSQL heap: no relpages, vacuum or physical-size calls.
use super::metadata::Metadata;
use super::*;
use culprit_core::MeasurementScope;
use culprit_pgwire_host::catalog::{self, KindExt};
use culprit_yugabyte_knowledge::catalog_scan::OriginalRelation;
use culprit_yugabyte_knowledge::family::catalog::DefinitionIdentity as _;
use culprit_yugabyte_knowledge::family::catalog::{DefinitionRead, DefinitionText};
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Tables,
    Indexes,
    Catalog(catalog::Kind),
    Settings,
}
impl Kind {
    pub(crate) fn dataset(self) -> SnapshotDataset {
        match self {
            Self::Tables => SnapshotDataset::Tables,
            Self::Indexes => SnapshotDataset::Indexes,
            Self::Catalog(kind) => kind.dataset(),
            Self::Settings => SnapshotDataset::Settings,
        }
    }
    pub(crate) fn source(self) -> &'static str {
        match self {
            Self::Tables => "pg_class",
            Self::Indexes => "pg_index",
            Self::Catalog(kind) => kind.source(),
            Self::Settings => "pg_settings",
        }
    }
    pub(crate) fn query(self, meta: &Metadata, limit: usize) -> String {
        match self {
            Self::Settings => culprit_yugabyte_knowledge::settings::READ.sql(limit),
            Self::Catalog(kind) => {
                DefinitionRead::new(kind, meta.probe.compatibility, DefinitionText::Withheld, limit).sql()
            }
            Self::Tables => OriginalRelation::Table.sql(limit),
            Self::Indexes => OriginalRelation::Index.sql(limit),
        }
    }
    pub(crate) fn decode(self, row: &Row, meta: &Metadata, limit: usize) -> Result<TelemetryRecord> {
        if matches!(self, Self::Settings) {
            let row = culprit_yugabyte_knowledge::settings::READ.decode(row)?;
            return Ok(TelemetryRecord::Setting(SettingObservation::from_family_setting(row, Some(&meta.node))?));
        }
        let mut estimate = None;
        let mut definition = match self {
            Self::Catalog(kind) => {
                let read = DefinitionRead::new(kind, meta.probe.compatibility, DefinitionText::Withheld, limit);
                NativeCatalogDefinition::from_family_catalog(kind, read.decode(row)?, &meta.probe.oid.to_string())?
            }
            Self::Tables | Self::Indexes => {
                let relation =
                    if matches!(self, Self::Tables) { OriginalRelation::Table } else { OriginalRelation::Index };
                let original = relation.decode(row, meta.probe.oid)?;
                estimate = original.estimate;
                NativeCatalogDefinition {
                    identity: original.identity,
                    object_type: original.object_type.into(),
                    properties: original.properties,
                    definition: None,
                    predicate: None,
                }
            }
            _ => unreachable!(),
        };
        definition.identity.qualifiers.insert("node".into(), meta.node.clone());
        if matches!(self, Self::Tables | Self::Indexes | Self::Catalog(catalog::Kind::Statistics)) {
            let mut counters = vec![];
            if let Some(estimate) = estimate {
                counters.push(NativeCounterSample {
                    value: MeasurementValue::Real(estimate),
                    ..NativeCounterSample::gauge(
                        "estimated-rows",
                        0,
                        CounterUnit::Count,
                        MeasurementScope::Node,
                        "pg_class",
                        "reltuples",
                    )
                });
            }
            let measurements = NativeCounterSet {
                ratios: Vec::new(),
                ratio_gaps: Vec::new(),
                identity: definition.identity.clone(),
                scope: MeasurementScope::Node,
                counters,
                properties: BTreeMap::from([("object_type".into(), definition.object_type.clone())]),
            };
            let key = definition.key()?;
            Ok(TelemetryRecord::Operational(culprit_core::Observation::sample(
                self.source(),
                key,
                culprit_core::ObservationBody::CatalogCounters(Box::new(NativeCatalogCounters {
                    catalog: definition,
                    counters: measurements,
                })),
            )))
        } else {
            Ok(TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
                self.source().into(),
                ObjectDefinitionFact::NativeCatalog(Box::new(definition)),
            )?))
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_table_properties_preserve_false_and_omit_only_explicit_null() {
        let row = Row::from_fields([
            ("native_id".into(), Some("23".into())),
            ("row_estimate".into(), None),
            ("schema_name".into(), Some("shop".into())),
            ("name".into(), Some("orders".into())),
            ("kind".into(), Some("r".into())),
            ("persistence".into(), Some("p".into())),
            ("partition_of".into(), None),
            ("has_pk".into(), Some("f".into())),
            ("owner_oid".into(), Some("42".into())),
        ]);
        let properties = OriginalRelation::Table.decode(&row, 41).unwrap().properties;
        assert_eq!(properties["has_pk"], "false");
        assert_eq!(properties["owner_oid"], "42");
        assert!(!properties.contains_key("partition_of"));
        assert!(OriginalRelation::Table.decode(&Row::from_fields([]), 41).is_err());
    }
}
