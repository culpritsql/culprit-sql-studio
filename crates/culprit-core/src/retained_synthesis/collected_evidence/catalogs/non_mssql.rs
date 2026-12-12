//! Retained catalog dataset projection for PostgreSQL, YugabyteDB, and MySQL inside `CatalogContext`.
use super::{
    CatalogContext, CatalogExpression, ConstraintIssue, DefinitionPayload, NativeCatalogCounters,
    NativeCatalogDefinition, ObjectDefinitionFact, ObjectDefinitionRecord, OriginalProjection, Result, SnapshotDataset,
    SourceOutcome, SourceState, TelemetryRecord,
};
use crate::evidence::NativeProjection;
use crate::{
    CatalogObjectRef, ConstraintKind, DerivedContextIssue as Issue, LocalizedText, StatisticsInfo,
    catalog_projection::{counter_number, push_unique_constraint_issue},
    source_id,
};
use culprit_mysql_knowledge::catalog::{TableEngines, archive};
use culprit_postgres_knowledge::family::catalog as family_catalog;
use culprit_protocol::ProjectedCatalog;
use std::collections::BTreeMap;

fn catalog_points(
    original: &dyn OriginalProjection<NativeProjection>,
) -> impl Iterator<Item = Option<&NativeCatalogCounters>> {
    original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::Operational(crate::Observation {
            body: crate::ObservationBody::CatalogCounters(native),
            ..
        }) => Some(native.as_ref()),
        _ => None,
    })
}

fn catalog_definitions(
    original: &dyn OriginalProjection<NativeProjection>,
) -> impl Iterator<Item = Option<&NativeCatalogDefinition>> {
    original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
            fact: ObjectDefinitionFact::NativeCatalog(native),
            ..
        }) => Some(native.as_ref()),
        _ => None,
    })
}

pub(super) struct PgRelations {
    col_names_by_oid: BTreeMap<(String, u32), String>,
    tables_had_has_pk: bool,
}

impl Default for PgRelations {
    fn default() -> Self {
        Self { col_names_by_oid: BTreeMap::new(), tables_had_has_pk: true }
    }
}

impl CatalogContext {
    pub(super) fn set_canonical_source(&mut self, source_name: &'static str, empty: bool, partial: bool) {
        let state = if partial {
            SourceState::Partial
        } else if empty {
            SourceState::Empty
        } else {
            SourceState::Collected
        };
        let reason = partial.then(|| LocalizedText::new(crate::message!("view.synthesis.context.catalog_projection")));
        if let Some(existing) = self.upsert_sources.iter_mut().find(|entry| entry.source == source_name) {
            existing.state = state;
            existing.reason = reason;
        } else {
            self.upsert_sources.push(SourceOutcome {
                source: crate::coverage::SourceId::parse(source_name).expect("a registered catalog source"),
                state,
                reason,
            });
        }
    }

    pub(super) fn project_postgres_dataset(
        &mut self,
        relations: &mut PgRelations,
        ds: SnapshotDataset,
        index: u16,
        original: &dyn OriginalProjection<NativeProjection>,
    ) -> Result<()> {
        let mut ok = true;
        match ds {
            SnapshotDataset::Tables => {
                relations.tables_had_has_pk = true;
                for (pos, row) in original.records().iter().enumerate() {
                    let TelemetryRecord::Operational(crate::Observation {
                        body: crate::ObservationBody::CounterSet(set),
                        ..
                    }) = &row.row().record
                    else {
                        ok = false;
                        continue;
                    };
                    let table = culprit_postgres_knowledge::catalog_scan::project_table(&set.properties, |name| {
                        counter_number(set, name)
                    });
                    super::super::record_provenance(
                        &mut self.provenance,
                        CatalogObjectRef::Table { schema: table.schema.clone(), table: table.name.clone() },
                        index,
                        pos,
                    );
                    super::super::record_provenance(
                        &mut self.provenance,
                        CatalogObjectRef::Statistics {
                            schema: table.schema.clone(),
                            table: table.name.clone(),
                            name: table.name.clone(),
                        },
                        index,
                        pos,
                    );
                    self.statistics.push(StatisticsInfo {
                        schema: table.schema.clone(),
                        table: table.name.clone(),
                        name: table.name.clone(),
                        last_updated: table.last_analyze.clone(),
                        rows: table.rows,
                        rows_sampled: None,
                        modifications: table.modifications_since_analyze,
                        auto_created: false,
                    });
                    self.tables.push(table.into());
                }
                self.set_canonical_source(source_id::TABLES, self.tables.is_empty(), !ok);
            }
            SnapshotDataset::Columns | SnapshotDataset::ForeignKeys | SnapshotDataset::CheckConstraints => {
                ok = self.project_pg_family_columns_fks_constraints(
                    relations,
                    ds,
                    index,
                    original,
                    culprit_postgres_knowledge::catalog_scan::project_check_constraint,
                );
            }
            SnapshotDataset::Sequences => {
                for (pos, row) in original.records().iter().enumerate() {
                    let TelemetryRecord::Operational(crate::Observation {
                        body: crate::ObservationBody::CatalogCounters(native),
                        ..
                    }) = &row.row().record
                    else {
                        ok = false;
                        continue;
                    };
                    let Some(seq) =
                        culprit_postgres_knowledge::catalog_scan::project_sequence(&native.catalog.properties)
                    else {
                        ok = false;
                        continue;
                    };
                    super::super::record_provenance(
                        &mut self.provenance,
                        CatalogObjectRef::Sequence { name: seq.name.clone() },
                        index,
                        pos,
                    );
                    self.sequences.push(seq);
                }
                self.set_canonical_source(source_id::SEQUENCE_CAPACITY, self.sequences.is_empty(), !ok);
            }
            SnapshotDataset::Indexes => {
                for (pos, row) in original.records().iter().enumerate() {
                    let TelemetryRecord::Operational(crate::Observation {
                        body: crate::ObservationBody::CatalogCounters(native),
                        ..
                    }) = &row.row().record
                    else {
                        ok = false;
                        continue;
                    };
                    let def = &native.catalog;
                    let table_oid = def.identity.qualifiers.get("table_oid").map_or("", String::as_str);
                    let filter = match &def.predicate {
                        None => None,
                        Some(CatalogExpression { payload: DefinitionPayload::Available { text, .. }, .. }) => {
                            Some(text.clone())
                        }
                        Some(_) => {
                            ok = false;
                            continue;
                        }
                    };
                    let Some(projected) = culprit_postgres_knowledge::catalog_scan::project_archived_index(
                        &def.properties,
                        table_oid,
                        filter,
                        &relations.col_names_by_oid,
                        |name| counter_number(&native.counters, name),
                    ) else {
                        ok = false;
                        continue;
                    };
                    super::super::record_provenance(
                        &mut self.provenance,
                        CatalogObjectRef::Index {
                            schema: projected.schema.clone(),
                            table: projected.table.clone(),
                            index: projected.name.clone(),
                        },
                        index,
                        pos,
                    );
                    self.indexes.push(projected.into());
                }
                self.set_canonical_source(source_id::INDEXES, self.indexes.is_empty(), !ok);
            }
            _ => {
                ok = false;
            }
        }
        if !ok {
            self.issue(Issue::PartialCatalog);
        } else {
            self.projected_datasets.push(ds);
        }
        self.inputs.push(index);
        Ok(())
    }

    pub(super) fn project_yugabyte_dataset(
        &mut self,
        relations: &mut PgRelations,
        ds: SnapshotDataset,
        index: u16,
        original: &dyn OriginalProjection<NativeProjection>,
    ) -> Result<()> {
        let mut ok = true;
        match ds {
            SnapshotDataset::Tables => {
                relations.tables_had_has_pk = true;
                for (pos, row) in original.records().iter().enumerate() {
                    let TelemetryRecord::Operational(crate::Observation {
                        body: crate::ObservationBody::CatalogCounters(native),
                        ..
                    }) = &row.row().record
                    else {
                        ok = false;
                        continue;
                    };
                    let Some(projected) = culprit_yugabyte_knowledge::catalog_scan::project_archived_table(
                        &native.catalog.properties,
                        counter_number(&native.counters, "estimated-rows"),
                    ) else {
                        ok = false;
                        continue;
                    };
                    relations.tables_had_has_pk &= projected.recorded_primary_key;
                    let table = projected.table;
                    super::super::record_provenance(
                        &mut self.provenance,
                        CatalogObjectRef::Table { schema: table.schema.clone(), table: table.name.clone() },
                        index,
                        pos,
                    );
                    self.tables.push(table.into());
                }
                self.set_canonical_source(source_id::TABLES, self.tables.is_empty(), !ok);
            }
            SnapshotDataset::Columns | SnapshotDataset::ForeignKeys | SnapshotDataset::CheckConstraints => {
                ok = self.project_pg_family_columns_fks_constraints(
                    relations,
                    ds,
                    index,
                    original,
                    culprit_yugabyte_knowledge::catalog_scan::project_check_constraint,
                );
            }
            SnapshotDataset::Indexes => {
                let mut pk_tables_from_indexes = Vec::new();
                for (pos, row) in original.records().iter().enumerate() {
                    let TelemetryRecord::Operational(crate::Observation {
                        body: crate::ObservationBody::CatalogCounters(native),
                        ..
                    }) = &row.row().record
                    else {
                        ok = false;
                        continue;
                    };
                    let def = &native.catalog;
                    let table_oid = def.properties.get("relation_oid").map_or("", String::as_str);
                    if def.properties.contains_key("predicate_md5") && def.predicate.is_none() {
                        ok = false;
                        continue;
                    }
                    let filter = match &def.predicate {
                        None => None,
                        Some(CatalogExpression { payload: DefinitionPayload::Available { text, .. }, .. }) => {
                            Some(text.clone())
                        }
                        Some(_) => {
                            ok = false;
                            continue;
                        }
                    };
                    let Some(projected) = culprit_yugabyte_knowledge::catalog_scan::project_archived_index(
                        &def.properties,
                        table_oid,
                        filter,
                        &relations.col_names_by_oid,
                    ) else {
                        ok = false;
                        continue;
                    };
                    if projected.is_primary_key {
                        pk_tables_from_indexes.push((projected.schema.clone(), projected.table.clone()));
                    }
                    super::super::record_provenance(
                        &mut self.provenance,
                        CatalogObjectRef::Index {
                            schema: projected.schema.clone(),
                            table: projected.table.clone(),
                            index: projected.name.clone(),
                        },
                        index,
                        pos,
                    );
                    self.indexes.push(projected.into());
                }
                if !relations.tables_had_has_pk && ok {
                    for (schema, table) in pk_tables_from_indexes {
                        if let Some(tbl) = self.tables.iter_mut().find(|t| t.schema == schema && t.name == table) {
                            tbl.has_primary_key = true;
                        }
                    }
                }
                self.set_canonical_source(source_id::INDEXES, self.indexes.is_empty(), !ok);
            }
            _ => {
                ok = false;
            }
        }
        if !ok {
            self.issue(Issue::PartialCatalog);
        } else {
            self.projected_datasets.push(ds);
        }
        self.inputs.push(index);
        Ok(())
    }

    pub(super) fn project_mysql_dataset(
        &mut self,
        engines: &mut TableEngines,
        ds: SnapshotDataset,
        index: u16,
        original: &dyn OriginalProjection<NativeProjection>,
    ) -> Result<()> {
        let Some(database) = original.source().target.database() else {
            self.issue(Issue::PartialCatalog);
            return Ok(());
        };
        let database = database.database.as_str();
        let projected = match ds {
            SnapshotDataset::Tables => engines.project_tables(database, catalog_points(original)),
            SnapshotDataset::Indexes => {
                engines.project_indexes(database, catalog_points(original).map(|row| row.map(|native| &native.catalog)))
            }
            SnapshotDataset::Columns => archive::columns(database, catalog_definitions(original)),
            SnapshotDataset::ForeignKeys => archive::foreign_keys(database, catalog_definitions(original)),
            SnapshotDataset::CheckConstraints => archive::checks(database, catalog_definitions(original)),
            SnapshotDataset::Sequences => archive::sequences(database, catalog_points(original)),
            _ => ProjectedCatalog { rows: Vec::new(), complete: false },
        };
        self.bind_projection(ds, index, projected);
        Ok(())
    }

    fn bind_projection(&mut self, ds: SnapshotDataset, index: u16, projected: ProjectedCatalog) {
        let empty = projected.rows.is_empty();
        let complete = self.append_catalog(index, projected);
        let source = match ds {
            SnapshotDataset::Tables => Some(source_id::TABLES),
            SnapshotDataset::Indexes => Some(source_id::INDEXES),
            SnapshotDataset::Columns => Some(source_id::COLUMNS),
            SnapshotDataset::ForeignKeys => Some(source_id::FOREIGN_KEYS),
            SnapshotDataset::CheckConstraints => Some(source_id::CHECK_CONSTRAINTS),
            SnapshotDataset::Sequences => Some(source_id::SEQUENCE_CAPACITY),
            _ => None,
        };
        if let Some(source) = source {
            self.set_canonical_source(source, empty, !complete);
        }
        if complete {
            self.projected_datasets.push(ds);
        } else {
            self.issue(Issue::PartialCatalog);
        }
        self.inputs.push(index);
    }

    fn project_pg_family_columns_fks_constraints(
        &mut self,
        relations: &mut PgRelations,
        ds: SnapshotDataset,
        index: u16,
        original: &dyn OriginalProjection<NativeProjection>,
        project_check: fn(&BTreeMap<String, String>) -> Option<ConstraintIssue>,
    ) -> bool {
        let mut ok = true;
        match ds {
            SnapshotDataset::Columns => {
                for (pos, row) in original.records().iter().enumerate() {
                    let TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
                        fact: ObjectDefinitionFact::NativeCatalog(def),
                        ..
                    }) = &row.row().record
                    else {
                        ok = false;
                        continue;
                    };
                    let default = match &def.definition {
                        Some(CatalogExpression { payload: DefinitionPayload::Available { text, .. }, .. }) => {
                            Some(text.clone())
                        }
                        _ => None,
                    };
                    let Some(col) = family_catalog::project_column(&def.properties, default) else {
                        ok = false;
                        continue;
                    };
                    if let Some(rel_oid) = def.properties.get("relation_oid").filter(|s| !s.is_empty())
                        && !col.name.is_empty()
                    {
                        relations.col_names_by_oid.insert((rel_oid.clone(), col.ordinal), col.name.clone());
                    }
                    super::super::record_provenance(
                        &mut self.provenance,
                        CatalogObjectRef::Column {
                            schema: col.schema.clone(),
                            table: col.table.clone(),
                            column: col.name.clone(),
                        },
                        index,
                        pos,
                    );
                    self.columns.push(col);
                }
                self.set_canonical_source(source_id::COLUMNS, self.columns.is_empty(), !ok);
            }
            SnapshotDataset::ForeignKeys => {
                for (pos, row) in original.records().iter().enumerate() {
                    let TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
                        fact: ObjectDefinitionFact::NativeCatalog(def),
                        ..
                    }) = &row.row().record
                    else {
                        ok = false;
                        continue;
                    };
                    let Some(fk) = family_catalog::project_foreign_key(&def.properties) else {
                        ok = false;
                        continue;
                    };
                    if let Some(issue) =
                        family_catalog::project_constraint_issue(&def.properties, ConstraintKind::ForeignKey, false)
                    {
                        super::super::record_provenance(
                            &mut self.provenance,
                            CatalogObjectRef::Constraint {
                                schema: issue.schema.clone(),
                                table: issue.table.clone(),
                                name: issue.name.clone(),
                            },
                            index,
                            pos,
                        );
                        push_unique_constraint_issue(&mut self.constraints, issue);
                    }
                    super::super::record_provenance(
                        &mut self.provenance,
                        CatalogObjectRef::ForeignKey {
                            schema: fk.schema.clone(),
                            table: fk.table.clone(),
                            name: fk.name.clone(),
                        },
                        index,
                        pos,
                    );
                    self.foreign_keys.push(fk);
                }
                self.set_canonical_source(source_id::FOREIGN_KEYS, self.foreign_keys.is_empty(), !ok);
            }
            SnapshotDataset::CheckConstraints => {
                for (pos, row) in original.records().iter().enumerate() {
                    let TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
                        fact: ObjectDefinitionFact::NativeCatalog(def),
                        ..
                    }) = &row.row().record
                    else {
                        ok = false;
                        continue;
                    };
                    if let Some(issue) = project_check(&def.properties) {
                        super::super::record_provenance(
                            &mut self.provenance,
                            CatalogObjectRef::Constraint {
                                schema: issue.schema.clone(),
                                table: issue.table.clone(),
                                name: issue.name.clone(),
                            },
                            index,
                            pos,
                        );
                        push_unique_constraint_issue(&mut self.constraints, issue);
                    }
                }
                self.set_canonical_source(source_id::CHECK_CONSTRAINTS, self.constraints.is_empty(), !ok);
            }
            _ => {}
        }
        ok
    }
}
