//! Retained catalog dataset projection for PostgreSQL, YugabyteDB, and MySQL inside `CatalogContext`.
use super::*;
use crate::evidence::NativeProjection;
use crate::{
    CatalogObjectRef, ColumnInfo, ConstraintKind, DerivedContextIssue as Issue, ForeignKey, IndexStat, LocalizedText,
    StatisticsInfo, TableStat, TableStorage,
    catalog_projection::{
        apply_mysql_mixed_collations, counter_number, mysql_delete_rule, mysql_index_key_part, mysql_integer_bounds,
        mysql_sequence_capacity, pg_archive_opclasses, pg_sequence_capacity, push_unique_constraint_issue,
    },
    source_id,
};
use culprit_postgres_knowledge::family::catalog as family_catalog;
use std::collections::BTreeMap;

type MysqlFkGroup<'a> = BTreeMap<(String, String), Vec<(u32, usize, &'a NativeCatalogDefinition)>>;
type MysqlIndexGroup<'a> = BTreeMap<(String, String), Vec<(u32, usize, &'a NativeCatalogCounters)>>;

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
                ok = self.project_pg_family_columns_fks_constraints(relations, ds, index, original, true);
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
                    let Some(seq) = pg_sequence_capacity(native) else {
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
                    let prop = |k: &str| def.properties.get(k).cloned().unwrap_or_default();
                    let table_oid = def.identity.qualifiers.get("table_oid").cloned().unwrap_or_default();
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
                    let index_name = prop("index_name");
                    let key_nums: Vec<i32> =
                        prop("native_keys").split_whitespace().filter_map(|s| s.parse::<i32>().ok()).collect();
                    let key_count = prop("native_key_count").parse::<usize>().unwrap_or(key_nums.len());
                    let options: Vec<i32> =
                        prop("native_options").split_whitespace().filter_map(|s| s.parse::<i32>().ok()).collect();
                    let expr_md5 = def.properties.get("expressions_md5").map(String::as_str);
                    let Some((key_cols, include_cols)) = resolve_pg_family_index_columns(
                        &table_oid,
                        &index_name,
                        &key_nums,
                        key_count,
                        &options,
                        expr_md5,
                        &relations.col_names_by_oid,
                    ) else {
                        ok = false;
                        continue;
                    };
                    let valid = matches!(prop("native_valid").as_str(), "t" | "true");
                    let ready = matches!(prop("indisready").as_str(), "t" | "true");
                    let opclasses = pg_archive_opclasses(def, key_cols.len());
                    let schema = prop("schema_name");
                    let table = prop("table_name");
                    super::super::record_provenance(
                        &mut self.provenance,
                        CatalogObjectRef::Index {
                            schema: schema.clone(),
                            table: table.clone(),
                            index: index_name.clone(),
                        },
                        index,
                        pos,
                    );
                    self.indexes.push(IndexStat {
                        mssql: None,
                        docdb: None,
                        filter_facts: None,
                        schema,
                        table,
                        name: index_name,
                        kind: prop("kind"),
                        columns: key_cols,
                        include: include_cols,
                        filter,
                        is_unique: matches!(prop("indisunique").as_str(), "t" | "true"),
                        is_primary_key: matches!(prop("indisprimary").as_str(), "t" | "true"),
                        is_clustered: false,
                        is_disabled: !(valid && ready),
                        state: None,
                        maintained: Some(ready),
                        has_statistics: None,
                        size_bytes: counter_number(&native.counters, "estimated_bytes"),
                        reads: counter_number(&native.counters, "idx_scan"),
                        writes: None,
                        seeks: None,
                        scans: counter_number(&native.counters, "idx_scan"),
                        lookups: None,
                        last_read: None,
                        definition: None,
                        contention: None,
                        created_at_latest: None,
                        partition_of: def.properties.get("partition_of").cloned(),
                        opclasses,
                        counters_since: None,
                    });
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
                    let props = &native.catalog.properties;
                    let schema = props.get("schema_name").cloned().unwrap_or_default();
                    let name = props.get("name").or_else(|| props.get("table_name")).cloned().unwrap_or_default();
                    if name.is_empty() {
                        ok = false;
                        continue;
                    }
                    if !props.contains_key("has_pk") {
                        relations.tables_had_has_pk = false;
                    }
                    let has_pk = props.get("has_pk").is_some_and(|v| matches!(v.as_str(), "t" | "true"));
                    let kind = Some(if props.get("kind").is_some_and(|k| k == "p") {
                        "partitioned".into()
                    } else {
                        "docdb".into()
                    });
                    super::super::record_provenance(
                        &mut self.provenance,
                        CatalogObjectRef::Table { schema: schema.clone(), table: name.clone() },
                        index,
                        pos,
                    );
                    self.tables.push(TableStat {
                        schema,
                        name,
                        kind,
                        definition: None,
                        rows: counter_number(&native.counters, "estimated-rows").filter(|v| v.is_finite() && *v >= 0.0),
                        total_bytes: None,
                        data_bytes: None,
                        index_bytes: None,
                        in_row_bytes: None,
                        lob_bytes: None,
                        overflow_bytes: None,
                        has_primary_key: has_pk,
                        is_heap: None,
                        seq_scans: None,
                        seq_rows_read: None,
                        index_scans: None,
                        inserts: None,
                        updates: None,
                        deletes: None,
                        dead_rows: None,
                        modifications_since_analyze: None,
                        last_vacuum: None,
                        last_analyze: None,
                        forwarded_records: None,
                        forwarded_fetches: None,
                        xid_age: None,
                        storage: None,
                        mssql: None,
                        partition_of: props.get("partition_of").cloned(),
                        counters_since: None,
                    });
                }
                self.set_canonical_source(source_id::TABLES, self.tables.is_empty(), !ok);
            }
            SnapshotDataset::Columns | SnapshotDataset::ForeignKeys | SnapshotDataset::CheckConstraints => {
                ok = self.project_pg_family_columns_fks_constraints(relations, ds, index, original, false);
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
                    let prop_opt = |a: &str, b: &str| def.properties.get(a).or_else(|| def.properties.get(b));
                    let table_oid = def
                        .properties
                        .get("relation_oid")
                        .or_else(|| def.identity.qualifiers.get("table_oid"))
                        .cloned()
                        .unwrap_or_default();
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
                    let index_name = prop_opt("name", "index_name").cloned().unwrap_or_default();
                    let raw_keys = prop_opt("key_numbers", "native_keys").map_or("", String::as_str);
                    let key_nums: Vec<i32> =
                        raw_keys.split_whitespace().filter_map(|s| s.parse::<i32>().ok()).collect();
                    let key_count = prop_opt("key_count", "native_key_count")
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(key_nums.len());
                    let options: Vec<i32> = prop_opt("options", "native_options")
                        .map_or("", String::as_str)
                        .split_whitespace()
                        .filter_map(|s| s.parse::<i32>().ok())
                        .collect();
                    let expr_md5 = prop_opt("expression_md5", "expressions_md5").map(String::as_str);
                    let Some((key_cols, include_cols)) = resolve_pg_family_index_columns(
                        &table_oid,
                        &index_name,
                        &key_nums,
                        key_count,
                        &options,
                        expr_md5,
                        &relations.col_names_by_oid,
                    ) else {
                        ok = false;
                        continue;
                    };
                    let primary =
                        prop_opt("primary", "indisprimary").is_some_and(|v| matches!(v.as_str(), "t" | "true"));
                    let unique = prop_opt("unique", "indisunique").is_some_and(|v| matches!(v.as_str(), "t" | "true"));
                    let ready = prop_opt("ready", "indisready").is_some_and(|v| matches!(v.as_str(), "t" | "true"));
                    let valid = prop_opt("valid", "native_valid").is_some_and(|v| matches!(v.as_str(), "t" | "true"));
                    let schema = def.properties.get("schema_name").cloned().unwrap_or_default();
                    let table = def.properties.get("table_name").cloned().unwrap_or_default();
                    if primary {
                        pk_tables_from_indexes.push((schema.clone(), table.clone()));
                    }
                    let opclasses = pg_archive_opclasses(def, key_cols.len());
                    super::super::record_provenance(
                        &mut self.provenance,
                        CatalogObjectRef::Index {
                            schema: schema.clone(),
                            table: table.clone(),
                            index: index_name.clone(),
                        },
                        index,
                        pos,
                    );
                    self.indexes.push(IndexStat {
                        mssql: None,
                        docdb: None,
                        filter_facts: None,
                        schema,
                        table,
                        name: index_name,
                        kind: prop_opt("access_method", "kind").cloned().unwrap_or_default(),
                        columns: key_cols,
                        include: include_cols,
                        filter,
                        is_unique: unique,
                        is_primary_key: primary,
                        is_clustered: primary,
                        is_disabled: !(valid && ready),
                        state: None,
                        maintained: Some(ready),
                        has_statistics: None,
                        size_bytes: None,
                        reads: None,
                        writes: None,
                        seeks: None,
                        scans: None,
                        lookups: None,
                        last_read: None,
                        definition: None,
                        contention: None,
                        created_at_latest: None,
                        partition_of: def.properties.get("partition_of").cloned(),
                        opclasses,
                        counters_since: None,
                    });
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
        engines: &mut culprit_mysql_knowledge::catalog::TableEngines,
        ds: SnapshotDataset,
        index: u16,
        original: &dyn OriginalProjection<NativeProjection>,
    ) -> Result<()> {
        let database =
            original.source().target.database().map(|db| db.database.as_str()).unwrap_or_default().to_owned();
        let mut ok = true;
        match ds {
            SnapshotDataset::Tables => {
                for (pos, row) in original.records().iter().enumerate() {
                    let TelemetryRecord::Operational(crate::Observation {
                        body: crate::ObservationBody::CatalogCounters(native),
                        ..
                    }) = &row.row().record
                    else {
                        ok = false;
                        continue;
                    };
                    let prop = |k: &str| native.catalog.properties.get(k).cloned().unwrap_or_default();
                    let name = prop("name");
                    let engine_name = prop("engine");
                    engines.record(&name, &engine_name);
                    let data = counter_number(&native.counters, "data_bytes");
                    let idx_bytes = counter_number(&native.counters, "index_bytes");
                    let storage = (!engine_name.is_empty())
                        .then(|| TableStorage { options: vec![format!("engine={engine_name}")], ..Default::default() });
                    super::super::record_provenance(
                        &mut self.provenance,
                        CatalogObjectRef::Table { schema: database.clone(), table: name.clone() },
                        index,
                        pos,
                    );
                    self.tables.push(TableStat {
                        schema: database.clone(),
                        name,
                        kind: None,
                        definition: None,
                        rows: counter_number(&native.counters, "row_estimate"),
                        total_bytes: match (data, idx_bytes) {
                            (None, None) => None,
                            (d, i) => Some(d.unwrap_or(0.0) + i.unwrap_or(0.0)),
                        },
                        data_bytes: data,
                        index_bytes: idx_bytes,
                        in_row_bytes: None,
                        lob_bytes: None,
                        overflow_bytes: None,
                        has_primary_key: matches!(prop("has_pk").as_str(), "1" | "true" | "YES"),
                        is_heap: None,
                        seq_scans: None,
                        seq_rows_read: None,
                        index_scans: None,
                        inserts: None,
                        updates: None,
                        deletes: None,
                        dead_rows: None,
                        modifications_since_analyze: None,
                        last_vacuum: None,
                        last_analyze: None,
                        forwarded_records: None,
                        forwarded_fetches: None,
                        xid_age: None,
                        storage,
                        mssql: None,
                        partition_of: None,
                        counters_since: None,
                    });
                }
                self.set_canonical_source(source_id::TABLES, self.tables.is_empty(), !ok);
            }
            SnapshotDataset::Columns => {
                let mut staged_cols: Vec<ColumnInfo> = Vec::new();
                let mut staged_colls: Vec<Option<String>> = Vec::new();
                for (pos, row) in original.records().iter().enumerate() {
                    let TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
                        fact: ObjectDefinitionFact::NativeCatalog(def),
                        ..
                    }) = &row.row().record
                    else {
                        ok = false;
                        continue;
                    };
                    let prop = |k: &str| def.properties.get(k).cloned().unwrap_or_default();
                    let Some(ordinal) = prop("ordinal").parse::<u32>().ok() else {
                        ok = false;
                        continue;
                    };
                    let table = prop("table_name");
                    let col_name = prop("name");
                    super::super::record_provenance(
                        &mut self.provenance,
                        CatalogObjectRef::Column {
                            schema: database.clone(),
                            table: table.clone(),
                            column: col_name.clone(),
                        },
                        index,
                        pos,
                    );
                    staged_colls.push(def.properties.get("collation_name").cloned());
                    staged_cols.push(ColumnInfo {
                        schema: database.clone(),
                        table,
                        name: col_name,
                        data_type: prop("data_type"),
                        nullable: prop("nullable").eq_ignore_ascii_case("YES"),
                        default: None,
                        generated: prop("extra").to_ascii_lowercase().contains("auto_increment"),
                        ordinal,
                    });
                }
                let coll_refs: Vec<Option<&str>> = staged_colls.iter().map(|c| c.as_deref()).collect();
                apply_mysql_mixed_collations(&mut staged_cols, &coll_refs);
                self.columns.extend(staged_cols);
                self.set_canonical_source(source_id::COLUMNS, self.columns.is_empty(), !ok);
            }
            SnapshotDataset::ForeignKeys => {
                let mut grouped: MysqlFkGroup<'_> = BTreeMap::new();
                for (pos, row) in original.records().iter().enumerate() {
                    let TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
                        fact: ObjectDefinitionFact::NativeCatalog(def),
                        ..
                    }) = &row.row().record
                    else {
                        ok = false;
                        continue;
                    };
                    let prop = |k: &str| def.properties.get(k).cloned().unwrap_or_default();
                    let ord = prop("ordinal").parse::<u32>().unwrap_or(0);
                    grouped.entry((prop("table_name"), prop("name"))).or_default().push((ord, pos, def));
                }
                for ((table, name), mut parts) in grouped {
                    parts.sort_by_key(|(ord, _, _)| *ord);
                    let first = parts[0].2;
                    let prop = |d: &NativeCatalogDefinition, k: &str| d.properties.get(k).cloned().unwrap_or_default();
                    for &(_, pos, _) in &parts {
                        super::super::record_provenance(
                            &mut self.provenance,
                            CatalogObjectRef::ForeignKey {
                                schema: database.clone(),
                                table: table.clone(),
                                name: name.clone(),
                            },
                            index,
                            pos,
                        );
                    }
                    self.foreign_keys.push(ForeignKey {
                        name,
                        schema: database.clone(),
                        table,
                        columns: parts.iter().map(|(_, _, d)| prop(d, "column_name")).collect(),
                        ref_schema: prop(first, "ref_schema"),
                        ref_table: prop(first, "ref_table"),
                        ref_columns: parts.iter().map(|(_, _, d)| prop(d, "ref_column")).collect(),
                        delete_rule: mysql_delete_rule(first.properties.get("delete_rule").map(String::as_str)),
                    });
                }
                self.set_canonical_source(source_id::FOREIGN_KEYS, self.foreign_keys.is_empty(), !ok);
            }
            SnapshotDataset::CheckConstraints => {
                for (pos, row) in original.records().iter().enumerate() {
                    if let TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
                        fact: ObjectDefinitionFact::NativeCatalog(def),
                        ..
                    }) = &row.row().record
                    {
                        let table = def.properties.get("table_name").cloned().unwrap_or_default();
                        let name = def.properties.get("name").cloned().unwrap_or_default();
                        if !table.is_empty() && !name.is_empty() {
                            super::super::record_provenance(
                                &mut self.provenance,
                                CatalogObjectRef::Constraint { schema: database.clone(), table, name },
                                index,
                                pos,
                            );
                        }
                    } else {
                        ok = false;
                    }
                }
                self.set_canonical_source(source_id::CHECK_CONSTRAINTS, original.records().is_empty(), !ok);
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
                    let props = &native.catalog.properties;
                    let col_type = props.get("column_type").map_or("", String::as_str);
                    if mysql_integer_bounds(col_type).is_none() {
                        ok = false;
                        continue;
                    }
                    let next_value =
                        native.counters.counters.iter().find(|c| c.key == "next_value").map(|c| match &c.value {
                            MeasurementValue::Integer(raw) => raw.clone(),
                            MeasurementValue::Real(v) => (*v as u64).to_string(),
                        });
                    let (Some(name), Some(current), Some(step)) =
                        (props.get("name").cloned(), next_value, props.get("step").cloned())
                    else {
                        ok = false;
                        continue;
                    };
                    if let Some(seq) =
                        mysql_sequence_capacity(name.clone(), props.get("table_name").cloned(), col_type, current, step)
                    {
                        super::super::record_provenance(
                            &mut self.provenance,
                            CatalogObjectRef::Sequence { name },
                            index,
                            pos,
                        );
                        self.sequences.push(seq);
                    }
                }
                self.set_canonical_source(source_id::SEQUENCE_CAPACITY, self.sequences.is_empty(), !ok);
            }
            SnapshotDataset::Indexes => {
                let mut grouped: MysqlIndexGroup<'_> = BTreeMap::new();
                for (pos, row) in original.records().iter().enumerate() {
                    let TelemetryRecord::Operational(crate::Observation {
                        body: crate::ObservationBody::CatalogCounters(native),
                        ..
                    }) = &row.row().record
                    else {
                        ok = false;
                        continue;
                    };
                    let prop = |k: &str| native.catalog.properties.get(k).cloned().unwrap_or_default();
                    let seq = prop("seq").parse::<u32>().unwrap_or(0);
                    grouped.entry((prop("table_name"), prop("index_name"))).or_default().push((seq, pos, native));
                }
                for ((table, name), mut parts) in grouped {
                    parts.sort_by_key(|(seq, _, _)| *seq);
                    let mut cols = Vec::new();
                    for &(seq, pos, part) in &parts {
                        super::super::record_provenance(
                            &mut self.provenance,
                            CatalogObjectRef::Index {
                                schema: database.clone(),
                                table: table.clone(),
                                index: name.clone(),
                            },
                            index,
                            pos,
                        );
                        let col_name = part.catalog.properties.get("column_name").map(String::as_str);
                        let sub_part = part.catalog.properties.get("sub_part").and_then(|s| s.parse::<u64>().ok());
                        let collation = part.catalog.properties.get("collation").map(String::as_str);
                        let uncollected_expr = format!("(expr:{name}:{seq})");
                        cols.push(mysql_index_key_part(col_name, None, sub_part, collation, &uncollected_expr));
                    }
                    let first = &parts[0].2.catalog;
                    let primary_key = name.eq_ignore_ascii_case("PRIMARY");
                    let unique = first.properties.get("non_unique").is_some_and(|v| v == "0");
                    let clustered = engines.is_clustered(&table, primary_key);
                    self.indexes.push(IndexStat {
                        mssql: None,
                        docdb: None,
                        filter_facts: None,
                        schema: database.clone(),
                        table,
                        name,
                        kind: first.properties.get("index_type").cloned().unwrap_or_default().to_ascii_lowercase(),
                        columns: cols,
                        include: Vec::new(),
                        filter: None,
                        is_unique: unique,
                        is_primary_key: primary_key,
                        is_clustered: clustered,
                        is_disabled: first.properties.get("visible").is_some_and(|v| v.eq_ignore_ascii_case("NO")),
                        state: None,
                        maintained: Some(true),
                        has_statistics: None,
                        size_bytes: None,
                        reads: None,
                        writes: None,
                        seeks: None,
                        scans: None,
                        lookups: None,
                        last_read: None,
                        definition: None,
                        contention: None,
                        created_at_latest: None,
                        partition_of: None,
                        opclasses: None,
                        counters_since: None,
                    });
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

    fn project_pg_family_columns_fks_constraints(
        &mut self,
        relations: &mut PgRelations,
        ds: SnapshotDataset,
        index: u16,
        original: &dyn OriginalProjection<NativeProjection>,
        allow_inheritance_child: bool,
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
                    if let Some(issue) = family_catalog::project_constraint_issue(
                        &def.properties,
                        ConstraintKind::Check,
                        allow_inheritance_child,
                    ) {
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

fn resolve_pg_family_index_columns(
    table_oid: &str,
    index_name: &str,
    key_nums: &[i32],
    key_count: usize,
    options: &[i32],
    expressions_md5: Option<&str>,
    col_names_by_oid: &BTreeMap<(String, u32), String>,
) -> Option<(Vec<String>, Vec<String>)> {
    if key_nums.is_empty() || key_nums.iter().any(|&attnum| attnum < 0) {
        return None;
    }
    let mut key_cols = Vec::new();
    let mut include_cols = Vec::new();
    for (pos, &attnum) in key_nums.iter().enumerate() {
        let col_name = if attnum == 0 {
            match expressions_md5.filter(|s| !s.is_empty()) {
                Some(md5) => format!("(expr:{md5}:{pos})"),
                None => format!("(expr:{index_name}:{pos})"),
            }
        } else {
            col_names_by_oid.get(&(table_oid.to_owned(), attnum as u32))?.clone()
        };
        if pos < key_count {
            let desc = options.get(pos).is_some_and(|opt| (opt & 1) == 1);
            key_cols.push(if desc { format!("{col_name} DESC") } else { col_name });
        } else {
            include_cols.push(col_name);
        }
    }
    Some((key_cols, include_cols))
}
