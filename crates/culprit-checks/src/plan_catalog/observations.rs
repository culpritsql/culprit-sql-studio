//! Catalog observations for one admitted database. Only a typed plan relation can select its facts.
use super::{CatalogTable, TABLE_GONE, TABLE_INDEXES};
use crate::indexes::catalog::{KeyLayout, SearchIndex};
use crate::table_catalog::{TableCatalogIndex, folded_key};
use culprit_check_kit::engine_policy::AnalysisPolicies;
use culprit_check_kit::plan_catalog::{
    CatalogColumn, CatalogIndex, CatalogIndexes, PlanCatalog, display_columns, in_database,
};
use culprit_model::catalog::TableMatch;
use culprit_model::catalog::{ColumnInfo, Setting, TableStat};
use culprit_model::plan::{
    NativePlanFacts, NodeKind, PlanIndexColumns, PlanNode, PlanRelationName, PlanWire, SqlIdent,
};
use culprit_model::{Engine, EngineId, PlanPolicy};
use culprit_plans::insights::{relation_label_for_grammar, relational_input_kind};
use std::collections::HashMap;

struct Relation<'a> {
    parent: Option<PlanRelationName>,
    kind: Option<&'a str>,
    rows: Option<f64>,
}

type Relations<'a> = HashMap<(String, String), Option<Relation<'a>>>;

/// The original schema and relation names qualify exact metadata. Access paths
/// also support a unique unqualified name, with separate evidence for absence.
pub struct CatalogContext<'a> {
    owner: EngineId,
    database: &'a str,
    columns: Vec<CatalogColumn<'a>>,
    relations: Relations<'a>,
    case_ambiguous: bool,
    tables: Vec<CatalogTable>,
    index_lookup: TableCatalogIndex,
    indexes: CatalogIndexes<'a>,
    logical_rows: bool,
    settings: &'a [Setting],
    policies: &'a AnalysisPolicies,
    preserved_kinds: &'static [&'static str],
}

impl<'a> CatalogContext<'a> {
    pub fn new<S: 'a, Chunks: IntoIterator<Item = (&'a str, &'a str)>>(
        owner: Engine,
        policies: &'a AnalysisPolicies,
        database: &'a str,
        columns: &'a [ColumnInfo],
        settings: &'a [Setting],
        tables: impl Iterator<Item = (&'a TableStat<S>, Chunks)> + Clone,
        indexes: impl Iterator<Item = SearchIndex<'a>>,
    ) -> Self {
        let case_ambiguous = owner.grammar().catalog_identifier_case_may_be_ambiguous;
        let analysis = policies.plan_for_engine(owner);
        let mut indexes = indexes.peekable();
        let has_indexes = indexes.peek().is_some();
        let parents = partition_candidates(tables.clone().map(|(table, _)| table));
        let mut relations = HashMap::new();
        let mut catalog = Vec::new();
        for (table, chunks) in tables {
            if has_indexes {
                catalog.push(CatalogTable {
                    schema: table.schema.clone(),
                    name: table.name.clone(),
                    indexes: Vec::new(),
                });
            }
            let parent =
                table.partition_of.as_ref().and_then(|id| parents.get(id).copied().flatten()).and_then(relation_name);
            let original = Relation {
                parent,
                kind: table.kind.as_deref(),
                rows: table.rows.filter(|value| value.is_finite() && *value >= 0.0),
            };
            record(&mut relations, &table.schema, &table.name, case_ambiguous, original);
            for (schema, name) in chunks {
                record(
                    &mut relations,
                    schema,
                    name,
                    case_ambiguous,
                    Relation { parent: relation_name(table), kind: analysis.hypertable_chunk_table_kind, rows: None },
                );
            }
        }
        let index_lookup = TableCatalogIndex::new(catalog.iter().map(|table| folded_key(&table.schema, &table.name)));
        let indexes = CatalogIndexes::new(
            database,
            indexes.map(|index| {
                if !index.index.is_disabled {
                    attach_index(&mut catalog, &index_lookup, index);
                }
                CatalogIndex::from(index.index)
            }),
        );
        Self {
            owner: owner.id(),
            database,
            columns: catalog_columns(columns),
            tables: catalog,
            index_lookup,
            indexes,
            relations,
            case_ambiguous,
            logical_rows: owner.plan_policy().logical_table_row_estimates(),
            settings,
            policies,
            preserved_kinds: analysis.preserved_table_kinds,
        }
    }

    /// The caller has authorized the exact plan against the acquisition. An
    /// attached plan from a different owner may use only portable index columns.
    pub fn project_attached<F: NativePlanFacts>(
        &self,
        view: culprit_model::engine_access::PlanView<'_, F>,
        statement: Option<&str>,
        stopped: bool,
    ) -> culprit_model::Result<PlanWire<F>> {
        let policy = view.policy();
        view.wire().project_portable(|plan| {
            if let Some(statement) = statement {
                super::mark_statistics_maintenance(plan, statement, policy, self.policies);
            }
            let local = &self.owner == policy.id;
            if local {
                let catalog = PlanCatalog {
                    database: self.database,
                    columns: &self.columns,
                    settings: self.settings,
                    indexes: &self.indexes,
                };
                (self.policies.plan_for_policy(policy).complete_plan)(plan, policy, &catalog);
            }
            self.mark_node(&mut plan.root, stopped && local, policy);
            if local {
                self.indexes.apply_index_methods(&mut plan.root);
            }
            Ok(())
        })
    }

    fn mark_node(&self, node: &mut PlanNode, stopped: bool, policy: PlanPolicy) {
        if &self.owner == policy.id {
            self.mark_relation(node, policy);
        }
        self.mark_indexes(node, stopped, policy);
        for child in &mut node.children {
            self.mark_node(child, stopped, policy);
        }
    }

    fn mark_relation(&self, node: &mut PlanNode, policy: PlanPolicy) {
        let relation = node.names.relation.as_ref().and_then(|name| {
            if !in_database(name, self.database) {
                return None;
            }
            let schema = name.schema.as_ref()?.as_str();
            let key = relation_key(schema, name.relation.as_str(), self.case_ambiguous);
            self.relations.get(&key)?.as_ref()
        });
        node.names.partition_parent = relation.and_then(|table| table.parent.clone());
        node.props.remove("Partition Of");
        if let Some(parent) = &node.names.partition_parent {
            node.props.insert("Partition Of".into(), relation_label_for_grammar(parent, policy.grammar()));
        }
        let preserved = node.facts().table_kind.as_deref().filter(|kind| self.preserved_kinds.contains(kind));
        let kind = relation.and_then(|table| table.kind).or(preserved).map(str::to_owned);
        node.facts_mut().table_kind = kind;
        if self.logical_rows {
            node.table_rows = relation.and_then(|table| table.rows);
        }
    }

    fn mark_indexes(&self, node: &mut PlanNode, stopped: bool, policy: PlanPolicy) {
        node.facts_mut().table_indexes = None;
        node.facts_mut().table_missing = None;
        node.props.remove(TABLE_INDEXES);
        node.props.remove(TABLE_GONE);
        let Some(name) = node.advice_relation(policy.plan).filter(|name| {
            in_database(name, self.database) && relational_input_kind(node).is_none() && !self.tables.is_empty()
        }) else {
            return;
        };
        let schema = name.schema.as_ref().map(|name| name.as_str().to_ascii_lowercase());
        match self.index_lookup.lookup(schema, name.relation.as_str().to_ascii_lowercase()) {
            Some(TableMatch::Unique(position)) if node.kind == NodeKind::Scan => {
                let mut indexes = self.tables[position].indexes.clone();
                if &self.owner != policy.id {
                    for index in &mut indexes {
                        index.hash_columns = None;
                    }
                }
                node.props.insert(TABLE_INDEXES.into(), display_columns(&indexes));
                node.facts_mut().table_indexes = Some(indexes);
            }
            None if stopped && name.schema.is_some() && name.catalog.is_none() => {
                let object = relation_label_for_grammar(name, policy.grammar());
                if !object.starts_with('<') && !policy.is_system_object(&object) {
                    node.facts_mut().table_missing = Some(object.clone());
                    node.props.insert(TABLE_GONE.into(), object);
                }
            }
            _ => {}
        }
    }
}

fn relation_key(schema: &str, name: &str, case_ambiguous: bool) -> (String, String) {
    if case_ambiguous { folded_key(schema, name) } else { (schema.to_owned(), name.to_owned()) }
}

fn record<'a>(
    relations: &mut Relations<'a>,
    schema: &'a str,
    name: &'a str,
    case_ambiguous: bool,
    relation: Relation<'a>,
) {
    relations
        .entry(relation_key(schema, name, case_ambiguous))
        .and_modify(|previous| *previous = None)
        .or_insert(Some(relation));
}

fn relation_name<S>(table: &TableStat<S>) -> Option<PlanRelationName> {
    Some(PlanRelationName {
        catalog: None,
        schema: Some(SqlIdent::new(table.schema.as_str()).ok()?),
        relation: SqlIdent::new(table.name.as_str()).ok()?,
    })
}

/// The stored partition reference is a single qualified string. A collision
/// cannot identify one parent, even when both actual names are well formed.
fn partition_candidates<'a, S: 'a>(
    tables: impl Iterator<Item = &'a TableStat<S>> + Clone,
) -> HashMap<String, Option<&'a TableStat<S>>> {
    let mut parents = HashMap::new();
    if tables.clone().any(|table| table.partition_of.is_some()) {
        for table in tables {
            parents.entry(table.qualified()).and_modify(|previous| *previous = None).or_insert(Some(table));
        }
    }
    parents
}

fn attach_index(tables: &mut [CatalogTable], names: &TableCatalogIndex, index: SearchIndex<'_>) {
    let (schema, name) = folded_key(&index.index.schema, &index.index.table);
    let Some(TableMatch::Unique(position)) = names.lookup(Some(schema), name) else { return };
    tables[position].indexes.push(PlanIndexColumns {
        name: index.index.name.clone(),
        hash_columns: match index.layout {
            KeyLayout::HashGroup(columns) => Some(columns.to_vec()),
            KeyLayout::Ordered | KeyLayout::Unknown => None,
        },
        columns: index.index.key_names().into_iter().map(str::to_owned).collect(),
    });
}

fn catalog_columns(columns: &[ColumnInfo]) -> Vec<CatalogColumn<'_>> {
    columns
        .iter()
        .map(|column| CatalogColumn {
            schema: &column.schema,
            table: &column.table,
            name: &column.name,
            data_type: &column.data_type,
        })
        .collect()
}
