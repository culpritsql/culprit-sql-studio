//! The catalog beside a plan: what a plan leaves out about the tables, columns and indexes it names.

use culprit_model::{
    catalog::Setting,
    plan::{INDEX_KIND, NodeKind, PlanIndexColumns, PlanNode, PlanRelationName, SqlIdent},
};
use std::collections::HashMap;

/// The catalog of the database that a plan ran in, read from the plan's own engine.
pub struct PlanCatalog<'a> {
    pub database: &'a str,
    pub columns: &'a [CatalogColumn<'a>],
    pub settings: &'a [Setting],
    pub indexes: &'a CatalogIndexes<'a>,
}

/// Facts of a catalog column used to check a captured conversion.
pub struct CatalogColumn<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub data_type: &'a str,
}

/// Facts of a catalog index used to qualify the access method and possible keys.
#[derive(Clone)]
pub struct CatalogIndex<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    pub enabled: bool,
    pub columns: Vec<&'a str>,
}

impl<'a> From<&'a culprit_model::catalog::IndexStat> for CatalogIndex<'a> {
    fn from(index: &'a culprit_model::catalog::IndexStat) -> Self {
        Self {
            schema: &index.schema,
            table: &index.table,
            name: &index.name,
            kind: &index.kind,
            enabled: !index.is_disabled,
            columns: index.key_names(),
        }
    }
}

/// Whether a plan's name for a table can mean one in this database.
pub fn in_database(name: &PlanRelationName, database: &str) -> bool {
    name.catalog.as_ref().is_none_or(|part| part.as_str() == database)
}

/// Qualify named access methods and possible keys against the same recorded database.
pub struct CatalogIndexes<'a> {
    database: &'a str,
    by_name: HashMap<String, Vec<CatalogIndex<'a>>>,
}

impl<'a> CatalogIndexes<'a> {
    pub fn new(database: &'a str, indexes: impl IntoIterator<Item = CatalogIndex<'a>>) -> Self {
        let mut by_name = HashMap::<_, Vec<_>>::new();
        for index in indexes {
            by_name.entry(index.name.to_ascii_lowercase()).or_default().push(index);
        }
        Self { database, by_name }
    }

    /// The one index with this name, on this table when the plan names it.
    pub fn unique(&self, key: &str, table: Option<&PlanRelationName>, enabled_only: bool) -> Option<&CatalogIndex<'a>> {
        if table.is_some_and(|name| !in_database(name, self.database)) {
            return None;
        }
        let mut candidates = self.by_name.get(&key.to_ascii_lowercase())?.iter().filter(|index| {
            (!enabled_only || index.enabled)
                && table.is_none_or(|name| {
                    name.relation.as_str().eq_ignore_ascii_case(index.table)
                        && name.schema.as_ref().is_none_or(|part| part.as_str().eq_ignore_ascii_case(index.schema))
                })
        });
        let index = candidates.next()?;
        candidates.next().is_none().then_some(index)
    }

    /// Only a named index and relation observed together establish a catalog access.
    /// A bare index name or a withheld middle qualifier cannot bind a query to a table.
    pub fn observed_index(&self, node: &PlanNode) -> Option<&CatalogIndex<'a>> {
        let relation = node.names.relation.as_ref()?;
        if relation.catalog.is_some() && relation.schema.is_none() {
            return None;
        }
        self.unique(node.names.index.as_ref()?.as_str(), Some(relation), false)
    }

    pub fn apply_index_methods(&self, node: &mut PlanNode) {
        self.mark_index_kinds(node, None);
    }

    fn mark_index_kinds(&self, n: &mut PlanNode, bitmap_table: Option<&PlanRelationName>) {
        n.facts_mut().index_method = None;
        n.props.remove(INDEX_KIND);
        let object = n.names.relation.as_ref().or(bitmap_table);
        if let Some(index_name) = n.names.index.as_ref().map(SqlIdent::as_str)
            && let Some(index) = self.unique(index_name, object, false)
            && !index.kind.is_empty()
        {
            let kind = index.kind.to_ascii_lowercase();
            n.facts_mut().index_method = Some(kind.clone());
            n.props.insert(INDEX_KIND.into(), kind);
        }
        let object = n.names.relation.as_ref().or(bitmap_table);
        let inherited = (n.facts().bitmap_operation.is_some()
            || (n.kind == NodeKind::Lookup && n.names.relation.is_some()))
        .then_some(object)
        .flatten();
        for child in &mut n.children {
            self.mark_index_kinds(child, inherited);
        }
    }
}

/// Each index with its columns, as a plan's properties list them.
pub fn display_columns(indexes: &[PlanIndexColumns]) -> String {
    indexes.iter().map(|i| format!("{}={}", i.name, i.columns.join(","))).collect::<Vec<_>>().join("\n")
}
