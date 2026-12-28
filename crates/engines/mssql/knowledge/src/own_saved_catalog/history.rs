//! Native catalog history is about definitions, never usage, row counts or allocation.
//! The caller has already checked the capture clocks and database incarnation.
use crate::{
    catalog::{
        columns::MssqlColumnDefinition, expression, indexes::MssqlIndexSnapshot, statistics::MssqlStatisticsSnapshot,
    },
    facts::MssqlFact,
};
use culprit_model::{
    derived_diagnosis::DerivedContextIssue as Issue,
    events::{EventTable, lost_catalog_visibility},
    time::parse_local_time,
};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::saved_catalog::{CatalogChange, CatalogFamily, CatalogRead, ChangedObject};
use std::collections::BTreeMap;

pub(super) fn compare<Request, Source, Row>(
    family: CatalogFamily,
    before: &CatalogRead<'_, MssqlFact<Request, Source, Row>>,
    after: &CatalogRead<'_, MssqlFact<Request, Source, Row>>,
) -> Result<Vec<CatalogChange>, Issue> {
    let mut roster = Roster::default();
    roster.read(family, before, Side::Previous)?;
    roster.read(family, after, Side::Current)?;
    roster.changes(family)
}

enum Side {
    Previous,
    Current,
}

struct Object<'a> {
    owner: &'a MssqlObjectIdentity,
    definition: Definition<'a>,
    position: usize,
}

enum Definition<'a> {
    Table,
    Column(&'a MssqlColumnDefinition),
    Index(&'a MssqlIndexSnapshot),
    Statistics(&'a MssqlStatisticsSnapshot),
}

struct Observations<'a> {
    table: EventTable,
    name: Option<&'a str>,
    previous: Option<Object<'a>>,
    current: Option<Object<'a>>,
}

#[derive(Default)]
struct Roster<'a> {
    database: Option<u32>,
    // Timeline IDs are case insensitive. Reject collisions even in a case-sensitive database.
    by_subject: BTreeMap<String, Observations<'a>>,
}

impl<'a> Roster<'a> {
    fn read<Request, Source, Row>(
        &mut self,
        family: CatalogFamily,
        read: &CatalogRead<'a, MssqlFact<Request, Source, Row>>,
        side: Side,
    ) -> Result<(), Issue> {
        if CatalogFamily::of(&read.dataset) != Some(family)
            || !read.complete
            || read.sources.is_empty()
            || !read.sources.iter().all(|source| source.fully_observed())
        {
            return Err(Issue::PartialCatalog);
        }
        for (position, row) in read.own().enumerate() {
            let (table, name, owner, definition) = match (family, row.ok_or(Issue::PartialCatalog)?) {
                (CatalogFamily::Tables, MssqlFact::MssqlTable(t)) => {
                    (EventTable::new(&t.schema, &t.name), None, &t.identity, Definition::Table)
                }
                (CatalogFamily::Columns, MssqlFact::MssqlColumn(c)) => {
                    (EventTable::new(&c.schema, &c.table_name), Some(c.name.as_str()), &c.table, Definition::Column(c))
                }
                (CatalogFamily::Indexes, MssqlFact::MssqlIndex(i)) => (
                    EventTable::new(&i.parent_schema, &i.parent_name),
                    Some(i.name.as_str()),
                    &i.parent_object,
                    Definition::Index(i),
                ),
                (CatalogFamily::Statistics, MssqlFact::MssqlStatistics(s)) => (
                    EventTable::new(&s.schema, &s.table_name),
                    Some(s.name.as_str()),
                    &s.table,
                    Definition::Statistics(s),
                ),
                _ => return Err(Issue::PartialCatalog),
            };
            if *self.database.get_or_insert(owner.database_id) != owner.database_id {
                return Err(Issue::UnqualifiedCatalogScope);
            }
            let key = family.subject(&table, name).ok_or(Issue::PartialCatalog)?.to_ascii_lowercase();
            let entry = self.by_subject.entry(key).or_insert_with(|| Observations {
                table: table.clone(),
                name,
                previous: None,
                current: None,
            });
            let slot = match side {
                Side::Previous => &mut entry.previous,
                Side::Current => &mut entry.current,
            };
            if slot.is_some() || entry.table != table || entry.name != name {
                return Err(Issue::AmbiguousCatalog);
            }
            *slot = Some(Object { owner, definition, position });
        }
        Ok(())
    }

    fn changes(self, family: CatalogFamily) -> Result<Vec<CatalogChange>, Issue> {
        let objects = self.by_subject.values();
        let before = objects.clone().filter(|o| o.previous.is_some()).count();
        let after = objects.clone().filter(|o| o.current.is_some()).count();
        let missing = self.by_subject.len() - after;
        if before > 0 && lost_catalog_visibility(before, after, missing) {
            return Err(Issue::PartialCatalog);
        }
        let mut changes = Vec::new();
        for row in self.by_subject.into_values() {
            let rows = match (row.previous, row.current) {
                (Some(a), Some(b)) if a.changed(&b)? => {
                    ChangedObject::Changed { previous: a.position, current: b.position }
                }
                // A statistics event specifically means a refresh of an existing statistic.
                (None, Some(b)) if family != CatalogFamily::Statistics => {
                    ChangedObject::Appeared { current: b.position }
                }
                (Some(a), None) if family != CatalogFamily::Statistics => {
                    ChangedObject::Disappeared { previous: a.position }
                }
                _ => continue,
            };
            changes.push(CatalogChange { table: row.table, object: row.name.map(str::to_owned), rows });
        }
        Ok(changes)
    }
}

impl Object<'_> {
    fn changed(&self, next: &Self) -> Result<bool, Issue> {
        if self.owner != next.owner {
            // A replacement table is a single change. Never compare its children as if they were the old ones.
            return Ok(matches!(self.definition, Definition::Table));
        }
        match (&self.definition, &next.definition) {
            (Definition::Table, Definition::Table) => Ok(false),
            (Definition::Column(a), Definition::Column(b)) => Ok(column_changed(a, b)),
            (Definition::Index(a), Definition::Index(b)) => Ok(a.definition_changed(b)),
            (Definition::Statistics(a), Definition::Statistics(b)) => Ok(refreshed(a, b)),
            _ => Err(Issue::AmbiguousCatalog),
        }
    }
}

fn refreshed(a: &MssqlStatisticsSnapshot, b: &MssqlStatisticsSnapshot) -> bool {
    if !a.properties_available || !b.properties_available || a.statistics_id != b.statistics_id {
        return false;
    }
    // A native clock can establish an advance. Only the two scans bound the UTC interval.
    let stamp = |row: &MssqlStatisticsSnapshot| row.last_updated_without_offset.as_deref().and_then(parse_local_time);
    stamp(a).zip(stamp(b)).is_some_and(|(earlier, later)| earlier < later)
}

fn column_changed(a: &MssqlColumnDefinition, b: &MssqlColumnDefinition) -> bool {
    a.column_id != b.column_id
        || a.user_type_id != b.user_type_id
        || a.system_type_id != b.system_type_id
        || a.type_schema != b.type_schema
        || a.type_name != b.type_name
        || a.max_length != b.max_length
        || a.precision != b.precision
        || a.scale != b.scale
        || a.nullable != b.nullable
        || a.identity != b.identity
        || a.collation != b.collation
        || expression::changed(&a.computed, &b.computed)
        || expression::changed(&a.default, &b.default)
}

#[cfg(test)]
mod tests;
