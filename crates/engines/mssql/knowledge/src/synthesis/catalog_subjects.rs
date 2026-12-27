//! Which objects were changed between the captures of a catalog. SQL Server gives every object a number and says when it was
//! created and changed last, and a name never outweighs them.
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use culprit_model::coverage::ListedTables;
use culprit_mssql_portable::plan::{MssqlCatalogIndexColumn, MssqlObjectIdentity};
use culprit_protocol::{
    DatasetFields,
    saved_catalog::{CatalogRead, ChangedInBetween, ChangedRows},
};

use crate::catalog::{
    check_constraints::MssqlCheckConstraint,
    foreign_keys::MssqlForeignKey,
    indexes::{MssqlIndexParentKind, MssqlIndexSnapshot},
    objects::MssqlCatalogObject,
};
use crate::facts::MssqlFact;

type ObjectId = (u32, u32);

struct Subject<'a> {
    identity: &'a MssqlObjectIdentity,
    schema: &'a str,
    name: &'a str,
    /// `None` if the row only refers to the object.
    modified: Option<&'a str>,
    native_type: &'a str,
}

#[derive(PartialEq, Eq)]
struct Parent<'a> {
    id: Option<u32>,
    schema: Option<&'a str>,
    name: Option<&'a str>,
}

pub(super) use culprit_model::time::parse_local_time as local_timestamp;

/// What the rows of all captures say about the objects.
#[derive(Default)]
struct MssqlCatalogSubjects<'a> {
    objects: BTreeMap<ObjectId, Subject<'a>>,
    /// As they are written, because two tables can differ only in the case of their names.
    names: BTreeMap<(&'a str, &'a str), ObjectId>,
    tables: BTreeSet<ObjectId>,
    columns: BTreeMap<(u32, u32, u32), &'a str>,
    parents: BTreeMap<ObjectId, Parent<'a>>,
    databases: BTreeSet<u32>,
    /// Created, dropped or renamed in between.
    replaced: BTreeSet<ObjectId>,
    /// Still the same objects, but with another definition.
    altered: BTreeSet<ObjectId>,
}

impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
    /// Each capture is read at another time. One table that somebody changed in between costs only the rows about it.
    ///
    /// What moves the `modify_date` of a table, the same on SQL Server 2022 and 2025:
    ///
    /// | another time | the same time |
    /// |---|---|
    /// | an index created, dropped, disabled or rebuilt | an index reorganized |
    /// | a trigger created or disabled | statistics created or updated |
    /// | a new foreign key, for both of its tables | rows inserted, the table truncated |
    /// | a foreign key switched off, for the table that has it | |
    pub fn compare_captures(reads: &[CatalogRead<'_, Self>]) -> ChangedInBetween {
        let gone = reads.iter().map(Self::rows_of_gone_tables).collect::<Vec<_>>();
        let rows_of = |at: usize| {
            let gone = &gone[at];
            let there = move |(row, _): &(usize, _)| !gone.contains(row);
            reads[at].own().enumerate().filter(there).filter_map(|(at, row)| Some((at, row?)))
        };
        let rows = || (0..reads.len()).flat_map(rows_of).map(|(_, row)| row);
        let mut subjects = MssqlCatalogSubjects::default();
        for row in rows() {
            subjects.observe(row);
        }
        if subjects.databases.len() > 1 {
            return ChangedInBetween::Database;
        }
        // An empty capture is an answer too. Without one, nothing shows that a table or a column is missing.
        if reads.iter().any(|read| matches!(read.dataset, DatasetFields::Tables)) {
            subjects.compare_tables();
        }
        if reads.iter().any(|read| matches!(read.dataset, DatasetFields::Columns)) {
            for row in rows() {
                subjects.compare_columns(row);
            }
        }
        subjects.compare_parents();
        for row in rows() {
            subjects.include_the_table(row);
        }
        if gone.iter().all(BTreeSet::is_empty) && subjects.replaced.is_empty() && subjects.altered.is_empty() {
            return ChangedInBetween::Nothing;
        }
        let changed = |at| rows_of(at).filter(|(_, row)| subjects.is_changed(row)).map(|(at, _)| at).collect();
        let changed = (0..reads.len()).map(changed).collect::<Vec<BTreeSet<_>>>();
        let rows = changed.into_iter().zip(gone).map(|(changed, gone)| ChangedRows { changed, gone });
        ChangedInBetween::Rows(rows.collect())
    }

    /// A list in parts names them by their numbers, so the rows of a new table with the same name are not among these.
    fn rows_of_gone_tables(read: &CatalogRead<'_, Self>) -> BTreeSet<usize> {
        let lists = read.sources.iter().filter_map(|source| source.tables.as_ref());
        let gone = lists.flat_map(ListedTables::gone).filter_map(|table| table.parse().ok()).collect::<BTreeSet<u32>>();
        let is_gone = |row: &Self| About::row(row).listed().is_some_and(|table| gone.contains(&table.object_id));
        read.own().enumerate().filter(|(_, row)| row.is_some_and(is_gone)).map(|(at, _)| at).collect()
    }
}

fn number(identity: &MssqlObjectIdentity) -> ObjectId {
    (identity.database_id, identity.object_id)
}

/// A table that a row only refers to.
fn table<'a>(identity: &'a MssqlObjectIdentity, schema: &'a str, name: &'a str) -> Subject<'a> {
    Subject { identity, schema, name, modified: None, native_type: "U" }
}

/// What a row is about.
struct About<'a> {
    /// The object itself first, then the table that it belongs to.
    own: [Option<Subject<'a>>; 2],
    /// The table that a foreign key refers to. Another index there changes nothing about the key.
    referenced: Option<Subject<'a>>,
}

impl<'a> About<'a> {
    fn row<Request, Source, Row>(row: &'a MssqlFact<Request, Source, Row>) -> Self {
        let (object, parent, referenced) = match row {
            MssqlFact::MssqlTable(row) => {
                let modified = Some(&*row.modified_without_offset);
                (Subject { modified, ..table(&row.identity, &row.schema, &row.name) }, None, None)
            }
            MssqlFact::MssqlIndex(row) => {
                let native_type = match row.parent_kind {
                    MssqlIndexParentKind::Table => "U",
                    MssqlIndexParentKind::IndexedView => "V",
                };
                let modified = Some(&*row.parent_modified_without_offset);
                let parent = table(&row.parent_object, &row.parent_schema, &row.parent_name);
                (Subject { modified, native_type, ..parent }, None, None)
            }
            MssqlFact::MssqlStatistics(row) => (table(&row.table, &row.schema, &row.table_name), None, None),
            MssqlFact::MssqlColumn(row) => {
                let modified = Some(&*row.table_modified_without_offset);
                (Subject { modified, ..table(&row.table, &row.schema, &row.table_name) }, None, None)
            }
            MssqlFact::MssqlForeignKey(row) => {
                let modified = Some(&*row.modified_without_offset);
                let key = Subject { modified, native_type: "F", ..table(&row.identity, &row.schema, &row.name) };
                let referenced = table(&row.referenced, &row.referenced_schema, &row.referenced_table);
                (key, Some(table(&row.parent, &row.parent_schema, &row.parent_table)), Some(referenced))
            }
            MssqlFact::MssqlCheckConstraint(row) => {
                let modified = Some(&*row.modified_without_offset);
                let check = Subject { modified, native_type: "C", ..table(&row.identity, &row.schema, &row.name) };
                (check, Some(table(&row.parent, &row.parent_schema, &row.parent_table)), None)
            }
            MssqlFact::MssqlDmlTrigger(row) => {
                let modified = Some(&*row.modified_without_offset);
                let trigger = table(&row.identity, &row.schema, &row.name);
                let parent = table(&row.parent, &row.parent_schema, &row.parent_name);
                (
                    Subject { modified, native_type: &row.native_type, ..trigger },
                    Some(Subject { native_type: &row.parent_type, ..parent }),
                    None,
                )
            }
            MssqlFact::MssqlObject(row) => {
                let modified = Some(&*row.modified_without_offset);
                let object = table(&row.identity, &row.schema, &row.name);
                (Subject { modified, native_type: &row.native_type, ..object }, None, None)
            }
            MssqlFact::MssqlPartitionBoundary(row) => (table(&row.table, &row.schema, &row.table_name), None, None),
            _ => return Self { own: [None, None], referenced: None },
        };
        Self { own: [Some(object), parent], referenced }
    }

    /// What the list with this row goes by: the table, also for a row with a number of its own.
    fn listed(&self) -> Option<&'a MssqlObjectIdentity> {
        let [object, table] = &self.own;
        table.as_ref().or(object.as_ref()).map(|subject| subject.identity)
    }
}

impl<'a> MssqlCatalogSubjects<'a> {
    fn observe<Request, Source, Row>(&mut self, row: &'a MssqlFact<Request, Source, Row>) {
        let About { own, referenced } = About::row(row);
        for subject in own.into_iter().chain([referenced]).flatten() {
            self.insert(subject);
        }
        match row {
            MssqlFact::MssqlTable(table) => {
                if !self.tables.insert(number(&table.identity)) {
                    self.altered.insert(number(&table.identity));
                }
            }
            MssqlFact::MssqlColumn(column) => {
                let (database, table) = number(&column.table);
                if self.columns.insert((database, table, column.column_id), &column.name).is_some() {
                    self.altered.insert((database, table));
                }
            }
            MssqlFact::MssqlDmlTrigger(trigger) => self.parent(
                &trigger.identity,
                Parent {
                    id: Some(trigger.parent.object_id),
                    schema: Some(&trigger.parent_schema),
                    name: Some(&trigger.parent_name),
                },
            ),
            MssqlFact::MssqlObject(object) => self.observe_parent(object),
            _ => {}
        }
    }

    fn observe_parent(&mut self, object: &'a MssqlCatalogObject) {
        let (schema, name) = (object.parent_schema.as_deref(), object.parent_name.as_deref());
        self.parent(&object.identity, Parent { id: object.parent_object_id, schema, name });
    }

    /// Whether the row says something that no longer held when another capture was read, or didn't hold yet.
    fn is_changed<Request, Source, Row>(&self, row: &MssqlFact<Request, Source, Row>) -> bool {
        let About { own, referenced } = About::row(row);
        own.into_iter().flatten().any(|subject| self.has_changed(number(subject.identity)))
            || referenced.is_some_and(|table| self.replaced.contains(&number(table.identity)))
    }

    /// A table that only the other captures know was created or dropped in between.
    fn compare_tables(&mut self) {
        let is_missing =
            |(key, subject): &(&ObjectId, &Subject<'_>)| subject.native_type == "U" && !self.tables.contains(*key);
        self.replaced.extend(self.objects.iter().filter(is_missing).map(|(key, _)| *key));
    }

    fn compare_columns<Request, Source, Row>(&mut self, row: &MssqlFact<Request, Source, Row>) {
        match row {
            MssqlFact::MssqlIndex(index) => self.compare_index(index),
            MssqlFact::MssqlForeignKey(key) => self.compare_foreign_key(key),
            MssqlFact::MssqlCheckConstraint(check) => self.compare_check_constraint(check),
            _ => {}
        }
    }

    fn compare_index(&mut self, index: &MssqlIndexSnapshot) {
        let known =
            |column: &MssqlCatalogIndexColumn| self.column(&index.parent_object, column.column_id, Some(&column.name));
        if index.parent_kind == MssqlIndexParentKind::Table && !index.columns.iter().all(known) {
            self.altered.insert(number(&index.parent_object));
        }
    }

    fn compare_foreign_key(&mut self, key: &MssqlForeignKey) {
        let mut sides = [(&key.parent, true), (&key.referenced, true)];
        for column in &key.columns {
            sides[0].1 &= self.column(&key.parent, column.parent_column_id, Some(&column.parent_column));
            sides[1].1 &= self.column(&key.referenced, column.referenced_column_id, Some(&column.referenced_column));
        }
        for (table, _) in sides.into_iter().filter(|(_, known)| !known) {
            self.altered.extend([number(table), number(&key.identity)]);
        }
    }

    fn compare_check_constraint(&mut self, check: &MssqlCheckConstraint) {
        if check.parent_column_id != 0 && !self.column(&check.parent, check.parent_column_id, None) {
            self.altered.insert(number(&check.parent));
        }
    }

    /// Without one of its keys or triggers, a table would look as if it had none. An index that serves a foreign key would
    /// then seem to be of no use.
    fn include_the_table<Request, Source, Row>(&mut self, row: &MssqlFact<Request, Source, Row>) {
        if let [Some(object), Some(table)] = About::row(row).own
            && self.has_changed(number(object.identity))
        {
            self.altered.insert(number(table.identity));
        }
    }

    fn has_changed(&self, object: ObjectId) -> bool {
        self.replaced.contains(&object) || self.altered.contains(&object)
    }

    fn compare_parents(&mut self) {
        let others =
            self.parents.iter().filter_map(|(child, parent)| Some([*child, self.other_parent(*child, parent)?]));
        let others = others.flatten().collect::<Vec<_>>();
        self.replaced.extend(others);
    }

    /// The object that contradicts what this one says about its parent. The capture of the objects can be the only one with
    /// a trigger, so its parent is compared with whatever the others say.
    fn other_parent(&self, child: ObjectId, parent: &Parent<'_>) -> Option<ObjectId> {
        let id = (child.0, parent.id?);
        if let Some(subject) = self.objects.get(&id) {
            let trigger = self.objects.get(&child).is_some_and(|object| matches!(object.native_type, "TR" | "TA"));
            let agrees = (!trigger || matches!(subject.native_type, "U" | "V"))
                && parent.schema.is_none_or(|schema| subject.schema == schema)
                && parent.name.is_none_or(|name| subject.name == name);
            return (!agrees).then_some(id);
        }
        // Nobody else knows the parent. Its name may still belong to another object.
        self.names.get(&(parent.schema?, parent.name?)).copied()
    }

    fn insert(&mut self, subject: Subject<'a>) {
        let key = number(subject.identity);
        self.databases.insert(key.0);
        let named = *self.names.entry((subject.schema, subject.name)).or_insert(key);
        if named != key {
            self.replaced.extend([named, key]);
        }
        match self.objects.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(subject);
            }
            Entry::Occupied(mut known) => {
                let known = known.get_mut();
                if !is_same_object(known, &subject) {
                    self.replaced.insert(key);
                } else if let Some((before, now)) = known.modified.zip(subject.modified) {
                    if !same_time(before, now) {
                        self.altered.insert(key);
                    }
                } else {
                    // A row that only refers to the object doesn't know when it was changed.
                    known.modified = known.modified.or(subject.modified);
                }
            }
        }
    }

    fn parent(&mut self, identity: &MssqlObjectIdentity, parent: Parent<'a>) {
        let key = number(identity);
        if let Some(existing) = self.parents.get_mut(&key) {
            if existing.id != parent.id
                || existing.schema.zip(parent.schema).is_some_and(|(a, b)| a != b)
                || existing.name.zip(parent.name).is_some_and(|(a, b)| a != b)
            {
                self.replaced.insert(key);
            }
            existing.schema = existing.schema.or(parent.schema);
            existing.name = existing.name.or(parent.name);
        } else {
            self.parents.insert(key, parent);
        }
    }

    fn column(&self, parent: &MssqlObjectIdentity, id: u32, name: Option<&str>) -> bool {
        self.columns
            .get(&(parent.database_id, parent.object_id, id))
            .is_some_and(|known| name.is_none_or(|name| name == *known))
    }
}

fn is_same_object(left: &Subject<'_>, right: &Subject<'_>) -> bool {
    left.native_type == right.native_type
        && left.schema == right.schema
        && left.name == right.name
        && same_time(&left.identity.created_without_offset, &right.identity.created_without_offset)
}

fn same_time(left: &str, right: &str) -> bool {
    local_timestamp(left).zip(local_timestamp(right)).is_some_and(|(left, right)| left == right)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catalog::{
            columns::MssqlColumnDefinition,
            foreign_keys::{MssqlForeignKeyAction, MssqlForeignKeyColumn},
        },
        dataset::MssqlDataset,
        test_support::indexed_views::view,
    };
    use culprit_model::{DatabaseIdentity, StateSourceCoverage, coverage::SourcePart};
    use culprit_protocol::{
        CollectionTarget,
        saved_catalog::{CatalogUse, SavedCatalogRow},
    };

    type Fact = MssqlFact<(), (), ()>;
    type Capture = (DatasetFields<MssqlDataset>, Vec<Fact>);

    const BEFORE: &str = "2026-10-01T11:00:00.000";
    const LATER: &str = "2026-10-01T12:00:00.000";
    const ORDERS: (u32, &str) = (100, "orders");
    const LINES: (u32, &str) = (200, "lines");

    fn identity(object_id: u32) -> MssqlObjectIdentity {
        let created_without_offset = "2026-10-01T10:00:00.000".into();
        MssqlObjectIdentity { database_id: 5, object_id, created_without_offset }
    }

    fn object((id, name): (u32, &str), native_type: &str, modified: &str) -> MssqlCatalogObject {
        MssqlCatalogObject {
            identity: identity(id),
            schema: "dbo".into(),
            name: name.into(),
            native_type: native_type.into(),
            modified_without_offset: modified.into(),
            parent_object_id: None,
            parent_schema: None,
            parent_name: None,
        }
    }

    fn table((id, name): (u32, &str), modified: &str) -> Fact {
        Fact::MssqlObject(Box::new(object((id, name), "U", modified)))
    }

    /// An index on the first column.
    fn index((id, name): (u32, &str), column: &str, modified: &str) -> Fact {
        let key = MssqlCatalogIndexColumn {
            index_column_id: 1,
            column_id: 1,
            name: column.into(),
            key_ordinal: 1,
            descending: false,
            included: false,
        };
        Fact::MssqlIndex(Box::new(MssqlIndexSnapshot {
            parent_kind: MssqlIndexParentKind::Table,
            parent_object: identity(id),
            parent_schema: "dbo".into(),
            parent_name: name.into(),
            parent_modified_without_offset: modified.into(),
            columns: vec![key],
            ..view()
        }))
    }

    fn column((id, table): (u32, &str), name: &str, modified: &str) -> Fact {
        Fact::MssqlColumn(Box::new(MssqlColumnDefinition {
            table: identity(id),
            schema: "dbo".into(),
            table_name: table.into(),
            column_id: 1,
            name: name.into(),
            table_modified_without_offset: modified.into(),
            user_type_id: 56,
            system_type_id: 56,
            type_schema: "sys".into(),
            type_name: "int".into(),
            max_length: 4,
            precision: 10,
            scale: 0,
            nullable: false,
            identity: false,
            computed: None,
            default: None,
            collation: None,
        }))
    }

    /// From the first column of the lines to the first column of the orders.
    fn foreign_key() -> Fact {
        Fact::MssqlForeignKey(Box::new(MssqlForeignKey {
            identity: identity(300),
            schema: "dbo".into(),
            name: "fk_lines_orders".into(),
            modified_without_offset: BEFORE.into(),
            parent: identity(LINES.0),
            parent_schema: "dbo".into(),
            parent_table: LINES.1.into(),
            referenced: identity(ORDERS.0),
            referenced_schema: "dbo".into(),
            referenced_table: ORDERS.1.into(),
            columns: vec![MssqlForeignKeyColumn {
                ordinal: 1,
                parent_column_id: 1,
                parent_column: "id".into(),
                referenced_column_id: 1,
                referenced_column: "id".into(),
            }],
            delete_action: MssqlForeignKeyAction::NoAction,
            update_action: MssqlForeignKeyAction::NoAction,
            disabled: false,
            trusted: true,
            not_for_replication: false,
            system_named: false,
        }))
    }

    /// The positions of the changed rows in each capture. `None` if the captures are about two databases.
    fn changed(captures: &[Capture]) -> Option<Vec<Vec<usize>>> {
        let rows = compared(captures, &[])?;
        Some(rows.into_iter().map(|rows| rows.changed.into_iter().collect()).collect())
    }

    /// These tables were gone when the first capture ended.
    fn compared(captures: &[Capture], gone: &[&str]) -> Option<Vec<ChangedRows>> {
        let gone = gone.iter().map(ToString::to_string).collect::<Vec<_>>();
        let part = (!gone.is_empty()).then_some(SourcePart::Tables(ListedTables::Without { gone }));
        let sources = [StateSourceCoverage::collected("fixture".into(), 1).with_part(part)];
        let target = CollectionTarget::from(DatabaseIdentity::server(crate::ID, "shop", "sql.invalid", 1433, None));
        let reads = captures.iter().enumerate().map(|(at, (dataset, rows))| CatalogRead {
            target: &target,
            used: CatalogUse::Judged,
            dataset: *dataset,
            observed_until: "2026-10-01T12:30:00Z",
            sources: if at == 0 { &sources } else { &[] },
            rows: rows.iter().map(|row| Some(SavedCatalogRow::Own(row))).collect(),
            complete: true,
        });
        match Fact::compare_captures(&reads.collect::<Vec<_>>()) {
            ChangedInBetween::Nothing => Some(captures.iter().map(|_| ChangedRows::default()).collect()),
            ChangedInBetween::Rows(rows) => Some(rows),
            ChangedInBetween::Database => None,
        }
    }

    fn indexes(rows: Vec<Fact>) -> Capture {
        (DatasetFields::Indexes, rows)
    }

    fn columns(rows: Vec<Fact>) -> Capture {
        (DatasetFields::Columns, rows)
    }

    fn objects(rows: Vec<Fact>) -> Capture {
        (DatasetFields::Objects, rows)
    }

    /// Before, one such table took all the others with it.
    #[test]
    fn a_table_that_was_altered_between_two_captures_costs_only_the_rows_about_it() {
        let both = |orders| vec![index(ORDERS, "id", orders), index(LINES, "id", BEFORE)];
        let saved = || columns(vec![column(LINES, "id", BEFORE), column(ORDERS, "id", BEFORE)]);
        assert_eq!(changed(&[saved(), indexes(both(BEFORE))]), Some(vec![vec![], vec![]]));
        assert_eq!(changed(&[saved(), indexes(both(LATER))]), Some(vec![vec![1], vec![0]]));
        assert_eq!(changed(&[indexes(both(LATER)), saved()]), Some(vec![vec![0], vec![1]]));
    }

    #[test]
    fn a_table_that_one_capture_does_not_know_was_created_or_dropped_in_between() {
        let known = || objects(vec![table(ORDERS, BEFORE), table(LINES, BEFORE)]);
        let keys = || indexes(vec![index(ORDERS, "id", BEFORE), index(LINES, "id", BEFORE)]);
        let without_a_column = columns(vec![column(ORDERS, "id", BEFORE)]);
        assert_eq!(changed(&[without_a_column, keys()]), Some(vec![vec![], vec![1]]));
        let no_tables = (DatasetFields::Tables, vec![]);
        assert_eq!(changed(&[no_tables, known(), keys()]), Some(vec![vec![], vec![0, 1], vec![0, 1]]));
        assert_eq!(changed(&[known(), keys()]), Some(vec![vec![], vec![]]), "nobody read the tables");
    }

    #[test]
    fn a_name_that_went_to_another_table_and_a_table_with_another_name_are_left_out() {
        let known = objects(vec![table(ORDERS, BEFORE), table(LINES, BEFORE)]);
        let later = indexes(vec![index((100, "orders_old"), "id", BEFORE), index((101, "orders"), "id", BEFORE)]);
        assert_eq!(changed(&[known, later]), Some(vec![vec![0], vec![0, 1]]));
        let only_in_case = || objects(vec![table(ORDERS, BEFORE), table((101, "Orders"), BEFORE)]);
        assert_eq!(changed(&[only_in_case(), only_in_case()]), Some(vec![vec![], vec![]]));
    }

    /// A migration creates a new table, copies the rows and swaps the names while the list is read. If one of the two was
    /// read before that and the other after it, both rows have the same name.
    #[test]
    fn a_table_that_was_dropped_while_its_list_was_read_leaves_it_whole_and_nothing_is_said_about_two_with_one_name() {
        let listed = || indexes(vec![index(ORDERS, "id", BEFORE), index((102, "orders"), "id", BEFORE)]);
        let tables = || (DatasetFields::Tables, vec![]);
        let known = objects(vec![table((102, "orders"), BEFORE)]);
        let rows = |captures: &[Capture], gone: &[&str]| {
            let positions = |rows: BTreeSet<usize>| rows.into_iter().collect::<Vec<_>>();
            let rows = compared(captures, gone).unwrap().into_iter();
            rows.map(|rows| (positions(rows.gone), positions(rows.changed))).collect::<Vec<_>>()
        };
        let old = ORDERS.0.to_string();
        let both = [listed(), known];
        assert_eq!(rows(&both, &[&old]), [(vec![0], vec![]), (vec![], vec![])]);
        assert_eq!(rows(&both, &[]), [(vec![], vec![0, 1]), (vec![], vec![0])], "two tables with one name");
        assert_eq!(rows(&[listed()], &[]), [(vec![], vec![0, 1])], "also without another list");
        assert_eq!(rows(&[listed(), tables()], &[&old]), [(vec![0], vec![1]), (vec![], vec![])], "it is new");
        let keys = (DatasetFields::ForeignKeys, vec![foreign_key()]);
        assert_eq!(rows(std::slice::from_ref(&keys), &[&LINES.0.to_string()]), [(vec![0], vec![])], "by its table");
        assert_eq!(rows(&[keys], &["300"]), [(vec![], vec![])], "its own number is none of a table");
    }

    /// Somebody adds an index to the orders. The key that refers to them is still the same.
    #[test]
    fn a_foreign_key_goes_with_its_own_table_and_with_a_column_that_got_another_name() {
        let keys = || (DatasetFields::ForeignKeys, vec![foreign_key()]);
        let known = |orders, lines| objects(vec![table(ORDERS, orders), table(LINES, lines)]);
        let later = |orders, lines| indexes(vec![index(ORDERS, "id", orders), index(LINES, "id", lines)]);
        let after = |orders, lines| changed(&[known(BEFORE, BEFORE), later(orders, lines), keys()]).unwrap();
        assert_eq!(after(LATER, BEFORE), [vec![0], vec![0], vec![]]);
        assert_eq!(after(BEFORE, LATER), [vec![1], vec![1], vec![0]]);
        let renamed = columns(vec![column(ORDERS, "order_id", BEFORE), column(LINES, "id", BEFORE)]);
        assert_eq!(changed(&[renamed, keys()]), Some(vec![vec![0, 1], vec![0]]), "the lines would seem to have no key");
    }

    #[test]
    fn captures_of_two_databases_never_belong_together() {
        let mut other = object(LINES, "U", BEFORE);
        other.identity.database_id = 6;
        let other = Fact::MssqlObject(Box::new(other));
        assert_eq!(changed(&[objects(vec![other]), indexes(vec![index(ORDERS, "id", BEFORE)])]), None);
    }

    #[test]
    fn a_trigger_is_left_out_if_its_parent_is_not_what_it_says_whatever_is_seen_first() {
        let with_parent = |schema: Option<&str>, name: Option<&str>| {
            let mut trigger = object((101, "audit_order"), "TR", BEFORE);
            trigger.parent_object_id = Some(ORDERS.0);
            (trigger.parent_schema, trigger.parent_name) = (schema.map(str::to_owned), name.map(str::to_owned));
            assert!(trigger.is_valid());
            trigger
        };
        let agrees = |trigger: MssqlCatalogObject, parent: MssqlCatalogObject| {
            let [trigger, parent] = [trigger, parent].map(|object| Fact::MssqlObject(Box::new(object)));
            let forward = changed(&[objects(vec![trigger.clone(), parent.clone()])]).unwrap();
            let reverse = changed(&[objects(vec![parent, trigger])]).unwrap();
            assert_eq!(forward, reverse, "both rows or none");
            assert!(matches!(forward[0][..], [] | [0, 1]));
            forward[0].is_empty()
        };
        let trigger = || with_parent(Some("dbo"), Some("orders"));
        let in_audit = |mut object: MssqlCatalogObject| {
            object.schema = "audit".into();
            object
        };
        assert!(agrees(trigger(), object(ORDERS, "U", BEFORE)));
        assert!(agrees(trigger(), object(ORDERS, "V", BEFORE)));
        assert!(agrees(with_parent(None, None), object(ORDERS, "U", BEFORE)));
        assert!(agrees(trigger(), object((201, "a_different_table"), "U", BEFORE)), "nobody read the parent");
        assert!(!agrees(trigger(), object((100, "archived_orders"), "U", BEFORE)));
        assert!(!agrees(trigger(), in_audit(object(ORDERS, "U", BEFORE))));
        assert!(!agrees(trigger(), object(ORDERS, "P", BEFORE)));
        assert!(!agrees(trigger(), object((222, "orders"), "U", BEFORE)));
    }

    /// A row that only refers to a table doesn't know when the table was changed, and must not hide a later difference.
    #[test]
    fn a_table_that_changed_between_two_reads_is_found_whatever_was_seen_first() {
        let orders = identity(ORDERS.0);
        let is_altered = |seen: [Option<&'static str>; 3]| {
            let mut subjects = MssqlCatalogSubjects::default();
            for modified in seen {
                subjects.insert(Subject { modified, ..super::table(&orders, "dbo", "orders") });
            }
            assert!(subjects.replaced.is_empty());
            !subjects.altered.is_empty()
        };
        let (first, later) = (Some(BEFORE), Some(LATER));
        assert!(!is_altered([None, first, first]) && !is_altered([first, None, first]));
        assert!(!is_altered([None, None, later]));
        assert!(is_altered([None, first, later]) && is_altered([first, None, later]));
        assert!(is_altered([first, Some("2026-10-01T11:00:00Z"), first]), "nobody can compare these two times");
    }
}
