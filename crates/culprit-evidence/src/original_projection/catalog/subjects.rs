//! Tables and indexes are saved apart from each other, and rows of the two are matched by their names. A name can go to
//! another table or another database in between, but its number can't.
use super::{CatalogRow, selection::Original};
use culprit_model::coverage::{ListedTables, StateSourceCoverage};
use culprit_protocol::{
    RetainedRecord,
    synthesis_catalog::{ListedTable, SavedNumbers, SavedObject, TableNumber},
};
use std::collections::{BTreeMap, BTreeSet};

/// What the rows of one capture say about their objects, each with the position of its row.
pub(super) fn objects_in<'a, Row: RetainedRecord + CatalogRow>(
    original: Original<'a, Row>,
) -> impl Iterator<Item = (usize, SavedObject<'a>)> {
    original.records().iter().enumerate().filter_map(|(at, row)| Some((at, row.row().record.saved_object()?)))
}

/// The rows about tables that were gone when the read of the list ended, or that the server couldn't open. `None` if the
/// engine can't tell which these are.
pub(super) fn rows_of_gone_tables<'a>(
    sources: &[StateSourceCoverage],
    objects: impl Iterator<Item = (usize, SavedObject<'a>)>,
    table: ListedTable,
) -> Option<BTreeSet<usize>> {
    let lists = sources.iter().filter_map(|source| source.tables.as_ref());
    let unopened = sources.iter().filter_map(|source| source.unopened_tables.as_ref()).flat_map(|tables| &tables.names);
    let gone: BTreeSet<&str> = lists.flat_map(ListedTables::gone).chain(unopened).map(String::as_str).collect();
    if gone.is_empty() {
        return Some(BTreeSet::new());
    }
    let table = match table {
        ListedTable::Never => return None,
        ListedTable::InOwnFacts => return Some(BTreeSet::new()),
        ListedTable::Of(table) => table,
    };
    Some(objects.filter(|(_, row)| table(*row).is_some_and(|table| gone.contains(table))).map(|(at, _)| at).collect())
}

#[derive(Default)]
pub(super) struct Subjects<'a> {
    database: Option<&'a str>,
    by_name: BTreeMap<(&'a str, &'a str), BTreeSet<&'a str>>,
    by_number: BTreeMap<&'a str, BTreeSet<(&'a str, &'a str)>>,
    /// The tables whose columns were saved. `None` if none of the captures is about columns.
    with_columns: Option<BTreeSet<&'a str>>,
    with_indexes: Vec<TableNumber<'a>>,
}

/// Tables that are not the same ones in all captures, by schema and name. Nothing is said about them.
pub(super) struct Changed<'a>(BTreeSet<(&'a str, &'a str)>);

impl Changed<'_> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether the row is about one of them. A foreign key is about two tables.
    pub fn has(&self, row: SavedNumbers<'_>) -> bool {
        [row.table, row.referenced].into_iter().flatten().any(|table| self.0.contains(&(table.schema, table.name)))
    }
}

impl<'a> Subjects<'a> {
    /// The first capture that names one database decides. One without a number, or about several databases, can't be told
    /// from it.
    pub fn is_of_this_database(&mut self, rows: impl Iterator<Item = SavedNumbers<'a>>) -> bool {
        let mut named = rows.filter_map(|row| row.database);
        let Some(first) = named.next() else { return true };
        if named.any(|other| other != first) {
            return true;
        }
        *self.database.get_or_insert(first) == first
    }

    pub fn add_tables(&mut self, rows: impl Iterator<Item = SavedNumbers<'a>>) {
        for TableNumber { schema, name, number } in rows.flat_map(|row| [row.table, row.referenced]).flatten() {
            self.by_name.entry((schema, name)).or_default().insert(number);
            self.by_number.entry(number).or_default().insert((schema, name));
        }
    }

    pub fn add_columns(&mut self, rows: impl Iterator<Item = SavedNumbers<'a>>) {
        let rows: Vec<_> = rows.collect();
        let numbers = rows.iter().filter_map(|row| row.table).map(|table| table.number);
        self.with_columns.get_or_insert_default().extend(numbers);
        self.add_tables(rows.into_iter());
    }

    pub fn add_indexes(&mut self, rows: impl Iterator<Item = SavedNumbers<'a>>) {
        let rows: Vec<_> = rows.collect();
        self.with_indexes.extend(rows.iter().filter_map(|row| row.table));
        self.add_tables(rows.into_iter());
    }

    /// Every name that belonged to two tables, every table that had two names, and every table that was created after the
    /// columns were saved. An index names its keys by the numbers of the columns, so nobody can tell what the last ones cover.
    pub fn changed(&self) -> Changed<'a> {
        let reused = self.by_name.iter().filter(|(_, numbers)| numbers.len() > 1).map(|(name, _)| *name);
        let renamed = self.by_number.values().filter(|names| names.len() > 1).flatten().copied();
        let is_new =
            |table: &&TableNumber<'a>| self.with_columns.as_ref().is_some_and(|tables| !tables.contains(table.number));
        let created = self.with_indexes.iter().filter(is_new).map(|table| (table.schema, table.name));
        Changed(reused.chain(renamed).chain(created).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::coverage::{SourcePart, UnopenedTables};

    fn of(database: Option<&'static str>, name: &'static str, number: &'static str) -> SavedNumbers<'static> {
        let table = Some(TableNumber { schema: "sales", name, number });
        SavedNumbers { database, table, referenced: None }
    }

    fn replaced(captures: &[&[SavedNumbers<'static>]]) -> Vec<String> {
        let mut subjects = Subjects::default();
        for rows in captures {
            subjects.add_tables(rows.iter().copied());
        }
        subjects.changed().0.into_iter().map(|(_, table)| table.to_owned()).collect()
    }

    /// A list with rows of gone tables is no list of any moment if nobody knows which rows these are.
    #[test]
    fn an_engine_that_cannot_find_the_rows_of_a_gone_table_gets_no_list() {
        let source = |gone: &[&str]| {
            let gone: Vec<_> = gone.iter().map(ToString::to_string).collect();
            let part = (!gone.is_empty()).then_some(SourcePart::Tables(ListedTables::Without { gone }));
            [StateSourceCoverage::collected("tables".into(), 3).with_part(part)]
        };
        let none = BTreeMap::new();
        let named = |id| SavedObject { id, qualifiers: &none, properties: None };
        let rows = || ["orders", "orders_new", "lines"].map(named).into_iter().enumerate();
        let gone = |tables: &[&str], table| rows_of_gone_tables(&source(tables), rows(), table);
        assert_eq!(gone(&["orders_new", "users"], ListedTable::Of(|row| Some(row.id))), Some([1].into()));
        assert_eq!(gone(&["orders_new"], ListedTable::Never), None);
        assert_eq!(gone(&[], ListedTable::Never), Some(BTreeSet::new()));
        assert_eq!(gone(&["orders_new"], ListedTable::InOwnFacts), Some(BTreeSet::new()), "it finds them itself");
        let tables = UnopenedTables::new(1, ["lines".to_owned()]);
        let part = SourcePart::WithoutUnopened { tables, rest: None };
        let unopened = [StateSourceCoverage::collected("tables".into(), 3).with_part(Some(part))];
        let left_out = rows_of_gone_tables(&unopened, rows(), ListedTable::Of(|row| Some(row.id)));
        assert_eq!(left_out, Some([2].into()), "the server said nothing about it");
    }

    #[test]
    fn the_first_number_says_which_database_it_is_and_a_capture_without_one_fits() {
        let mut subjects = Subjects::default();
        let mut fits = |rows: &[Option<&'static str>]| {
            subjects.is_of_this_database(rows.iter().map(|database| of(*database, "orders", "1")))
        };
        assert!(fits(&[]) && fits(&[None]), "nothing to compare yet");
        assert!(fits(&[Some("5"), Some("9")]), "rows about several databases");
        assert!(fits(&[None, Some("16384")]));
        assert!(fits(&[Some("16384"), Some("16384")]) && fits(&[None]));
        assert!(!fits(&[Some("16412")]), "created again under the same name");
    }

    #[test]
    fn a_name_that_went_to_another_table_and_a_table_that_was_renamed_are_replaced_and_the_others_stay() {
        let row = |name, number| of(None, name, number);
        assert!(replaced(&[&[row("orders", "1"), row("lines", "2")], &[row("orders", "1")], &[]]).is_empty());
        let again = replaced(&[&[row("orders", "1"), row("lines", "2")], &[row("orders", "7"), row("lines", "2")]]);
        assert_eq!(again, ["orders"]);
        assert_eq!(replaced(&[&[row("orders", "1")], &[row("invoices", "1")]]), ["invoices", "orders"]);
        let swapped = replaced(&[&[row("orders", "1")], &[row("orders", "2"), row("orders_old", "1")]]);
        assert_eq!(swapped, ["orders", "orders_old"]);
        // In one list that was read in parts, one of them before the swap and the other after it.
        assert_eq!(replaced(&[&[row("orders", "1"), row("orders", "2"), row("lines", "3")]]), ["orders"]);
    }

    /// Before, the indexes of one new table made those of all others unreadable.
    #[test]
    fn a_table_that_was_created_after_the_columns_were_saved_is_left_out_with_its_indexes() {
        let rows = |tables: &[(&'static str, &'static str)]| {
            tables.iter().map(|(name, number)| of(None, name, number)).collect::<Vec<_>>().into_iter()
        };
        let mut subjects = Subjects::default();
        subjects.add_indexes(rows(&[("orders", "1"), ("lines", "2")]));
        assert!(subjects.changed().is_empty(), "without the columns nothing says that a table is new");
        subjects.add_columns(rows(&[("orders", "1"), ("customers", "3")]));
        let changed = subjects.changed();
        let has = |name, number| changed.has(of(None, name, number));
        assert!(has("lines", "2") && !has("orders", "1"));
        assert!(!has("customers", "3"), "a table can do without an index");
        let key = |referenced| SavedNumbers { referenced: of(None, referenced, "9").table, ..of(None, "orders", "1") };
        assert!(changed.has(key("lines")) && !changed.has(key("customers")));
    }

    #[test]
    fn a_foreign_key_also_says_the_number_of_the_table_that_it_refers_to() {
        let parent = |number| TableNumber { schema: "sales", name: "customers", number };
        let key = SavedNumbers { referenced: Some(parent("3")), ..of(None, "orders", "1") };
        assert!(replaced(&[&[key], &[of(None, "customers", "3")]]).is_empty());
        assert_eq!(replaced(&[&[key], &[of(None, "customers", "8")]]), ["customers"]);
    }
}
