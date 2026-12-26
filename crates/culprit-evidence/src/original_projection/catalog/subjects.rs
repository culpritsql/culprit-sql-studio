//! Tables and indexes are saved apart from each other, and rows of the two are matched by their names. A name can go to
//! another table or another database in between, but its number can't.
use super::{CatalogRow, selection::Original};
use culprit_protocol::{
    RetainedRecord,
    synthesis_catalog::{SavedNumbers, SavedObject, TableNumber},
};
use std::collections::{BTreeMap, BTreeSet};

/// The numbers in the rows of one capture, as its engine reads them.
pub(super) fn numbers_in<'a, Row: RetainedRecord + CatalogRow>(
    original: Original<'a, Row>,
    read: fn(SavedObject<'a>) -> SavedNumbers<'a>,
) -> impl Iterator<Item = SavedNumbers<'a>> {
    original.records().iter().filter_map(|row| row.row().record.saved_object()).map(read)
}

#[derive(Default)]
pub(super) struct Subjects<'a> {
    database: Option<&'a str>,
    by_name: BTreeMap<(&'a str, &'a str), BTreeSet<&'a str>>,
    by_number: BTreeMap<&'a str, BTreeSet<(&'a str, &'a str)>>,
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

    /// Every name that belonged to two tables, and every table that had two names.
    pub fn replaced(&self) -> BTreeSet<(String, String)> {
        let reused = self.by_name.iter().filter(|(_, numbers)| numbers.len() > 1).map(|(name, _)| *name);
        let renamed = self.by_number.values().filter(|names| names.len() > 1).flatten().copied();
        reused.chain(renamed).map(|(schema, table)| (schema.to_owned(), table.to_owned())).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(database: Option<&'static str>, name: &'static str, number: &'static str) -> SavedNumbers<'static> {
        let table = Some(TableNumber { schema: "sales", name, number });
        SavedNumbers { database, table, referenced: None }
    }

    fn replaced(captures: &[&[SavedNumbers<'static>]]) -> Vec<String> {
        let mut subjects = Subjects::default();
        for rows in captures {
            subjects.add_tables(rows.iter().copied());
        }
        subjects.replaced().into_iter().map(|(_, table)| table).collect()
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
    }

    #[test]
    fn a_foreign_key_also_says_the_number_of_the_table_that_it_refers_to() {
        let parent = |number| TableNumber { schema: "sales", name: "customers", number };
        let key = SavedNumbers { referenced: Some(parent("3")), ..of(None, "orders", "1") };
        assert!(replaced(&[&[key], &[of(None, "customers", "3")]]).is_empty());
        assert_eq!(replaced(&[&[key], &[of(None, "customers", "8")]]), ["customers"]);
    }
}
