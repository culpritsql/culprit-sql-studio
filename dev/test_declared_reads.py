import tempfile
import unittest
from pathlib import Path

import declared_reads as guard

KNOWLEDGE = guard.ENGINES / "mssql/knowledge/src"
TABLE = """
macro_rules! every_read {
    ($take:ident) => {
        $take! {
            forms {
                // Gone = point crate::catalog::gone::Gone => MssqlGone(crate::Gone);
                AllTables = point crate::catalog::tables::Tables => MssqlTable(crate::Table);
                Plans = paged crate::plans::Plans
                    => MssqlPlan(crate::Plan);
            }
            own {
                Backups
                    = crate::backups::Backups => MssqlBackup(crate::Backup), MssqlGap(crate::Gap);
            }
            shared {
                crate::locks::reads::Locks => MssqlLock(crate::Lock);
            }
        }
    };
}
"""
DECLARATION = """
pub trait DatasetRead: Send {
    type Row: ReadRow;
    /// Nothing here has a default = none.
    const RECIPE: Recipe;
    fn recordings() -> Vec<Answers>;
}
pub trait PagedRead {
    type Stream: Stream<Header = Self::Header> + 'static;
}

#[derive(Clone, Copy)]
pub enum Shared {
    Never,
}

pub struct Recipe {
    pub shared: Shared,
}
"""


class DeclaredReadTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.write("reads.rs", TABLE)
        self.write("reads/declaration.rs", DECLARATION)
        for name in guard.SHARED:
            self.put(name, DECLARATION)
        self.write("catalog/tables.rs", "#[cfg(test)]\nmod tests {\n    #[test]\n    fn a() {}\n}\n")
        self.write("plans.rs", "#[cfg(test)]\nmod tests;\n")
        self.write("plans/tests.rs", "#[tokio::test]\nasync fn a() {}\n")
        self.write("backups/tests.rs", "#[tokio::test]\nasync fn a() {}\n")
        self.write("locks/tests.rs", "#[test]\nfn a() {}\n")

    def write(self, name, text):
        self.put(KNOWLEDGE / name, text)

    def put(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_a_read_has_tests_in_its_file_or_its_folder(self):
        read = {"Tables": "catalog::tables", "Plans": "plans", "Backups": "backups", "Locks": "locks::reads"}
        self.assertEqual(guard.reads(self.root, KNOWLEDGE), read)
        self.assertEqual(guard.without_tests(self.root), [])
        self.write("plans/tests.rs", "// #[test]\nfn a() {}\n")
        self.write("locks/tests.rs", "fn a() {}\n")
        self.write("catalog/tables.rs", 'const A: &str = "#[test]";\n')
        said = guard.without_tests(self.root)
        self.assertEqual([line.split(":")[0] for line in said], ["Tables", "Plans", "Locks"])

    def test_another_engine_is_looked_at_as_soon_as_its_reads_declare_themselves(self):
        other = guard.ENGINES / "sqlite/knowledge/src"
        self.put(other / "reads.rs", """
            shared {
                Sequences = crate::sequences::Sequences;
            }
        """)
        self.assertEqual(guard.without_tests(self.root), [])
        self.put(other / "reads/declaration.rs", DECLARATION)
        self.assertEqual(guard.without_tests(self.root), [f"Sequences: neither {other}/sequences.rs nor its folder has a test"])

    def test_a_read_that_the_table_does_not_name_fails(self):
        self.write("plans.rs", "impl DatasetRead for Plans {}\n#[cfg(test)]\nmod tests;\n")
        self.assertEqual(guard.outside_the_table(self.root), [])
        self.write("catalog/keys.rs", "impl DatasetRead for Keys {}\nimpl Other for Doors {}\n// impl DatasetRead for Old\n")
        self.assertEqual(guard.outside_the_table(self.root), [f"Keys: {KNOWLEDGE}/reads.rs has no row for it"])
        self.write("reads/declaration.rs", DECLARATION.replace("const RECIPE", "const ANOTHER"))
        with self.assertRaisesRegex(ValueError, "found no trait with a RECIPE"):
            guard.outside_the_table(self.root)

    def test_a_table_that_the_guard_cannot_read_fails(self):
        self.write("reads.rs", "every_read! { a new form }\n")
        with self.assertRaisesRegex(ValueError, "found no read in the table"):
            guard.without_tests(self.root)

    def test_nothing_that_a_read_says_about_itself_has_a_default(self):
        self.assertEqual(guard.with_defaults(self.root), [])
        places = (*guard.SHARED, KNOWLEDGE / "reads/declaration.rs")
        for old, new, said in [
            ("const RECIPE: Recipe;", "const RECIPE: Recipe = Recipe::PLAIN;", "DatasetRead::RECIPE has a default"),
            ("Vec<Answers>;", "Vec<Answers> { vec![] }", "DatasetRead::recordings has a default"),
            ("+ 'static;", "+ 'static = Whole;", "PagedRead::Stream has a default"),
            ("Clone, Copy", "Clone, Copy, Default", "a type has a default"),
        ]:
            for place in places:
                with self.subTest(said, place=place):
                    self.put(place, DECLARATION.replace(old, new))
                    self.assertEqual([line.split(": ")[1] for line in guard.with_defaults(self.root)], [said])
                    self.put(place, DECLARATION)


if __name__ == "__main__":
    unittest.main()
