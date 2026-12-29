"""A stored sentence keeps the type of what it says."""
from pathlib import Path
import tempfile
import unittest

from boundary_rust import RustSources
from boundary_sentences import FORMATS, verify_stored_sentences


class StoredSentenceTests(unittest.TestCase):
    def setUp(self):
        tree = tempfile.TemporaryDirectory()
        self.addCleanup(tree.cleanup)
        self.root = Path(tree.name).resolve()
        self.write(FORMATS, "pub fn count(n: f64) -> String { todo!() }\npub fn list(items: &[String]) -> String { todo!() }\n"
                            "pub fn bytes(n: u64) -> String { todo!() }\npub fn predicate(text: &str) -> String { todo!() }\n"
                            "pub fn plan_rows(n: f64) -> MessageValue { todo!() }\n")

    def write(self, relative, source):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
        return path

    def verify(self, source, relative="crates/example/src/words.rs"):
        path = self.write(relative, source)
        try:
            verify_stored_sentences(self.root, RustSources(self.root))
        finally:
            path.unlink()

    def test_a_formatted_text_is_refused_in_the_argument_and_in_its_variable(self):
        for source, said in (
            ('fn say() { message!("a.nodes", n = 2, members = format::list(&names)) }', "{members} stores the text of format::list"),
            ('fn say() { message!("a.rows", count = culprit_model::format::count(\n    rows as f64\n)) }', "{count} .* format::count"),
            ('fn say() {\n    let count = crate::format::count(1.0);\n    message!("a.rows", n = 1, count = count)\n}', "words.rs:3: {count}"),
            ('fn say() { message!("a.b", inner = message!("a.rows", count = format::count(1.0))) }', "{count}"),
            ('fn say() { let count = format::count(1.0); fn helper() -> usize { 1 } message!("a.rows", count = count) }', "{count}"),
            ('fn say() { let size = { let n = 8; format::bytes(n) }; message!("a.size", size = size) }', "{size} .* format::bytes"),
            ('fn say() { let (label, mut count) = ("rows", format::count(1.0)); message!("a.rows", count = count) }', "{count}"),
            ('fn say(xs: &[u8]) { let size = format::bytes(1); xs.iter().for_each(|_| { message!("a.size", size = size); }); }', "{size}"),
        ):
            with self.subTest(source=source), self.assertRaisesRegex(RuntimeError, said):
                self.verify(source)

    def test_inner_functions_and_closed_blocks_do_not_leak_their_bindings(self):
        self.verify('''
            fn say(count: MessageValue) {
                fn helper() -> String { let count = format::count(1.0); count }
                let _ = || { let count = format::count(2.0); count };
                message!("a.rows", count = count);
            }
            fn outer() {
                let count = format::count(1.0);
                fn inner(count: MessageValue) { message!("a.rows", count = count); }
            }
        ''')

    def test_a_typed_value_a_condition_and_a_rendered_sentence_are_fine(self):
        self.verify('''
            fn say() {
                // message!("a.rows", count = format::count(1.0))
                let count = MessageValue::Count(1.0);
                message!("a.rows", count = count, rows = format::plan_rows(1.0), names = MessageValue::names(&names));
                message!("a.condition", condition = format::predicate(text));
                t!("a.rows", count = format::count(1.0));
            }
            fn other() { let count = format::count(1.0); println!("{count}"); }
            fn next() { message!("a.rows", count = count) }
        ''')

    def test_tests_may_say_what_they_like(self):
        said = 'fn say() { message!("a.rows", count = format::count(1.0)) }'
        self.verify("#[cfg(test)]\nmod tests { " + said + " }")
        self.verify(said, "crates/example/src/words/tests.rs")

    def test_a_format_module_without_texts_is_an_error(self):
        self.write(FORMATS, "pub fn count(n: f64) -> MessageValue { todo!() }")
        with self.assertRaisesRegex(RuntimeError, "no function"):
            self.verify("")


if __name__ == "__main__":
    unittest.main()
