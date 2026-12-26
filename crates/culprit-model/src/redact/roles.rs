//! Which words of a sentence a shared copy shows. One list decides for findings, sections, notes and reasons.

use crate::dialect::GrammarProfile;
use crate::i18n::{LocalizedText, Message, MessageValue};
use crate::redact::{names_something, redact_recorded_value};
use crate::sql::{is_session_statement, redact_expression_for_grammar, redact_key_for_grammar, redact_sql_for_grammar};
use crate::{REDACTED_PLACEHOLDER, without_secrets};

/// Arguments that name something: an object, a query, a plan, a setting, a source, the product or a word of the engine.
/// A shared copy shows them, like the logins, hosts and sessions of [`names_something`]. Any other text argument
/// is withheld, because it can hold a value from a query.
///
/// `error`, `reason` and `value` are no names: the next check could put an engine's message there. What a check may say
/// under them is a number, a sentence of ours or a [`MessageValue::Word`].
pub const NAMES: &[&str] = &[
    "ability",
    "add",
    "at_once",
    "brin",
    "by",
    "capability",
    "categories",
    "checks",
    "child",
    "child_type",
    "children",
    "class",
    "cluster",
    "code",
    "column",
    "column_type",
    "columns",
    "command",
    "configuration",
    "connection",
    "data_type",
    "destination",
    "disk",
    "engine",
    "equality",
    "event",
    "fast",
    "field",
    "filegroup",
    "first",
    "fk_columns",
    "foreign_key",
    "format",
    "from",
    "function",
    "group",
    "handle",
    "head",
    "held",
    "id",
    "ids",
    "include",
    "index",
    "index_keys",
    "indexes",
    "inner",
    "input",
    "input_column",
    "instance",
    "keeper",
    "keeper_keys",
    "key",
    "keys",
    "kind",
    "label",
    "lacking",
    "large",
    "last",
    "lead",
    "leaf",
    "library",
    "lock",
    "log",
    "missing",
    "mode",
    "name",
    "names",
    "native",
    "native_type",
    "new",
    "object",
    "objects",
    "old",
    "op",
    "operator",
    "option",
    "other",
    "outer",
    "owners",
    "param",
    "parameter",
    "parent",
    "parent_column",
    "parent_table",
    "parent_type",
    "parents",
    "part",
    "permission",
    "plan",
    "platform",
    "product",
    "query",
    "range",
    "region",
    "rule",
    "second",
    "seeks",
    "server",
    "service",
    "setting",
    "sku",
    "slow",
    "source",
    "stage",
    "starts_with",
    "state",
    "status",
    "subject",
    "table",
    "tables",
    "target",
    "thread",
    "to",
    "used",
    "version",
    "view",
    "wait",
    "wanted",
    "wider",
    "wider_keys",
    "zone",
];

/// Names whose brackets are no index on an expression: a source adds its node, and an application its version. The values
/// that a type lists are schema, and what switches a setting on is a constant of ours.
const WHOLE: &[&str] = &[
    "at_once",
    "by",
    "child_type",
    "column_type",
    "configuration",
    "data_type",
    "id",
    "native",
    "native_type",
    "parent_type",
    "source",
];

/// Names of a query. A text whose recipe is lost can be the whole statement instead, such as `SET app.tenant = 7`.
const QUERIES: &[&str] = &["handle", "label", "query"];

/// The words of a statement that starts or ends work. Together they hold no value.
const CONTROL: &[&str] =
    &["all", "begin", "commit", "discard", "end", "reset", "rollback", "start", "tran", "transaction", "work"];

/// Arguments that hold SQL statements. A shared copy shows them without their values, and hides one that starts with a
/// word the engine's grammar doesn't know.
const STATEMENTS: &[&str] = &["definition", "definitions", "sample", "sql", "statement"];

/// Arguments that hold a part of a statement, such as a condition.
const FRAGMENTS: &[&str] = &["condition", "definition_a", "definition_b", "expression", "filter", "hint", "predicate"];

/// The parameters that a statement declares. They're shown whole when they are nothing but names and types.
const PARAMETERS: &[&str] = &["declaration", "declarations", "parameters"];

/// Whether a shared copy shows arguments with this role.
pub fn shows_argument(role: &str) -> bool {
    [NAMES, STATEMENTS, FRAGMENTS, PARAMETERS].iter().any(|roles| roles.contains(&role)) || names_something(role)
}

/// The argument as a shared copy shows it, or nothing when its role can hold a value from a query.
pub fn shown_argument(role: &str, value: &str, grammar: &GrammarProfile) -> Option<String> {
    if STATEMENTS.contains(&role) || (QUERIES.contains(&role) && !only_names(value, grammar)) {
        let control = value.split_whitespace().all(|word| CONTROL.iter().any(|known| known.eq_ignore_ascii_case(word)));
        return Some(match control {
            true => value.to_owned(),
            false => redact_sql_for_grammar(&without_secrets(value), grammar),
        });
    }
    if FRAGMENTS.contains(&role) {
        return Some(redact_expression_for_grammar(&without_secrets(value), grammar));
    }
    if PARAMETERS.contains(&role) {
        // A sentence that lists several puts each between backticks.
        return grammar.shown_parameters(value.trim_matches('`')).map(|_| value.to_owned());
    }
    if NAMES.contains(&role) && !WHOLE.contains(&role) {
        return Some(shown_name(value, grammar));
    }
    (WHOLE.contains(&role) || names_something(role)).then(|| without_secrets(value).into_owned())
}

/// Whether the name of a query is nothing but words and names. A mark, a number or a first word that SQL can have makes
/// it a statement, so that a value never passes for a name.
fn only_names(text: &str, grammar: &GrammarProfile) -> bool {
    if text.contains(['=', ';', '\'', '"']) || text.contains("--") || text.contains("/*") {
        return false;
    }
    let mut words = text.split_whitespace();
    let (Some(first), Some(_)) = (words.next(), words.next()) else {
        // The ID of a query can be a number.
        return true;
    };
    let is_first = |lead: &str| lead.eq_ignore_ascii_case(first);
    let mut parts = text.split(|c: char| !c.is_alphanumeric() && c != '_');
    !text.contains(char::is_control)
        && !parts.any(|part| part.starts_with(char::is_numeric))
        && !is_session_statement(text)
        && !grammar.redact_template_leads.iter().any(|lead| is_first(lead))
        && !grammar.redact_known_non_template_leads.iter().any(|lead| lead.first().is_some_and(|lead| is_first(lead)))
}

/// The name of something as a shared copy shows it. An index can be on an expression, which can hold a literal.
pub fn shown_name(name: &str, grammar: &GrammarProfile) -> String {
    redact_key_for_grammar(&without_secrets(name), grammar)
}

impl Message {
    /// This sentence as a shared copy shows it. The fixed words, the measurements and the names stay, and an engine's
    /// message inside it is hidden. A key nobody registered, a missing argument or one too many gives nothing.
    pub fn shared(&self, grammar: &GrammarProfile) -> Option<Self> {
        self.shared_naming(grammar, &|_| None)
    }

    /// As [`Self::shared`]. `known_error` gives the code and name of an error that the engine documents, which stand in
    /// place of its message.
    pub fn shared_naming(
        &self,
        grammar: &GrammarProfile,
        known_error: &dyn Fn(&str) -> Option<String>,
    ) -> Option<Self> {
        if !self.is_our_sentence() {
            return None;
        }
        let mut shown = self.clone();
        let mut argument = |role: &str, value: &str| {
            shown_argument(role, value, grammar).unwrap_or_else(|| REDACTED_PLACEHOLDER.into())
        };
        super::redact_message_and_errors_with(&mut shown, &mut argument, known_error);
        Some(shown)
    }
}

impl MessageValue {
    /// As [`Message::shared`], for a text that can be one measurement on its own. Plain text gives nothing.
    pub fn shared(&self, grammar: &GrammarProfile) -> Option<Self> {
        self.shared_naming(grammar, &|_| None)
    }

    /// As [`Message::shared_naming`].
    pub fn shared_naming(
        &self,
        grammar: &GrammarProfile,
        known_error: &dyn Fn(&str) -> Option<String>,
    ) -> Option<Self> {
        match self {
            Self::Message(message) => message.shared_naming(grammar, known_error).map(Self::from),
            Self::Text(_) | Self::EngineError(_) => None,
            measured => {
                let mut shown = measured.clone();
                redact_recorded_value(&mut shown, &|_| REDACTED_PLACEHOLDER.into());
                Some(shown)
            }
        }
    }
}

impl LocalizedText {
    /// Make this the text of a shared copy, and say whether a reader still gets a sentence. It is written again from its
    /// recipe: a saved file can come from somewhere else, and the text in it could say anything.
    pub fn share(&mut self, grammar: &GrammarProfile) -> bool {
        let shown = self.source().and_then(|recipe| recipe.shared(grammar));
        let ours = shown.is_some();
        match shown {
            Some(recipe) => self.set(recipe),
            None if self.text().is_empty() => self.clear(),
            None => *self = Self::engine("…"),
        }
        ours
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advice_sql::tests::{TEST_GRAMMAR, test_grammar};
    use crate::i18n::MessageValue;
    use crate::message;
    use serde_json::json;

    fn shared(text: &str, source: Option<Message>) -> (LocalizedText, bool) {
        let mut saved: LocalizedText = serde_json::from_value(match source {
            Some(source) => json!({"text": text, "source": source}),
            None => json!({"text": text}),
        })
        .unwrap();
        let ours = saved.share(&TEST_GRAMMAR);
        (saved, ours)
    }

    #[test]
    fn the_words_come_from_the_recipe_and_never_from_the_text_beside_it() {
        let recipe = message!("evidence.named_source_partial", name = "waits");
        let (saved, ours) = shared("alice@example.com owes 4,217", Some(recipe.clone()));
        assert!(ours);
        assert_eq!(saved, LocalizedText::new(recipe.clone()));

        let mut unknown = serde_json::to_value(&recipe).unwrap();
        unknown["key"] = "evidence.nobody_wrote_this".into();
        let mut incomplete = recipe.clone();
        incomplete.as_catalog_mut().unwrap().1.clear();
        let mut longer = recipe;
        longer.as_catalog_mut().unwrap().1.insert("owner".into(), MessageValue::Text("alice".into()));
        for source in [None, Some(serde_json::from_value(unknown).unwrap()), Some(incomplete), Some(longer)] {
            let (saved, ours) = shared("alice@example.com owes 4,217", source.clone());
            assert!(!ours, "{source:?}");
            assert_eq!(saved, LocalizedText::engine("…"), "{source:?}");
        }
    }

    #[test]
    fn an_engines_message_is_hidden_inside_a_sentence_that_stays() {
        let refused = MessageValue::EngineError("duplicate key (alice@example.com)".into());
        let sentence = message!("evidence.schema_incomplete", reason = refused);
        let shown = sentence.shared(&TEST_GRAMMAR).unwrap().render();
        assert_eq!(shown, message!("evidence.schema_incomplete", reason = REDACTED_PLACEHOLDER).render());

        let quoted = Message::Text { text: "duplicate key (alice@example.com)".into() };
        let sentence = message!("evidence.schema_incomplete", reason = quoted);
        assert_eq!(sentence.shared(&TEST_GRAMMAR).unwrap().render(), shown);
    }

    /// What a shared copy shows of a reason.
    fn shown_reason(reason: MessageValue) -> String {
        let mut sentence = message!("evidence.schema_incomplete", reason = reason).shared(&TEST_GRAMMAR).unwrap();
        sentence.as_catalog_mut().unwrap().1.remove("reason").unwrap().render_text()
    }

    /// Under these names a check can say a fixed word or a sentence of ours, but no text that somebody else wrote.
    #[test]
    fn a_plain_text_is_no_error_reason_or_value_that_a_shared_copy_shows() {
        assert_eq!(shown_reason(MessageValue::word("LOG_BACKUP")), "LOG_BACKUP");
        let sentence = shown_reason(message!("evidence.source_outcome_missing").into());
        assert_eq!(sentence, crate::t!("evidence.source_outcome_missing"));
        assert_eq!(shown_reason("duplicate key (alice)".into()), REDACTED_PLACEHOLDER);
        for role in ["error", "reason", "value"] {
            assert!(!shows_argument(role), "{role}");
        }
    }

    #[test]
    fn an_engines_word_is_shown_when_the_closed_list_has_it() {
        const KNOWN: &[&str] = &["LOG_BACKUP"];
        assert_eq!(shown_reason(MessageValue::one_of("LOG_BACKUP", KNOWN)), "LOG_BACKUP");
        assert_eq!(shown_reason(MessageValue::one_of("duplicate key (alice)", KNOWN)), REDACTED_PLACEHOLDER);
    }

    #[test]
    fn a_servers_state_is_shown_in_letters_only() {
        for state in ["LOG_BACKUP", "NOT SYNCHRONIZING", "idle in transaction (aborted)", "confirmación asincrónica"]
        {
            assert_eq!(shown_reason(MessageValue::state_word(state)), state);
        }
        let long = "a".repeat(65);
        for text in ["", "Duplicate entry 'alice'", "order 4711", "alice@example.com", "password=abc", "a, b", &long] {
            assert_eq!(shown_reason(MessageValue::state_word(text)), REDACTED_PLACEHOLDER, "{text}");
        }
    }

    #[test]
    fn an_argument_nobody_sorted_is_hidden() {
        assert_eq!(shown_argument("a_role_nobody_sorted", "alice", &TEST_GRAMMAR), None);
        assert_eq!(shown_argument("error", "duplicate key (alice)", &TEST_GRAMMAR), None);
        // `handle` names a query. The handle of a plan in SQL Server's cache is something else.
        assert_eq!(shown_argument("plan_handle", "0x0600", &TEST_GRAMMAR), None);
        assert_eq!(shown_argument("table", "orders", &TEST_GRAMMAR).as_deref(), Some("orders"));
        // An index can be on an expression.
        assert_eq!(shown_argument("table", "f(a, 'x')", &TEST_GRAMMAR).as_deref(), Some("f(a, '?')"));
        assert_eq!(shown_argument("by", "api (v2)", &TEST_GRAMMAR).as_deref(), Some("api (v2)"));
        let mut grammar = test_grammar();
        grammar.redact_template_leads = &["SELECT"];
        let statement = ("SELECT total FROM orders WHERE id = 7", "SELECT total FROM orders WHERE id = ?");
        let cut = "SELECT 1 FROM t WHERE name = 'ali…";
        for role in STATEMENTS {
            assert_eq!(shown_argument(role, statement.0, &grammar).as_deref(), Some(statement.1));
            assert_eq!(shown_argument(role, "name = alice", &grammar).as_deref(), Some("…"));
            assert!(!shown_argument(role, cut, &grammar).unwrap().contains("ali"));
        }
        for role in FRAGMENTS {
            for (sql, shown) in [statement, ("name = 'alice'", "name = '?'")] {
                assert_eq!(shown_argument(role, sql, &grammar).as_deref(), Some(shown));
            }
            // A long text is cut, sometimes inside a literal.
            assert!(!shown_argument(role, "name = 'ali…", &grammar).unwrap().contains("ali"));
        }
    }

    #[test]
    fn the_name_of_a_query_is_shown_and_a_statement_in_its_place_loses_its_values() {
        let mut grammar = test_grammar();
        grammar.redact_template_leads = &["SELECT"];
        grammar.redact_known_non_template_leads = &[&["SET"], &["VACUUM"]];
        let names = ["Order Details", "`Order Details`", "[Order Details]", "dbo.usp_2024_total", "-4503599627370496"];
        let control = ["COMMIT", "END", "DISCARD ALL", "begin transaction"];
        for role in QUERIES {
            let shown = |text| shown_argument(role, text, &grammar).unwrap();
            for name in names.into_iter().chain(control) {
                assert_eq!(shown(name), name, "{role}");
            }
            for statement in [
                "-- x SET app.tenant = 4217",
                "/* 4217 */ SET app.tenant",
                "SET app.tenant = 4217 -- alice",
                "SET app.tenant TO alice",
                "SAVEPOINT alice",
                "SELECT 4217",
                "VACUUM alice",
                "Order 4217",
                "Order; alice",
                "Order \"alice\"",
                "Order\nalice",
            ] {
                let text = shown(statement);
                assert!(!text.contains("4217") && !text.contains("alice"), "{role}: {statement} gave {text}");
            }
        }
        for statement in control {
            assert_eq!(shown_argument("statement", statement, &grammar).as_deref(), Some(statement));
        }
    }

    #[test]
    fn a_measurement_on_its_own_is_shown_and_a_plain_text_is_not() {
        assert_eq!(MessageValue::Percent(0.42).shared(&TEST_GRAMMAR), Some(MessageValue::Percent(0.42)));
        for text in [MessageValue::Text("42%".into()), MessageValue::EngineError("42%".into())] {
            assert_eq!(text.shared(&TEST_GRAMMAR), None);
        }
    }

    struct OnlyId;

    impl crate::dialect::OwnSyntax for OnlyId {
        fn declares_parameters(&self, text: &str) -> bool {
            text == "@id int"
        }

        fn procedure_call<'a>(
            &self,
            _tokens: &mut dyn Iterator<Item = crate::dialect::SyntaxToken<'a>>,
            _first_in_batch: bool,
        ) -> Option<crate::dialect::ReadSyntax> {
            None
        }

        fn clause<'a>(
            &self,
            _tokens: &mut dyn Iterator<Item = crate::dialect::SyntaxToken<'a>>,
        ) -> Option<crate::dialect::ReadSyntax> {
            None
        }
    }

    #[test]
    fn declared_parameters_are_shown_whole_or_not_at_all() {
        let mut grammar = test_grammar();
        grammar.own_syntax = Some(&OnlyId);
        for role in PARAMETERS {
            for declared in ["@id int", "`@id int`"] {
                assert_eq!(shown_argument(role, declared, &TEST_GRAMMAR), None, "this engine declares none");
                assert_eq!(shown_argument(role, declared, &grammar).as_deref(), Some(declared));
            }
            for other in ["@id int = 7", "alice", "`alice`"] {
                assert_eq!(shown_argument(role, other, &grammar), None, "{role}: {other}");
            }
        }
    }

    #[test]
    fn a_type_is_shown_whole_and_an_index_on_an_expression_without_its_value() {
        let shown = |role, value| shown_argument(role, value, &TEST_GRAMMAR);
        for role in ["child_type", "column_type", "data_type", "id", "native", "native_type", "parent_type"] {
            for data_type in ["varchar(36)", "enum('new','paid')"] {
                assert_eq!(shown(role, data_type).as_deref(), Some(data_type), "{role}");
            }
        }
        assert!(!shown("index", "ix ((status = 'paid'))").unwrap().contains("paid"));
        assert_eq!(shown("nobody_sorted_this", "paid"), None);
    }

    /// Every sentence of the catalog, with a value in each argument that nobody calls a name.
    #[test]
    fn no_sentence_shows_a_value_in_an_argument_that_is_not_a_name() {
        const VALUE: &str = "CANARY_VALUE_4217";
        let keyword = |branch: &String| serde_json::from_value(json!({"kind": "keyword", "value": branch})).unwrap();
        let english = crate::i18n::english();
        let mut seen = 0;
        for key in english.keys() {
            let template = english.message(key).unwrap();
            let branches = crate::i18n::select_only_branches(template).unwrap();
            let kinds = crate::i18n::argument_kinds(template).unwrap();
            let arguments = kinds.iter().map(|(role, kind)| {
                let value = match *kind {
                    // A role that a sentence also prints takes any text.
                    "select" if branches.contains_key(role) => keyword(branches[role].first().unwrap()),
                    "plural" => MessageValue::Number(2.0),
                    _ if shows_argument(role) => MessageValue::Text("orders".into()),
                    _ => MessageValue::Text(VALUE.into()),
                };
                (role.clone(), value)
            });
            let sentence = Message::Catalog { key: key.to_owned(), arguments: arguments.collect() };
            let shown = sentence.shared(&TEST_GRAMMAR).unwrap_or_else(|| panic!("{key} is one of our sentences"));
            assert!(!serde_json::to_string(&shown).unwrap().contains(VALUE), "{key}");
            assert!(!shown.render().contains(VALUE), "{key}");
            seen += usize::from(sentence.render().contains(VALUE));
        }
        assert!(seen > 100, "only {seen} sentences had an argument to hide");
    }
}
