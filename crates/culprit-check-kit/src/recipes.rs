//! Keep the recipe behind each text of a finding, so sharing can hide a value and keep the fixed words around it.

use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{Finding, FindingMessages};
use culprit_model::i18n::{Message, Recording};
use culprit_model::redact::identity_kind_for_key;
use culprit_model::sql::redact_key_for_grammar;
use culprit_model::without_secrets;

/// Arguments that name something: an object, a query, a plan, a setting, a source, the product or a word of the engine.
/// A shared copy shows them, like the logins, hosts and sessions of [`identity_kind_for_key`]. Any other text argument
/// is withheld, because it can hold a value from a query.
pub const NAMES: &[&str] = &[
    "brin",
    "by",
    "child",
    "code",
    "column",
    "column_type",
    "columns",
    "command",
    "data_type",
    "declaration",
    "declarations",
    "destination",
    "engine",
    "error",
    "event",
    "fast",
    "first",
    "fk_columns",
    "foreign_key",
    "format",
    "from",
    "include",
    "index",
    "indexes",
    "inner",
    "keeper",
    "keeper_keys",
    "key",
    "keys",
    "label",
    "last",
    "lead",
    "log",
    "name",
    "names",
    "native",
    "new",
    "object",
    "old",
    "op",
    "option",
    "outer",
    "param",
    "parent",
    "parent_column",
    "parent_table",
    "parent_type",
    "plan",
    "product",
    "query",
    "reason",
    "rule",
    "server",
    "setting",
    "slow",
    "source",
    "subject",
    "table",
    "tables",
    "target",
    "to",
    "value",
    "view",
    "wait",
    "wider",
    "wider_keys",
];

/// Names whose brackets are no index on an expression: a source adds its node, and an application its version. The
/// lengths in a declaration of parameters are what its sentence is about, and the values that a type lists are schema.
const WHOLE: &[&str] =
    &["by", "column_type", "data_type", "declaration", "declarations", "native", "parent_type", "source"];

/// The argument as a shared copy shows it, or nothing when its role can hold a value from a query.
pub fn shown_argument(role: &str, value: &str, grammar: &GrammarProfile) -> Option<String> {
    if NAMES.contains(&role) && !WHOLE.contains(&role) {
        return Some(shown_name(value, grammar));
    }
    (WHOLE.contains(&role) || identity_kind_for_key(role).is_some()).then(|| without_secrets(value).into_owned())
}

/// The name of something as a shared copy shows it. An index can be on an expression, which can hold a literal.
pub fn shown_name(name: &str, grammar: &GrammarProfile) -> String {
    redact_key_for_grammar(&without_secrets(name), grammar)
}

/// `recorded` is the same finding, worded during `recording`. A text without a recipe has none here, and sharing
/// withholds it. A recipe the finding already has stays.
pub fn keep_recipes(finding: &mut Finding, recorded: &Finding, recording: &Recording) {
    let recipe = |recorded: &str, text: &str| recording.message(recorded, text);
    let messages = &mut finding.facts.messages;
    messages.title = messages.title.take().or_else(|| recipe(&recorded.title, &finding.title));
    messages.summary = messages.summary.take().or_else(|| recipe(&recorded.summary, &finding.summary));
    for (text, recorded) in finding.verify.iter().zip(&recorded.verify).skip(messages.verify.len()) {
        messages.verify.push(recipe(recorded, text).unwrap_or_else(|| Message::from(text.as_str())));
    }
    messages.keep(recipe(&recorded.impact.label, &finding.impact.label));
    for (text, recorded) in finding.caveats.iter().zip(&recorded.caveats) {
        messages.keep(recipe(recorded, text));
    }
    for (query, recorded) in finding.queries.iter().zip(&recorded.queries) {
        messages.keep(recorded.note.as_deref().zip(query.note.as_deref()).and_then(|(r, t)| recipe(r, t)));
    }
    for (index, (metric, recorded)) in (0..).zip(finding.metrics.iter().zip(&recorded.metrics)) {
        messages.keep(recipe(&recorded.label, &metric.label));
        if let (Some(text), Some(recorded)) = (&metric.text, &recorded.text)
            && let Some(value) = recording.value(recorded, text)
        {
            messages.metric_texts.entry(index).or_insert(value);
        }
    }
    if let (Some(fix), Some(recorded)) = (&finding.fix, &recorded.fix) {
        messages.fix_summary = messages.fix_summary.take().or_else(|| recipe(&recorded.summary, &fix.summary));
        messages.keep(recorded.cost.as_deref().zip(fix.cost.as_deref()).and_then(|(r, t)| recipe(r, t)));
    }
}

/// Drop the recipe of a text that a later rule replaced. Nothing shows it any more, so a report needn't hold it.
pub fn drop_unused_recipes<Facts>(finding: &mut Finding<Facts>, messages: impl Fn(&mut Facts) -> &mut FindingMessages) {
    let mut other = std::mem::take(&mut messages(&mut finding.facts).other);
    let labels = finding.metrics.iter().map(|metric| &metric.label).chain([&finding.impact.label]);
    let notes = finding.queries.iter().filter_map(|query| query.note.as_ref()).chain(&finding.caveats);
    let cost = finding.fix.as_ref().and_then(|fix| fix.cost.as_ref());
    let shown: Vec<&String> = labels.chain(notes).chain(cost).collect();
    other.retain(|recipe| shown.iter().any(|text| recipe.matches_rendering(text)));
    messages(&mut finding.facts).other = other;
}

#[cfg(test)]
mod tests {
    use culprit_model::finding::QueryRef;
    use culprit_model::i18n::{MessageValue, record};
    use culprit_model::{Fix, Metric, format, message, t};

    use super::*;
    use crate::test_support::{profile::PROFILE, unworded_finding};

    fn pair(name: &str) -> String {
        t!("common.list.pair", first = name, last = format::percent(0.42))
    }

    fn expected(name: &str) -> Message {
        message!("common.list.pair", first = name, last = MessageValue::Percent(0.42))
    }

    fn worded(caveat: &str) -> Finding {
        let mut finding = unworded_finding();
        finding.title = pair("title");
        finding.summary = pair("summary");
        finding.impact.label = pair("impact");
        finding.verify = vec!["Typed by hand.".into(), pair("verify")];
        finding.caveats = vec![pair("caveat"), caveat.into()];
        finding.queries = vec![QueryRef { id: "private".into(), plan_node: None, note: Some(pair("note")) }];
        finding.metrics = vec![Metric::text(pair("label"), format::bytes(2048.0))];
        finding.fix = Some(Fix { summary: pair("fix"), sql: None, cost: Some(pair("cost")) });
        finding
    }

    #[test]
    fn a_type_is_shown_whole_and_an_index_on_an_expression_without_its_value() {
        let shown = |role, value| shown_argument(role, value, PROFILE.grammar());
        for role in ["column_type", "data_type", "native", "parent_type"] {
            for data_type in ["varchar(36)", "enum('new','paid')"] {
                assert_eq!(shown(role, data_type).as_deref(), Some(data_type), "{role}");
            }
        }
        assert!(!shown("index", "ix ((status = 'paid'))").unwrap().contains("paid"));
        assert_eq!(shown("nobody_sorted_this", "paid"), None);
    }

    #[test]
    fn every_text_from_the_catalog_keeps_its_recipe_and_no_other_text_gets_one() {
        let mut finding = worded("orders-literal-873156");
        let (recorded, recording) = record(|| worded("orders-literal-873156"));
        keep_recipes(&mut finding, &recorded, &recording);
        let messages = &finding.facts.messages;
        assert_eq!(messages.title, Some(expected("title")));
        assert_eq!(messages.summary, Some(expected("summary")));
        assert_eq!(messages.fix_summary, Some(expected("fix")));
        assert_eq!(messages.verify, ["Typed by hand.".into(), expected("verify")]);
        assert_eq!(messages.metric_texts.get(&0), Some(&MessageValue::Bytes(2048.0)));
        assert_eq!(messages.other, ["impact", "caveat", "note", "label", "cost"].map(expected));
    }

    #[test]
    fn a_replaced_text_takes_its_recipe_with_it() {
        let mut finding = worded("typed");
        let (recorded, recording) = record(|| worded("typed"));
        keep_recipes(&mut finding, &recorded, &recording);
        finding.impact.label = "Said by a later rule.".into();
        drop_unused_recipes(&mut finding, |facts| &mut facts.messages);
        assert_eq!(finding.facts.messages.other, ["caveat", "note", "label", "cost"].map(expected));
    }

    #[test]
    fn a_recipe_the_check_recorded_itself_stays() {
        let mut finding = worded("");
        let own = message!("common.list.pair", first = MessageValue::EngineError("title".into()), last = "42%");
        finding.facts.messages.title = Some(own.clone());
        let (recorded, recording) = record(|| worded(""));
        keep_recipes(&mut finding, &recorded, &recording);
        assert_eq!(finding.facts.messages.title, Some(own));
    }
}
