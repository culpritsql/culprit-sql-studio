//! What a shared copy keeps of a finding's text.
//!
//! A check words its finding through the catalog, so each text has a recipe: fixed words and typed arguments. The words,
//! the names and the measurements stay. A text argument that can hold a value from a query is withheld, and so is one
//! whose role nobody sorted. Text whose recipe is missing or doesn't say what the text says is withheld whole.

use culprit_model::Profile;
use culprit_model::finding::{Finding, FindingMessages};
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::redact::{redact_engine_error, redact_recorded_value, redact_text_with, shown_argument, shown_name};

use std::collections::BTreeMap;

/// What stands in for a value and for a whole text.
const WITHHELD: &str = "…";

pub(super) fn withhold_values<F>(
    finding: &mut Finding<F>,
    messages: FindingMessages,
    owner: &Profile,
    known_error: &dyn Fn(&str) -> Option<String>,
) -> FindingMessages {
    let FindingMessages { title, summary, fix_summary, verify, mut metric_texts, other } = messages;
    let recipes = other.into_iter().map(|recipe| (recipe.render(), recipe)).collect();
    let mut mask = TextMask { owner, known_error, recipes, kept: BTreeMap::new() };
    let mut shared = FindingMessages {
        title: mask.text(&mut finding.title, title),
        summary: mask.text(&mut finding.summary, summary),
        ..Default::default()
    };
    let mut verify = verify.into_iter();
    for text in &mut finding.verify {
        let left = mask.text(text, verify.next());
        shared.verify.push(left.unwrap_or_else(|| Message::from(text.as_str())));
    }
    if let Some(fix) = &mut finding.fix {
        shared.fix_summary = mask.text(&mut fix.summary, fix_summary);
        mask.other(fix.cost.as_mut());
    }
    mask.other(Some(&mut finding.impact.label));
    for (index, metric) in (0..).zip(&mut finding.metrics) {
        mask.other(Some(&mut metric.label));
        if let Some(text) = &mut metric.text
            && let Some(left) = mask.value(text, metric_texts.remove(&index))
        {
            shared.metric_texts.insert(index, left);
        }
    }
    for note in finding.queries.iter_mut().filter_map(|query| query.note.as_mut()).chain(&mut finding.caveats) {
        mask.other(Some(note));
    }
    shared.other = mask.kept.into_values().collect();
    shared
}

struct TextMask<'a> {
    owner: &'a Profile,
    /// The public label of an engine's error, by the rule that the scan's own error fields follow.
    known_error: &'a dyn Fn(&str) -> Option<String>,
    /// Recipes without a field of their own, by what they say in the reader's language.
    recipes: Vec<(String, Message)>,
    /// What is left of each of them, by its place, so a shared copy lists them in the order of the original.
    kept: BTreeMap<usize, Message>,
}

impl TextMask<'_> {
    /// Mask one text and return the recipe of what is left of it.
    fn text(&self, text: &mut String, recipe: Option<Message>) -> Option<Message> {
        let found = || self.find(text).map(|at| self.recipes[at].1.clone());
        let recipe = recipe.filter(|recipe| recipe.matches_rendering(text)).or_else(found);
        redact_text_with(text, recipe, &mut |role, value| self.argument(role, value), self.known_error)
    }

    /// As [`Self::text`], for the text of a metric, which can be one measurement, or one name when its check says so.
    fn value(&self, text: &mut String, recipe: Option<MessageValue>) -> Option<MessageValue> {
        match recipe {
            Some(MessageValue::Text(name)) if name == *text => {
                *text = shown_name(text, self.owner.grammar());
                Some(MessageValue::Text(text.clone()))
            }
            Some(MessageValue::Message(recipe)) => self.text(text, Some(*recipe)).map(MessageValue::from),
            Some(MessageValue::EngineError(mut error)) => {
                redact_engine_error(&mut error, self.known_error);
                text.clone_from(&error);
                Some(MessageValue::EngineError(error))
            }
            Some(mut measured) if measured.matches_rendering(text) => {
                redact_recorded_value(&mut measured, &|_| WITHHELD.into());
                *text = measured.render_text();
                Some(measured)
            }
            _ => self.text(text, None).map(MessageValue::from),
        }
    }

    fn other(&mut self, text: Option<&mut String>) {
        let Some(text) = text else { return };
        let at = self.find(text);
        if let Some((at, left)) = at.zip(self.text(text, None)) {
            self.kept.insert(at, left);
        }
    }

    /// A report keeps the language it was written in, so a miss in the reader's language looks at the others.
    fn find(&self, text: &str) -> Option<usize> {
        let same = (0..self.recipes.len()).filter(|&at| self.recipes[at].0 == text);
        same.chain(0..self.recipes.len()).find(|&at| self.recipes[at].1.matches_rendering(text))
    }

    fn argument(&self, role: &str, value: &str) -> String {
        shown_argument(role, value, self.owner.grammar()).unwrap_or_else(|| WITHHELD.into())
    }
}

#[cfg(test)]
mod tests {
    use culprit_check_kit::test_support::{profile::engine, unworded_finding};
    use culprit_model::finding::QueryRef;
    use culprit_model::i18n::MessageValue::Digits;
    use culprit_model::{Fix, Metric, Unit, format, message};

    use super::*;

    /// What a shared copy of this finding says, and the recipes it keeps.
    fn shared(finding: &mut Finding, recorded: FindingMessages) -> FindingMessages {
        withhold_values(finding, recorded, engine().spec(), &|error| {
            error.starts_with("1205 ").then(|| "1205 lock wait timeout".to_owned())
        })
    }

    fn summary(message: Message) -> String {
        let mut finding = unworded_finding();
        finding.summary = message.render();
        let left = shared(&mut finding, FindingMessages { summary: Some(message), ..Default::default() });
        assert_eq!(left.summary.map(|left| left.render()).as_deref(), Some(finding.summary.as_str()));
        finding.summary
    }

    #[test]
    fn a_name_stays_and_a_value_from_a_query_is_hidden() {
        for (table, shown) in [
            ("app.orders", "app.orders"),
            ("app.orders, ix_total", "app.orders, ix_total"),
            ("coalesce(kind, 'secret')", "coalesce(kind, '?')"),
        ] {
            let read = message!("support.handle.read", position = "initial", table = table);
            assert_eq!(summary(read), format!("A read from {shown}"));
        }
        let held = message!("incident.pg_cleanup.data", owner = "nightly_job", xid = Digits("731204".into()));
        assert!(["nightly_job", "731204"].iter().all(|name| summary(held.clone()).contains(name)));
        let quoted = message!("check.query_family.caveat.sample", sample = "SELECT 'secret'");
        assert!(!summary(quoted).contains("secret"));
    }

    #[test]
    fn a_documented_error_is_named_in_a_sentence_and_in_a_metric_and_any_other_is_hidden() {
        for (error, shown) in [
            ("1205 lock wait timeout", "1205 lock wait timeout"),
            ("1205 while alice@example.com paid", "1205 lock wait timeout"),
            ("Duplicate entry 'alice@example.com'", "[redacted]"),
        ] {
            let error = MessageValue::EngineError(error.into());
            let fails = message!("check.failing_query.summary.errors_recent", failed = "3", error = error.clone());
            let mut finding = unworded_finding();
            finding.summary = fails.render();
            finding.metrics = vec![Metric::text("", error.render_text())];
            let metric_texts = [(0, error)].into();
            let recorded = FindingMessages { summary: Some(fails), metric_texts, ..Default::default() };
            let left = shared(&mut finding, recorded);
            for _ in ["once", "twice"] {
                assert!(finding.summary.contains(shown) && !finding.summary.contains("alice"), "{}", finding.summary);
                assert_eq!(finding.metrics[0].text.as_deref(), Some(shown));
                shared(&mut finding, left.clone());
            }
        }
    }

    #[test]
    fn text_that_no_recipe_says_is_withheld_whole() {
        let read = message!("support.handle.read", position = "initial", table = "app.orders");
        let mut finding = unworded_finding();
        finding.title = read.render();
        finding.summary = "A read from app.orders for card 4111".into();
        finding.caveats = vec![read.render(), "Card 4111".into()];
        finding.verify = vec!["Card 4111".into()];
        finding.impact.label = "Card 4111".into();
        finding.queries = vec![QueryRef { id: "q".into(), plan_node: None, note: Some("Card 4111".into()) }];
        finding.metrics = vec![Metric::text("Card 4111", "Card 4111"), Metric::new("Rows of 4111", 3.0, Unit::Count)];
        finding.fix = Some(Fix { summary: "Card 4111".into(), sql: None, cost: Some("Card 4111".into()) });
        let recorded = FindingMessages {
            summary: Some(read.clone()),
            fix_summary: Some(read.clone()),
            verify: vec![read.clone()],
            metric_texts: [(0, MessageValue::Text("4111".into()))].into(),
            other: vec![read.clone()],
            ..Default::default()
        };
        let left = shared(&mut finding, recorded);
        assert_eq!(finding.title, "A read from app.orders", "`other` holds the recipe");
        assert_eq!(finding.summary, WITHHELD);
        assert_eq!(finding.caveats, ["A read from app.orders", WITHHELD]);
        let said = format!("{finding:?} {left:?}");
        assert!(!said.contains("4111"), "{said}");
    }

    #[test]
    fn a_metric_shows_a_name_only_when_its_check_says_it_is_one() {
        for (text, is_name, shown) in [
            ("ix_total", true, "ix_total"),
            ("ix_total", false, WITHHELD),
            ("lower('secret')", true, "lower('?')"),
            ("TCP://sync:pa55@replica.example", true, "TCP://sync:…@replica.example"),
        ] {
            let mut finding = unworded_finding();
            finding.metrics = vec![Metric::text("", text)];
            let named = is_name.then(|| (0, MessageValue::Text(text.into())));
            let recorded = FindingMessages { metric_texts: named.into_iter().collect(), ..Default::default() };
            let left = shared(&mut finding, recorded);
            assert_eq!(finding.metrics[0].text.as_deref(), Some(shown));
            shared(&mut finding, left);
            assert_eq!(finding.metrics[0].text.as_deref(), Some(shown), "shared twice");
        }
    }

    #[test]
    fn a_shared_copy_stays_as_it_is_when_it_is_shared_again() {
        let told = message!("check.duplicate_index.summary.upkeep", table = "app.payroll");
        let mut finding = unworded_finding();
        finding.summary = told.render();
        finding.caveats = vec![told.render()];
        finding.metrics = vec![Metric::text("", format::percent(0.42))];
        let recorded = FindingMessages {
            summary: Some(told.clone()),
            metric_texts: [(0, MessageValue::Percent(0.42))].into(),
            other: vec![told],
            ..Default::default()
        };
        let left = shared(&mut finding, recorded);
        assert_eq!(finding.summary, "Every write to app.payroll maintains both.");
        assert_eq!(finding.metrics[0].text.as_deref(), Some("42%"));
        let once = finding.clone();
        assert_eq!(shared(&mut finding, left.clone()), left);
        assert_eq!(finding, once);
    }
}
