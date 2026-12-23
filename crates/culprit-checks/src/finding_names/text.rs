//! What a shared copy keeps of a finding's text.
//!
//! A check words its finding through the catalog, so each text has a recipe: fixed words and typed arguments. The words
//! and the measurements are public. A text argument stays when its role is a name and the scan's catalog holds that
//! name, when it is one of the product's own words, or when the shared fix says it too. Text whose recipe is missing
//! or doesn't say what the text says is withheld whole.

use culprit_model::finding::{Finding, FindingMessages};
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::redact::{redact_recorded_value, redact_text_with};
use culprit_model::sql::redact_sql_for_grammar;
use culprit_model::{AdviceDisclosure, Profile, SuggestedSql};

use culprit_check_kit::recipes::NAMES;

use super::CatalogNameEvidence;

/// What stands in for a private value and for a whole text.
const WITHHELD: &str = "…";

pub(super) fn withhold_private_text<F>(
    finding: &mut Finding<F>,
    messages: FindingMessages,
    names: &[&CatalogNameEvidence<'_>],
    owner: &Profile,
) -> FindingMessages {
    let FindingMessages { title, summary, fix_summary, verify, mut metric_texts, other } = messages;
    let fix_sql = finding.fix.as_ref().and_then(|fix| fix.sql.as_ref());
    let mut mask = TextMask::new(names, owner, fix_sql, other);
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
    shared.other = mask.kept;
    shared
}

struct TextMask<'a> {
    names: &'a [&'a CatalogNameEvidence<'a>],
    owner: &'a Profile,
    /// The SQL of the shared fix. It names what to create or to change, and holds no private value.
    fix_sql: String,
    /// Recipes without a field of their own, by what they say in the reader's language.
    recipes: Vec<(String, Message)>,
    kept: Vec<Message>,
}

impl<'a> TextMask<'a> {
    fn new(
        names: &'a [&'a CatalogNameEvidence<'a>],
        owner: &'a Profile,
        fix_sql: Option<&SuggestedSql>,
        recipes: Vec<Message>,
    ) -> Self {
        let fix_sql =
            fix_sql.and_then(|sql| sql.render(AdviceDisclosure::Redacted, owner.dialect(), owner.grammar()).ok());
        let recipes = recipes.into_iter().map(|recipe| (recipe.render(), recipe)).collect();
        Self { names, owner, fix_sql: fix_sql.unwrap_or_default(), recipes, kept: Vec::new() }
    }

    /// Mask one text and return the recipe of what is left of it.
    fn text(&self, text: &mut String, recipe: Option<Message>) -> Option<Message> {
        let recipe = recipe.filter(|recipe| recipe.matches_rendering(text)).or_else(|| self.find(text));
        redact_text_with(text, recipe, &mut |role, value| self.argument(role, value))
    }

    /// As [`Self::text`], for the text of a metric, which can be one measurement, or one name when its check says so.
    fn value(&self, text: &mut String, recipe: Option<MessageValue>) -> Option<MessageValue> {
        match recipe {
            Some(MessageValue::Text(name)) if name == *text => {
                *text = self.name(text).unwrap_or_else(|| WITHHELD.into());
                Some(MessageValue::Text(text.clone()))
            }
            Some(MessageValue::Message(recipe)) => self.text(text, Some(*recipe)).map(MessageValue::from),
            Some(mut measured)
                if matches!(measured, MessageValue::EngineError(_)) || measured.matches_rendering(text) =>
            {
                redact_recorded_value(&mut measured, &|_| WITHHELD.into());
                *text = measured.render_text();
                Some(measured)
            }
            _ => self.text(text, None).map(MessageValue::from),
        }
    }

    fn other(&mut self, text: Option<&mut String>) {
        if let Some(text) = text
            && let Some(left) = self.text(text, None)
        {
            self.kept.push(left);
        }
    }

    /// A report keeps the language it was written in, so a miss in the reader's language looks at the others.
    fn find(&self, text: &str) -> Option<Message> {
        let same = self.recipes.iter().filter(|(said, _)| said == text);
        same.chain(&self.recipes).map(|(_, recipe)| recipe).find(|recipe| recipe.matches_rendering(text)).cloned()
    }

    fn argument(&self, role: &str, value: &str) -> String {
        if matches!(value, "" | WITHHELD | culprit_model::REDACTED_PLACEHOLDER) {
            return value.to_owned();
        }
        match role {
            _ if !NAMES.contains(&role) => None,
            _ if self.is_product_word(value) || self.is_in_fix(value) => Some(value.to_owned()),
            // A number someone chose for a setting can read like a plan's ID.
            "value" => None,
            _ => self.name(value).or_else(|| self.is_in_a_statement(value).then(|| value.to_owned())),
        }
        .unwrap_or_else(|| WITHHELD.into())
    }

    fn name(&self, value: &str) -> Option<String> {
        self.names.iter().find_map(|names| names.shown(value, self.owner.grammar()))
    }

    fn is_in_fix(&self, value: &str) -> bool {
        holds_word(&self.fix_sql, value)
    }

    /// The scan's catalog can lack a table that a statement names, when someone dropped it since.
    fn is_in_a_statement(&self, value: &str) -> bool {
        let shown = |sql: &&str| holds_word(&redact_sql_for_grammar(sql, self.owner.grammar()), value);
        self.names.iter().flat_map(|names| &names.statements).any(shown)
    }

    fn is_product_word(&self, value: &str) -> bool {
        value == self.owner.label()
            || value == crate::indexes::wording::WHAT_CHANGED_COMMAND
            || crate::heavy_query::is_waiting_call(value)
            || culprit_model::plan::is_known_operator(value, self.owner.plan.plan_operators)
            || self.owner.dialect().advice_fragments().contains_str(value)
    }
}

/// A number can equal one in the SQL by chance, so it doesn't count.
fn holds_word(sql: &str, value: &str) -> bool {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    value.parse::<f64>().is_err() && sql.split(|c| !is_word(c)).any(|word| word == value)
}

#[cfg(test)]
mod tests {
    use culprit_check_kit::test_support::{profile::engine, unworded_finding};
    use culprit_model::finding::{CatalogObjectRef, QueryRef};
    use culprit_model::{Fix, Metric, Unit, format, message};

    use super::*;

    fn names() -> CatalogNameEvidence<'static> {
        CatalogNameEvidence {
            tables: vec![("app", "orders")],
            indexes: vec![("app", "orders", "ix_total")],
            settings: vec!["work_mem"],
            other_names: vec!["42"],
            statements: vec!["CREATE INDEX ix_kind ON app.dropped (kind) WHERE kind = 'secret' AND id = 7"],
            ..CatalogNameEvidence::linked(&[], &[])
        }
    }

    /// What a shared copy of this finding says, and the recipes it keeps.
    fn shared(finding: &mut Finding, recorded: FindingMessages) -> FindingMessages {
        withhold_private_text(finding, recorded, &[&names()], engine().spec())
    }

    fn summary(message: Message) -> String {
        let mut finding = unworded_finding();
        finding.summary = message.render();
        let left = shared(&mut finding, FindingMessages { summary: Some(message), ..Default::default() });
        assert_eq!(left.summary.map(|left| left.render()).as_deref(), Some(finding.summary.as_str()));
        finding.summary
    }

    #[test]
    fn a_name_the_scan_holds_stays_and_any_other_text_is_hidden() {
        for (table, shown) in [
            ("app.orders", "app.orders"),
            ("app.orders, ix_total", "app.orders, ix_total"),
            ("Database", "Database"),
            ("dropped", "dropped"),
            ("app.payroll", "…"),
            ("app.orders, app.payroll", "…"),
            ("secret", "…"),
            ("7", "…"),
            ("total = 'app.orders'", "…"),
        ] {
            let read = message!("support.handle.read", position = "initial", table = table);
            assert_eq!(summary(read), format!("A read from {shown}"));
        }
        // The scan holds this name, but the message quotes a statement there.
        let quoted = message!("check.query_family.caveat.sample", sample = "app.orders");
        assert!(!summary(quoted).contains("app.orders"));
    }

    #[test]
    fn a_name_in_the_shared_fix_stays_and_a_value_it_hides_does_not() {
        let mut finding = unworded_finding();
        let sql = "CREATE INDEX ix_new ON app.payroll (kind) WHERE kind = 'secret'";
        let owner = engine();
        let step = message!("support.handle.read", position = "initial", table = "ix_new");
        for (name, shown) in [("ix_new", "ix_new"), ("secret", "…"), ("x_new", "…")] {
            finding.title = step.render().replace("ix_new", name);
            let title = message!("support.handle.read", position = "initial", table = name);
            let shared_sql = culprit_model::sql::redact_sql_for_grammar(sql, owner.grammar());
            let sql = Some(SuggestedSql::user_statement(shared_sql));
            finding.fix = Some(Fix { summary: String::new(), sql, cost: None });
            shared(&mut finding, FindingMessages { title: Some(title), ..Default::default() });
            assert_eq!(finding.title, format!("A read from {shown}"));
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
        for (text, is_name, shown) in
            [("ix_total", true, "ix_total"), ("ix_payroll", true, WITHHELD), ("ix_total", false, WITHHELD)]
        {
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
        assert_eq!(finding.summary, "Every write to … maintains both.");
        assert_eq!(finding.metrics[0].text.as_deref(), Some("42%"));
        let once = finding.clone();
        assert_eq!(shared(&mut finding, left.clone()), left);
        assert_eq!(finding, once);
    }

    #[test]
    fn a_finding_without_its_scan_names_what_it_links_to() {
        let links = [CatalogObjectRef::Table { schema: "app".into(), table: "orders".into() }];
        let names = CatalogNameEvidence::linked(&links, &[]);
        let grammar = engine().grammar();
        assert_eq!(names.shown("app.orders", grammar).as_deref(), Some("app.orders"));
        assert_eq!(names.shown("app.payroll", grammar), None);
    }
}
