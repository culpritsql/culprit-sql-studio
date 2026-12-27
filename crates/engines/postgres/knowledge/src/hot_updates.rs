//! Interpret heap update counters where index maintenance is measured.

use crate::PostgresCheck;
use culprit_check_kit::evidence::requirements::{Requirement, TableMeasure};
use std::sync::LazyLock;

use culprit_check_kit::counter_period::CounterPeriod;
use culprit_check_kit::index_findings::enforced_foreign_keys;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, Scan, Tense, Verdict, Wording, Words, WorstCases,
    settings, severity_score as base_score, workload_finding::number,
};
use culprit_model::catalog::{ForeignKey, IndexStat, TableStat};
use culprit_model::finding::{Category, Confidence, FindingCause, FindingFacts, Subject, SubjectKind};
use culprit_model::{Fix, Result, Severity, Unit, format, key, t};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        PostgresCheck::HotUpdates,
        Category::Maintenance,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::IndexCatalog, Requirement::Tables(TableMeasure::HotUpdates)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.hot_updates.info.title"),
            description: culprit_model::t!("check.hot_updates.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    declaration
});

pub struct HotUpdatesDiagnosis;

impl Diagnosis for HotUpdatesDiagnosis {
    type Case<'s> = ColdUpdates<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn list(&self, _: &Self::Case<'_>) -> Option<WorstCases> {
        Some(WorstCases::first(5))
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let enforced: Vec<_> = enforced_foreign_keys(&fields.foreign_keys, &fields.constraints).collect();
        Ok(cold_updates_from(&fields.tables, &fields.indexes, &enforced, fields.taken_at.as_str())
            .into_iter()
            .map(evidence)
            .collect())
    }

    fn verdict(&self, case: &ColdUpdates<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &ColdUpdates<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(HotUpdatesDiagnosis);

/// Non-HOT updates a day to one table that make hot-updates Medium.
const COLD_UPDATES_MEDIUM_PER_DAY: f64 = 1_000_000.0;

/// A table with indexes where fewer than half of 10,000 or more updates were HOT.
pub struct ColdUpdates<'s> {
    table: &'s TableStat,
    updates: f64,
    hot: f64,
    ratio: f64,
    indexes: usize,
    fillfactor: f64,
    /// The share of the non-HOT updates that moved to another page for lack of room (PostgreSQL 16+).
    moved: Option<f64>,
    /// Foreign keys that reference the table, and the child tables they are on.
    referencing: usize,
    children: Vec<String>,
    severity: Severity,
    /// Without a rate high enough to grade, the caveat on how long the counts have run: `Some(None)` when that isn't
    /// known.
    counted_for: Option<Option<CounterPeriod>>,
    /// Leaving room on the page is the fix (the pages are full, or the cause isn't known and fillfactor is 100).
    room: bool,
}

fn cold_updates_from<'s>(
    tables: &'s [TableStat],
    catalog: &[IndexStat],
    foreign_keys: &[&ForeignKey],
    taken_at: &str,
) -> Vec<ColdUpdates<'s>> {
    let mut cases: Vec<ColdUpdates<'_>> = tables
        .iter()
        .filter_map(|t| {
            let s = t.storage.as_ref()?;
            let updates = t.updates.filter(|u| u.is_finite() && *u >= 10_000.0)?;
            let hot = s.hot_updates.filter(|n| n.is_finite() && *n >= 0.0)?;
            let ratio = hot / updates;
            // A table without indexes has no entries to rewrite: a non-HOT update there costs what a HOT one does.
            // The catalogs already report resolved names. Quoted siblings can differ in case alone.
            let indexes = catalog.iter().filter(|index| index.schema == t.schema && index.table == t.name).count();
            (ratio < 0.5 && indexes > 0).then_some((t, s, updates, hot, ratio, indexes))
        })
        .map(|(t, s, updates, hot, ratio, indexes)| {
            let cold = updates - hot;
            let fillfactor = s.fillfactor.unwrap_or(100.0);
            let moved = s.new_page_updates.filter(|n| n.is_finite() && *n >= 0.0).map(|n| (n / cold).min(1.0));
            let referencing: Vec<&ForeignKey> =
                foreign_keys.iter().copied().filter(|fk| fk.ref_schema == t.schema && fk.ref_table == t.name).collect();
            let children: Vec<String> = referencing
                .iter()
                .map(|fk| format!("{}.{}", fk.schema, fk.table))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            // Without the start of the counts there is no rate. A one-time backfill keeps the share low long after it
            // ran, so only a measured rate raises it.
            let period = t.counted_from.as_ref().and_then(|from| CounterPeriod::since(from, taken_at));
            let per_day = settings::counter_rate_per_day(settings::table_counter_hours(t, taken_at), cold);
            let medium_threshold =
                if !referencing.is_empty() { COLD_UPDATES_MEDIUM_PER_DAY / 10.0 } else { COLD_UPDATES_MEDIUM_PER_DAY };
            ColdUpdates {
                table: t,
                updates,
                hot,
                ratio,
                indexes,
                fillfactor,
                moved,
                referencing: referencing.len(),
                children,
                severity: match per_day {
                    Some(rate) if rate >= medium_threshold => Severity::Medium,
                    _ => Severity::Low,
                },
                counted_for: per_day.is_none_or(|d| d < medium_threshold).then_some(period),
                room: moved.is_none_or(|m| m >= 0.5) && fillfactor >= 100.0,
            }
        })
        .collect();
    // Ranked by severity alone (they carry no statement), keeping their order within one.
    cases.sort_by(|a, b| base_score(b.severity).total_cmp(&base_score(a.severity)));
    cases
}

fn evidence(cold: ColdUpdates<'_>) -> Decision<ColdUpdates<'_>> {
    let name = cold.table.qualified();
    let mut metrics = vec![
        number(key!("check.hot_updates.metric.updates"), cold.updates, Unit::Count),
        number(key!("check.hot_updates.metric.hot"), cold.ratio, Unit::Ratio),
        number(key!("check.hot_updates.metric.indexes"), cold.indexes as f64, Unit::Count),
        number(key!("check.hot_updates.metric.fillfactor"), cold.fillfactor, Unit::Count),
    ];
    if cold.referencing > 0 {
        metrics.push(number(key!("check.hot_updates.metric.referencing"), cold.referencing as f64, Unit::Count));
    }
    Decision {
        subject_key: name.clone(),
        subject: Subject { kind: SubjectKind::Table, name },
        evidence: Evidence { metrics, ..Evidence::default() },
        facts: FindingFacts {
            cause: Some(FindingCause::HotUpdates),
            catalog_refs: vec![cold.table.into()],
            ..FindingFacts::default()
        },
        rate_basis: Default::default(),
        tense: Tense::Current,
        case: cold,
    }
}

fn verdict(cold: &ColdUpdates<'_>) -> Verdict {
    Verdict {
        category: Category::Maintenance,
        severity: cold.severity,
        confidence: if cold.moved.is_some() { Confidence::High } else { Confidence::Medium },
        actionability: Default::default(),
    }
}

fn words(cold: &ColdUpdates<'_>) -> Words {
    let t = cold.table;
    let mut words = Words::default();
    let ratio = format::percent(cold.ratio);
    let fillfactor = format::digits(format!("{:.0}", cold.fillfactor));
    words.title = if cold.hot < 1.0 {
        t!("check.hot_updates.title.none", table = &t.name)
    } else {
        t!("check.hot_updates.title.some", share = &ratio, table = &t.name)
    };
    let mut summary = vec![if cold.hot < 1.0 {
        t!(
            "check.hot_updates.summary.none_hot",
            table = &t.name,
            updates = format::count(cold.updates),
            indexes = cold.indexes
        )
    } else {
        t!(
            "check.hot_updates.summary.some_hot",
            cold = format::count(cold.updates - cold.hot),
            table = &t.name,
            updates = format::count(cold.updates),
            indexes = cold.indexes
        )
    }];
    summary.push(match cold.moved {
        Some(m) if m >= 0.5 => {
            t!("check.hot_updates.summary.pages_full", share = format::percent(m), fillfactor = &fillfactor)
        }
        Some(m) => t!("check.hot_updates.summary.indexed_column", share = format::percent(m)),
        None => t!("check.hot_updates.summary.either", fillfactor = &fillfactor),
    });
    if cold.referencing > 0 {
        summary.push(t!(
            "check.hot_updates.summary.referenced",
            fks = cold.referencing,
            children = format::list(&cold.children),
            table = &t.name,
            tables = cold.children.len()
        ));
    }
    words.summary = summary.join(" ");
    match cold.counted_for {
        Some(Some(period)) => words.caveats.push(t!(
            "check.hot_updates.caveat.counted_for",
            span = culprit_model::span::span_words(period.days.unwrap_or_default() * 24.0),
            since = period.since_words()
        )),
        Some(None) => words.caveats.push(t!("check.hot_updates.caveat.unknown_start")),
        None => {}
    }
    words.impact_label = t!("check.hot_updates.impact", share = &ratio);
    words.metric_labels = vec![
        t!("check.hot_updates.metric.updates"),
        t!("check.hot_updates.metric.hot"),
        t!("check.hot_updates.metric.indexes"),
        t!("check.hot_updates.metric.fillfactor"),
    ];
    if cold.referencing > 0 {
        words.metric_labels.push(t!("check.hot_updates.metric.referencing"));
    }
    words.fix = Some(Fix {
        summary: if cold.room {
            t!("check.hot_updates.fix.fillfactor")
        } else {
            t!("check.hot_updates.fix.indexed_column")
        },
        sql: cold.room.then(|| {
            crate::maintenance_advice::alter_table(t, culprit_postgres_portable::advice_fragments::SET_FILLFACTOR)
        }),
        cost: None,
    });
    words.verify = vec![t!("check.hot_updates.verify")];
    words
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog_scan::{project_index, project_table};
    use culprit_check_kit::test_support::counted_for;
    use culprit_model::{CounterStart, catalog::TableStorage};
    use culprit_protocol::text_query::Row;
    use std::collections::BTreeMap;

    const TAKEN_AT: &str = "2026-10-11T12:00:00Z";

    fn orders() -> TableStat {
        let properties =
            BTreeMap::from([("schema_name".into(), "public".into()), ("table_name".into(), "orders".into())]);
        let mut table = project_table(&properties, |counter| (counter == "n_tup_upd").then_some(200_000.0));
        table.storage = Some(TableStorage { hot_updates: Some(20_000.0), ..TableStorage::default() });
        table.counted_from = counted_for(24.0, TAKEN_AT, CounterStart::StatisticsReset);
        table
    }

    fn index(schema: &str, table: &str) -> IndexStat {
        let row = Row::from_fields([
            ("schema_name".into(), Some(schema.into())),
            ("table_name".into(), Some(table.into())),
            ("index_name".into(), Some("by_id".into())),
            ("key_columns".into(), Some("id".into())),
            ("native_valid".into(), Some("t".into())),
            ("indisready".into(), Some("t".into())),
        ]);
        project_index(&row)
    }

    #[test]
    fn only_indexes_on_the_exact_catalog_table_establish_non_hot_cost() {
        let tables = [orders()];
        let mut catalog = vec![index("public", "Orders"), index("Public", "orders")];
        assert!(cold_updates_from(&tables, &catalog, &[], TAKEN_AT).is_empty());
        catalog.push(index("public", "orders"));
        let cases = cold_updates_from(&tables, &catalog, &[], TAKEN_AT);
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0].indexes, 1);
    }

    #[test]
    fn only_foreign_keys_to_the_exact_parent_raise_non_hot_severity() {
        let tables = [orders()];
        let catalog = [index("public", "orders")];
        let reference = |schema: &str, table: &str| ForeignKey {
            schema: "public".into(),
            table: "items".into(),
            name: "order_fk".into(),
            columns: vec!["order_id".into()],
            ref_schema: schema.into(),
            ref_table: table.into(),
            ref_columns: vec!["id".into()],
            delete_rule: None,
        };
        let other_table = reference("public", "Orders");
        let other_schema = reference("Public", "orders");
        let unrelated = cold_updates_from(&tables, &catalog, &[&other_table, &other_schema], TAKEN_AT);
        assert_eq!(unrelated[0].referencing, 0);
        assert_eq!(unrelated[0].severity, Severity::Low);
        assert!(matches!(unrelated[0].counted_for, Some(Some(_))));
        let parent = reference("public", "orders");
        let related = cold_updates_from(&tables, &catalog, &[&other_table, &parent, &other_schema], TAKEN_AT);
        assert_eq!(related[0].referencing, 1);
        assert_eq!(related[0].severity, Severity::Medium);
        assert!(related[0].counted_for.is_none());
    }
}
