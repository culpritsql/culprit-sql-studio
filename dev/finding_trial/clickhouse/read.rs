//! Tables that lost rows because ClickHouse put broken parts of them aside. It starts without them and reads the rest.
//! <https://clickhouse.com/docs/operations/system-tables/detached_parts>
use crate::{
    ClickhouseCheck,
    evidence::ClickHouseObservation,
    reads::{
        DeclaredRead, Reach, RecipeKind,
        declaration::{
            Approval, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn, nothing_else,
            whole_time,
        },
    },
};
use culprit_check_kit::{
    Applicability, CheckDecl, CheckText, Contributed, Decision, Diagnosis, Evidence, Scan, Tense, Verdict, Wording,
    Words, evidence::requirements::Requirement,
};
use culprit_model::{
    EngineId, Fix, NativeIdentity, Result, SectionProvenance, Severity, Source,
    finding::{Actionability, Category, Confidence, DashboardSignalSlot, Subject, SubjectKind},
    hide_secrets,
    redact::HiddenValues,
    t,
};
use culprit_protocol::{
    declared_reads::{CheckedRow, CheckedRows, Texts},
    derived_diagnosis::responsibility::Responsibility,
};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use ts_rs::TS;

const BROKEN: &str = "/* culprit */
SELECT hostName() AS node, currentDatabase() AS database, table, count() AS parts
FROM system.detached_parts
WHERE database = currentDatabase() AND reason IN ('broken', 'broken-on-start')
GROUP BY table
ORDER BY parts DESC, table
LIMIT {row_limit:UInt32}";

pub struct BrokenParts;

impl SystemRead for BrokenParts {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.detached_parts.broken",
            // The name of the table says enough.
            words: None,
            delivers: &[],
            right: "SHOW TABLES + SELECT ON system.detached_parts",
            sql: &[BROKEN],
            max_rows: 128,
            reach: Reach::STATE,
        },
        version: 1,
        asked_for: &[RecipeKind::Operational],
        servers: Servers::Every,
        approval: Approval::NotYet("not measured yet"),
        turn: Turn::InOrder,
        asks: whole_time,
        binds: nothing_else,
    };
    type Sent = ClickHouseBrokenParts;
    const READ_BY: ReadBy =
        ReadBy::TheRowItself(&[ClickhouseCheck::BrokenParts.name()], CheckedRows::of::<ClickHouseBrokenParts>());
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","table":"events","parts":2},
        {"node":"node","database":"demo","table":"orders","parts":1}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "table": "events", "parts": 2 })
    }
}

/// The broken parts of one table.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseBrokenParts {
    pub node: String,
    pub database: String,
    pub table: String,
    pub parts: u64,
}

impl CheckedRow for ClickHouseBrokenParts {
    const SOURCE: &'static Source = &BrokenParts::READ.source;

    fn subject_key(&self) -> String {
        format!("{}:{}", self.node, self.table)
    }
}

impl SystemRow for ClickHouseBrokenParts {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::AtTheCapture;
    const SHOWN: &'static [&'static str] = &["table"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-broken-parts-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
    }

    fn is_valid(&self) -> bool {
        self.parts > 0
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

const ENGINES: &[EngineId] = &[culprit_clickhouse_portable::ID];

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| CheckDecl {
    applicability: Applicability::Engines(ENGINES),
    dashboard_slot: Some(DashboardSignalSlot::ColumnarHealth),
    ..CheckDecl::new(
        ClickhouseCheck::BrokenParts,
        Category::Maintenance,
        Responsibility::ItsSubject,
        &[Requirement::Source(BrokenParts::READ.source.name)],
        || CheckText {
            title: t!("check.clickhouse.broken_parts.info.title"),
            description: t!("check.clickhouse.broken_parts.info.description"),
        },
    )
});

pub struct BrokenPartsDiagnosis<'a>(Contributed<Vec<&'a ClickHouseBrokenParts>>);

impl<'a> BrokenPartsDiagnosis<'a> {
    pub fn bind(origin: SectionProvenance, points: impl Iterator<Item = &'a ClickHouseObservation>) -> Self {
        let tables = points.filter_map(|point| match point {
            ClickHouseObservation::BrokenParts(table) => Some(table),
            _ => None,
        });
        Self(Contributed::new(origin, tables.collect()))
    }
}

impl<'a> Diagnosis for BrokenPartsDiagnosis<'a> {
    type Case<'s> = &'a ClickHouseBrokenParts;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let found = scan.contribution(&self.0)?.iter().map(|&table| Decision {
            subject_key: table.subject_key(),
            subject: Subject { kind: SubjectKind::Table, name: format!("{}.{}", table.database, table.table) },
            evidence: Evidence::default(),
            facts: Default::default(),
            rate_basis: Default::default(),
            tense: Tense::Current,
            case: table,
        });
        Ok(found.collect())
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: Category::Maintenance,
            severity: Severity::High,
            confidence: Confidence::High,
            actionability: Actionability::NeedsAttention,
        }
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        let ClickHouseBrokenParts { table, node, parts, .. } = case;
        let parts = *parts as usize;
        Words {
            title: t!("check.clickhouse.broken_parts.title", table = table),
            summary: t!("check.clickhouse.broken_parts.summary", node = node, parts = parts),
            fix: Some(Fix { summary: t!("check.clickhouse.broken_parts.fix", table = table), sql: None, cost: None }),
            verify: vec![t!("check.clickhouse.broken_parts.verify")],
            impact_label: t!("check.clickhouse.broken_parts.impact"),
            ..Default::default()
        }
    }
}

culprit_check_kit::diagnose!(BrokenPartsDiagnosis<'_>);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::tests::example;
    use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings};

    #[test]
    fn a_table_is_named_with_the_number_of_its_broken_parts() {
        let [events, _] = example::<BrokenParts>().try_into().unwrap();
        assert!(!ClickHouseBrokenParts { parts: 0, ..events.clone() }.is_valid());
        let point = ClickHouseObservation::BrokenParts(events);
        let fixture = ScanFixture::shipped(&culprit_clickhouse_portable::PROFILE).admit();
        let found = findings(&fixture, &BrokenPartsDiagnosis::bind(fixture.origin(), [&point].into_iter()));
        assert!(found[0].summary.contains("2"), "{}", found[0].summary);
        assert_reports("broken-parts:node:events", Severity::High, found);
    }
}
