//! SQLite's own findings, from what the file records about itself (`crates/providers/culprit-sqlite`): whether the planner has
//! statistics, and how much of the file is free pages. What only the application knows isn't judged: whether several
//! processes share the file decides if the rollback journal hurts, so the journal mode is shown as a setting, never as
//! a finding.

use crate::analysis::checks::config::{kit, *};
use crate::{ForeignKey, IndexStat, Setting, TableStat};
use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement};
use culprit_model::finding::Actionability;
use std::sync::LazyLock;

/// Free pages worth a finding: this many bytes, and this share of the file.
const FREE_BYTES_AT_LEAST: f64 = 16.0 * 1024.0 * 1024.0;
const FREE_SHARE_AT_LEAST: f64 = 0.25;

/// What the file establishes, one finding each.
#[derive(Clone)]
pub enum Case<'s> {
    /// No planner statistics while there are this many secondary indexes to choose between; `rows_known`: every
    /// table's size is.
    NoStatistics { secondary: usize, rows_known: bool },
    /// Pages deleted rows left behind: their bytes, their share of the file, and whether it vacuums incrementally.
    FreePages { free_bytes: f64, share: f64, incremental: bool },
    /// This many foreign keys declared while PRAGMA foreign_keys is off.
    ForeignKeysOff { count: usize },
    /// A table whose indexes lack statistics while sqlite_stat1 exists.
    IndexStatistics { table: &'s crate::TableStat, missing: Vec<&'s crate::IndexStat> },
}

struct Catalog<'s> {
    server: &'s ServerInfo,
    settings: &'s [Setting],
    tables: &'s [TableStat],
    indexes: &'s [IndexStat],
    foreign_keys: &'s [ForeignKey],
}

impl<'s> Catalog<'s> {
    fn setting(&self, name: &str) -> Option<&'s Setting> {
        Setting::named(self.settings, name)
    }

    fn decide(&self) -> Vec<Case<'s>> {
        let mut out: Vec<_> =
            [self.statistics(), self.free_space(), self.foreign_keys_off()].into_iter().flatten().collect();
        if self.server.has(Capability::Statistics) {
            for table in self.tables.iter().filter(|table| !table.is_virtual()) {
                let missing: Vec<_> = self
                    .indexes
                    .iter()
                    .filter(|index| {
                        index.schema.eq_ignore_ascii_case(&table.schema)
                            && index.table.eq_ignore_ascii_case(&table.name)
                            && !index.is_primary_key
                            && index.has_statistics == Some(false)
                    })
                    .collect();
                if !missing.is_empty() && !table.rows.is_some_and(|rows| rows < 10_000.0) {
                    out.push(Case::IndexStatistics { table, missing });
                }
            }
        }
        out
    }

    fn statistics(&self) -> Option<Case<'s>> {
        if self.server.has(Capability::Statistics) {
            return None;
        }
        let secondary = self.indexes.iter().filter(|index| !index.is_primary_key).count();
        if secondary == 0 {
            return None;
        }
        let tables: Vec<_> = self.tables.iter().filter(|table| !table.is_virtual()).collect();
        let rows_known = !tables.is_empty() && tables.iter().all(|table| table.rows.is_some());
        if rows_known && tables.iter().filter_map(|table| table.rows).fold(0.0, f64::max) < 10_000.0 {
            return None;
        }
        Some(Case::NoStatistics { secondary, rows_known })
    }

    fn free_space(&self) -> Option<Case<'s>> {
        let number = |name| {
            self.settings
                .iter()
                .find(|setting| setting.name == name)
                .and_then(|setting| setting.value.trim().parse::<f64>().ok())
        };
        let (free, pages, page_size) = (number("freelist_count")?, number("page_count")?, number("page_size")?);
        let free_bytes = free * page_size;
        let share = free / pages.max(1.0);
        if free_bytes < FREE_BYTES_AT_LEAST || share < FREE_SHARE_AT_LEAST {
            return None;
        }
        Some(Case::FreePages { free_bytes, share, incremental: number("auto_vacuum") == Some(2.0) })
    }

    fn foreign_keys_off(&self) -> Option<Case<'s>> {
        if self.foreign_keys.is_empty() || is_on(&self.setting("foreign_keys")?.value) {
            return None;
        }
        Some(Case::ForeignKeysOff { count: self.foreign_keys.len() })
    }
}

/// The file's findings, under the retained configuration check.
pub(crate) fn decide(snapshot: &Snapshot) -> Vec<Case<'_>> {
    Catalog {
        server: &snapshot.server,
        settings: &snapshot.settings,
        tables: &snapshot.tables,
        indexes: &snapshot.indexes,
        foreign_keys: &snapshot.foreign_keys,
    }
    .decide()
}

#[cfg(test)]
fn render(snapshot: &Snapshot, case: Case<'_>, access: EngineAccess) -> Finding {
    let decision = evidence(case, &snapshot.server.database);
    let qualified = |schema: &str, table: &str| access.profile().dialect().qualified(&[schema, table]);
    let words = words(&decision.case, qualified);
    kit::assemble_finding("config", decision, VERDICT, words)
}

const VERDICT: Verdict = Verdict {
    category: Category::Maintenance,
    severity: Severity::Low,
    confidence: Confidence::High,
    actionability: Actionability::OptionalImprovement,
};

fn evidence<'s>(case: Case<'s>, database: &str) -> Decision<Case<'s>> {
    let (key, subject, metrics) = match &case {
        Case::NoStatistics { secondary, .. } => (
            "sqlite-statistics".into(),
            subject(SubjectKind::Database, database),
            vec![kit::numeric("check.config.sqlite_statistics.metric.secondary", *secondary as f64, Unit::Count)],
        ),
        Case::FreePages { free_bytes, share, .. } => (
            "sqlite-free-pages".into(),
            subject(SubjectKind::Database, database),
            vec![
                kit::numeric("check.config.sqlite_free_pages.metric.free_pages", *free_bytes, Unit::Bytes),
                kit::numeric("check.config.sqlite_free_pages.metric.share", *share, Unit::Ratio),
            ],
        ),
        Case::ForeignKeysOff { count } => (
            "sqlite-foreign-keys".into(),
            subject(SubjectKind::Database, database),
            vec![kit::numeric("check.config.sqlite_foreign_keys.metric.foreign_keys", *count as f64, Unit::Count)],
        ),
        Case::IndexStatistics { table, missing } => (
            format!("sqlite-statistics:{}", table.qualified()),
            subject(SubjectKind::Table, table.qualified()),
            vec![kit::text(
                "check.config.sqlite_index_statistics.metric.indexes",
                missing.iter().map(|index| index.name.as_str()).collect::<Vec<_>>().join(", "),
            )],
        ),
    };
    let upkeep = matches!(case, Case::NoStatistics { .. });
    let mut decision = kit::decision(case, key, subject);
    decision.facts.advice.upkeep_on_connection_close = upkeep;
    decision.evidence.metrics = metrics;
    decision
}

fn words(case: &Case<'_>, qualified: impl Fn(&str, &str) -> String) -> Words {
    match *case {
        Case::NoStatistics { secondary, rows_known } => {
            let mut summary =
                vec![t!("check.config.sqlite_statistics.summary", n = secondary, count = secondary.to_string())];
            if !rows_known {
                summary.push(t!("check.config.sqlite_statistics.sizes_unknown"));
            }
            Words {
                title: t!("check.config.sqlite_statistics.title"),
                summary: summary.join(" "),
                impact_label: t!("check.config.sqlite_statistics.impact"),
                metric_labels: vec![t!("check.config.sqlite_statistics.metric.secondary")],
                fix: Some(Fix {
                    summary: t!("check.config.sqlite_statistics.fix"),
                    sql: Some("ANALYZE;".into()),
                    cost: Some(t!("check.config.sqlite_statistics.fix_cost")),
                }),
                verify: vec![t!("check.config.sqlite_statistics.verify")],
                ..Words::default()
            }
        }
        Case::FreePages { free_bytes, share, incremental } => {
            let size = format::bytes(free_bytes);
            Words {
                title: t!("check.config.sqlite_free_pages.title", size = &size, share = format::percent(share)),
                summary: t!("check.config.sqlite_free_pages.summary"),
                impact_label: t!("check.config.sqlite_free_pages.impact", size = &size),
                metric_labels: vec![
                    t!("check.config.sqlite_free_pages.metric.free_pages"),
                    t!("check.config.sqlite_free_pages.metric.share"),
                ],
                fix: Some(if incremental {
                    Fix {
                        summary: t!("check.config.sqlite_free_pages.fix.incremental"),
                        sql: Some("PRAGMA incremental_vacuum;".into()),
                        cost: None,
                    }
                } else {
                    Fix {
                        summary: t!("check.config.sqlite_free_pages.fix.vacuum"),
                        sql: Some("PRAGMA auto_vacuum = INCREMENTAL;\nVACUUM;".into()),
                        cost: Some(t!("check.config.sqlite_free_pages.fix_cost.vacuum")),
                    }
                }),
                verify: vec![t!("check.config.sqlite_free_pages.verify")],
                ..Words::default()
            }
        }
        Case::ForeignKeysOff { count } => {
            let said = count.to_string();
            Words {
                title: t!("check.config.sqlite_foreign_keys.title"),
                summary: t!("check.config.sqlite_foreign_keys.summary", n = count, count = &said),
                impact_label: t!("check.config.sqlite_foreign_keys.impact", n = count, count = &said),
                metric_labels: vec![t!("check.config.sqlite_foreign_keys.metric.foreign_keys")],
                fix: Some(Fix {
                    summary: t!("check.config.sqlite_foreign_keys.fix"),
                    sql: Some("PRAGMA foreign_key_check;\nPRAGMA foreign_keys = ON;".into()),
                    cost: None,
                }),
                verify: vec![t!("check.config.sqlite_foreign_keys.verify")],
                ..Words::default()
            }
        }
        Case::IndexStatistics { table, ref missing } => {
            let count = missing.len().to_string();
            Words {
                title: t!(
                    "check.config.sqlite_index_statistics.title",
                    table = &table.name,
                    n = missing.len(),
                    count = &count
                ),
                summary: t!("check.config.sqlite_index_statistics.summary"),
                impact_label: t!("check.config.sqlite_index_statistics.impact", n = missing.len(), count = &count),
                metric_labels: vec![t!("check.config.sqlite_index_statistics.metric.indexes")],
                fix: Some(Fix {
                    summary: t!("check.config.sqlite_index_statistics.fix"),
                    sql: Some(format!("ANALYZE {};", qualified(&table.schema, &table.name))),
                    cost: Some(t!("check.config.sqlite_index_statistics.fix_cost")),
                }),
                verify: vec![t!("check.config.sqlite_index_statistics.verify")],
                ..Words::default()
            }
        }
    }
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("config", Category::Configuration, kit::SQLITE);
    declaration.requires = &[Requirement::Source(crate::source_id::SETTINGS)];
    declaration
});

pub(crate) struct SqliteConfigDiagnosis<'a>(kit::Bound<Vec<Case<'a>>>);
impl<'a> SqliteConfigDiagnosis<'a> {
    pub(crate) fn from_snapshot(source: &'a Snapshot) -> culprit_model::Result<Self> {
        kit::Bound::from_snapshot(source, decide(source)).map(Self)
    }
}

impl<'a> Diagnosis for SqliteConfigDiagnosis<'a> {
    type Case<'s> = Case<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<Self::Case<'s>>>> {
        Ok(self.0.read(scan)?.iter().cloned().map(|case| evidence(case, &scan.server().database)).collect())
    }

    fn verdict(&self, _case: &Self::Case<'_>) -> Verdict {
        VERDICT
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, |schema, table| wording.qualified_name(&[schema, table]))
    }
}

culprit_check_kit::diagnose!(SqliteConfigDiagnosis<'_>);

/// The findings this file makes of `snapshot`.
#[cfg(test)]
pub(crate) fn check(snapshot: &Snapshot) -> Vec<Finding> {
    decide(snapshot)
        .into_iter()
        .map(|case| render(snapshot, case, crate::analysis::signals::test_access(snapshot)))
        .collect()
}
