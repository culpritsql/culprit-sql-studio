//! Name the pages that SQL Server found damaged and that nobody has restored or repaired since.

use crate::{
    MssqlCheck,
    suspect_pages::{PageDamage, SOURCE, SuspectPage, SuspectPageRow, SuspectPagesRead},
};
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, Scan, Tense, Verdict, Wording, Words,
    evidence::requirements::Requirement, workload_finding::number,
};
use culprit_model::{
    Fix, Result, SectionProvenance, Severity, Unit,
    finding::{Actionability, Category, Confidence, DashboardSignalSlot, Subject, SubjectKind},
    format, key, t,
};
use std::sync::LazyLock;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        MssqlCheck::DamagedPages,
        Category::Maintenance,
        crate::who::DAMAGED_PAGES,
        &[Requirement::Additional(&[SOURCE])],
        || culprit_check_kit::CheckText {
            title: t!("check.damaged_pages.info.title"),
            description: t!("check.damaged_pages.info.description"),
        },
    );
    declaration.applicability = Applicability::Engines(crate::APPLICABLE_ENGINES);
    declaration.dashboard_slot = Some(DashboardSignalSlot::OperationalHealth);
    declaration
});

pub struct DamagedPagesDiagnosis<'a>(Contributed<Option<&'a SuspectPageRow>>);

impl<'a> DamagedPagesDiagnosis<'a> {
    pub fn bind(origin: SectionProvenance, read: Option<&'a SuspectPagesRead>) -> Self {
        let database = read.and_then(|read| read.rows.first()).map(|sample| &sample.row);
        Self(Contributed::new(origin, database))
    }
}

pub struct DamagedDatabase<'a> {
    name: &'a str,
    /// The query names only the ones that were seen last.
    named: &'a [SuspectPage],
    all: u64,
}

impl<'a> Diagnosis for DamagedPagesDiagnosis<'a> {
    type Case<'s> = DamagedDatabase<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let damaged = scan.contribution(&self.0)?.filter(|database| !database.pages.is_empty());
        let found = damaged.map(|row| {
            let all = row.active_rows.get().max(row.pages.len() as u64);
            Decision {
                subject_key: row.database.clone(),
                subject: Subject { kind: SubjectKind::Database, name: row.database.clone() },
                evidence: Evidence {
                    metrics: vec![number(key!("check.damaged_pages.metric.pages"), all as f64, Unit::Count)],
                    ..Default::default()
                },
                facts: Default::default(),
                rate_basis: Default::default(),
                tense: Tense::Current,
                case: DamagedDatabase { name: &row.database, named: &row.pages, all },
            }
        });
        Ok(found.into_iter().collect())
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: Category::Maintenance,
            severity: Severity::High,
            confidence: Confidence::High,
            actionability: Actionability::NeedsAttention,
        }
    }

    fn word(&self, _: &Wording<'_>, database: &Self::Case<'_>) -> Words {
        let (n, count) = (database.all, format::count(database.all as f64));
        let pages: Vec<_> = database.named.iter().map(page).collect();
        let mut summary = vec![t!("check.damaged_pages.summary.found", n = n, pages = format::list(&pages))];
        let more = database.all - database.named.len() as u64;
        if more > 0 {
            summary.push(t!("check.damaged_pages.summary.more", n = more, count = format::count(more as f64)));
        }
        summary.push(t!("check.damaged_pages.summary.effect"));
        Words {
            title: t!("check.damaged_pages.title", database = database.name, n = n, count = &count),
            summary: summary.join(" "),
            fix: Some(Fix { summary: t!("check.damaged_pages.fix"), sql: None, cost: None }),
            verify: vec![t!("check.damaged_pages.verify")],
            caveats: vec![t!("check.damaged_pages.limit")],
            impact_label: t!("check.damaged_pages.impact", n = n, count = &count),
            metric_labels: vec![t!("check.damaged_pages.metric.pages")],
            ..Default::default()
        }
    }
}

culprit_check_kit::diagnose!(DamagedPagesDiagnosis<'_>);

/// As `DBCC` writes a page, file:page, with the time by the clock of the server.
fn page(damaged: &SuspectPage) -> String {
    let page = format::name(&format!("{}:{}", damaged.file_id, damaged.page_id));
    let at = &damaged.last_reported_time_without_offset;
    let at = format::moment(&at.get(..16).unwrap_or(at).replace('T', " "));
    match damaged.damage {
        PageDamage::ReadFailed => t!("check.damaged_pages.page.read_failed", page = page, at = at),
        PageDamage::BadChecksum => t!("check.damaged_pages.page.bad_checksum", page = page, at = at),
        PageDamage::TornPage => t!("check.damaged_pages.page.torn", page = page, at = at),
    }
}

#[cfg(test)]
mod tests;
