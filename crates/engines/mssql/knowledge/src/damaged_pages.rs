//! Name the pages that SQL Server found damaged and that nobody has restored or repaired since.

use crate::{
    MssqlCheck,
    catalog::database_properties::DatabasePropertyState,
    sql_time::catalog_clock_is_checkdb_sentinel,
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

pub(crate) mod incident;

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
    row: &'a SuspectPageRow,
    /// The query names only the ones that were met last.
    named: Vec<&'a SuspectPage>,
    /// So many of these are new since the incident began, and they come first.
    new: usize,
    all: u64,
}

impl<'a> DamagedDatabase<'a> {
    fn of(row: &'a SuspectPageRow) -> Self {
        let all = row.active_rows.get().max(row.pages.len() as u64);
        Self { row, named: row.pages.iter().collect(), new: 0, all }
    }

    /// The server moves the time of a page each time that somebody meets it again. So only a page that the incident didn't
    /// begin with is a new one. A list that was cut doesn't show which pages it began with.
    fn since(mut self, opened: Option<&SuspectPageRow>) -> Self {
        if let Some(opened) = opened.filter(|opened| opened.active_rows.get() == opened.pages.len() as u64) {
            let is_new = |page: &SuspectPage| opened.pages.iter().all(|known| known.place() != page.place());
            self.new = self.named.iter().filter(|page| is_new(page)).count();
            self.named.sort_by_key(|page| !is_new(page));
        }
        self
    }

    fn summary(&self) -> String {
        let mut summary = Vec::new();
        if self.new > 0 {
            let new: Vec<_> = self.named[..self.new].iter().map(|page| place(page)).collect();
            summary.push(t!("incident.mssql.damaged_pages.new", pages = format::list(&new)));
        }
        let pages: Vec<_> = self.named.iter().map(|damaged| page(damaged)).collect();
        summary.push(t!("check.damaged_pages.summary.found", n = self.all, pages = format::list(&pages)));
        let more = self.all - self.named.len() as u64;
        if more > 0 {
            summary.push(t!("check.damaged_pages.summary.more", n = more, count = format::count(more as f64)));
        }
        summary.push(t!("check.damaged_pages.summary.effect"));
        summary.extend(self.before_database());
        summary.extend(self.last_check());
        summary.extend(self.page_verify());
        summary.join(" ")
    }

    fn before_database(&self) -> Option<String> {
        let before = self.row.before_database.as_ref()?;
        let (n, since) = (before.pages.get(), moment(&before.database_since_without_offset));
        Some(t!("check.damaged_pages.before_database", n = n, count = format::count(n as f64), since = since))
    }

    /// Whoever restores wants to know which backups are from before the damage.
    fn last_check(&self) -> Option<String> {
        let at = self.row.last_good_checkdb_without_offset.as_deref()?;
        Some(if catalog_clock_is_checkdb_sentinel(at)? {
            t!("check.damaged_pages.check.none")
        } else {
            t!("check.damaged_pages.check.last", at = moment(at))
        })
    }

    /// Only a checksum shows most kinds of damage. Without one there can be more pages that nobody knows of.
    fn page_verify(&self) -> Option<String> {
        let setting = self.row.page_verify.as_ref()?;
        let name = format::name(setting.description.as_deref()?);
        Some(match setting.page_verify()? {
            DatabasePropertyState::Checksum => t!("check.damaged_pages.page_verify.checksum", setting = name),
            _ => t!("check.damaged_pages.page_verify.weaker", setting = name),
        })
    }
}

impl<'a> Diagnosis for DamagedPagesDiagnosis<'a> {
    type Case<'s> = DamagedDatabase<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let damaged = scan.contribution(&self.0)?.filter(|database| !database.pages.is_empty());
        let found = damaged.map(|row| {
            let case = DamagedDatabase::of(row);
            Decision {
                subject_key: row.database.clone(),
                subject: Subject { kind: SubjectKind::Database, name: row.database.clone() },
                evidence: Evidence {
                    metrics: vec![number(key!("check.damaged_pages.metric.pages"), case.all as f64, Unit::Count)],
                    ..Default::default()
                },
                facts: Default::default(),
                rate_basis: Default::default(),
                tense: Tense::Current,
                case,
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
        Words {
            title: t!("check.damaged_pages.title", database = database.row.database.as_str(), n = n, count = &count),
            summary: database.summary(),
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

/// To the minute, by the clock of the server.
fn moment(at: &str) -> String {
    format::moment(&at.get(..16).unwrap_or(at).replace('T', " "))
}

/// As `DBCC` writes a page, file:page.
fn place(damaged: &SuspectPage) -> String {
    let (file, page) = damaged.place();
    format::name(&format!("{file}:{page}"))
}

/// With the last time that the server met it. A read of an older version didn't ask how long ago that was.
fn page(damaged: &SuspectPage) -> String {
    let page = place(damaged);
    let at = moment(&damaged.last_reported_time_without_offset);
    let at = match damaged.minutes_ago {
        Some(minutes) => {
            // The server counts whole minutes, so less than one is none.
            let ago = format::days(f64::from(minutes.max(1)) / 1_440.0);
            t!("check.damaged_pages.page.at", at = at, ago = ago)
        }
        None => at,
    };
    match damaged.damage {
        PageDamage::ReadFailed => t!("check.damaged_pages.page.read_failed", page = page, at = at),
        PageDamage::BadChecksum => t!("check.damaged_pages.page.bad_checksum", page = page, at = at),
        PageDamage::TornPage => t!("check.damaged_pages.page.torn", page = page, at = at),
    }
}

#[cfg(test)]
mod tests;
