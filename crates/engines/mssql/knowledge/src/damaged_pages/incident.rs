//! SQL Server found a page of a database damaged, and nobody has restored or repaired it since.
use super::DamagedDatabase;
use crate::{
    dataset::IncidentFamily,
    facts::MssqlFact,
    recorded_troubles::{RecordedCase, RecordedKind, RecordedWords, ShownByRow},
    suspect_pages::{SuspectPageRow, SuspectPageSample, SuspectPages},
};
use culprit_check_kit::incident_limit::{Extent, IncidentLimit};
use culprit_model::{
    derived_diagnosis::DerivedClaimKind,
    i18n::{MessageValue, ReportText},
    message, t,
};
use culprit_protocol::{
    derived_diagnosis::explanation::IncidentExplanation,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::{Asks, First, Opener},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// All damaged pages of a database are one trouble.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct DamagedData {
    pub database: String,
}

impl RecordedCase for DamagedData {
    type Seen = SuspectPageSample;
    /// Its read comes every 15 minutes, not every five as most others do. So the case can open and end that much later than
    /// the server's list changed, and later still if the server was too busy for the read.
    const KIND: RecordedKind<Self> = RecordedKind {
        of: TroubleOf::Database,
        opened_by: &[Opener::Read(
            <SuspectPages as crate::reads::DeclaredRecipe>::RECIPE.id.name(),
            First::All("One row counts all pages of the database, and names those that failed last."),
        )],
        asks: Asks::OwnReport,
        // Also if nobody has met it for months.
        limit: IncidentLimit::Once("a page stays damaged until somebody restores or repairs it"),
        responsible: crate::who::DAMAGED_PAGES,
        names: &[],
        // A page that was restored, repaired or deallocated has another status, or its row is gone.
        // https://learn.microsoft.com/sql/relational-databases/backup-restore/manage-the-suspect-pages-table-sql-server
        over: IncidentRecovery::Listed(AfterRestart::GoesOn),
        shown_by: |sample| {
            let damaged = sample.row.active_rows.get();
            (damaged > 0).then(|| Extent::times(damaged))
        },
        words: RecordedWords::ItsReport {
            title: |case| {
                message!("incident.mssql.damaged_pages.title", database = MessageValue::name(case.database.as_str()))
            },
        },
    };
    const FAMILY: Option<IncidentFamily> = Some(IncidentFamily::DamagedPages);

    fn is_valid(&self) -> bool {
        !self.database.trim().is_empty() && self.database.len() <= 2048
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![&self.database])
    }
}

impl ShownByRow for DamagedData {
    fn row<Request, Source, Row>(fact: &MssqlFact<Request, Source, Row>) -> Option<&SuspectPageSample> {
        if let MssqlFact::SuspectPages(sample) = fact { Some(sample) } else { None }
    }

    fn kept(sample: &SuspectPageSample) -> Option<Self> {
        Some(Self { database: sample.row.database.clone() })
    }

    fn is_over(sample: &SuspectPageSample) -> bool {
        sample.row.active_rows.get() == 0
    }
}

/// An incident says the same about the pages as the finding, and which of them it didn't begin with.
pub(crate) fn explain(row: &SuspectPageRow, opened: Option<&SuspectPageRow>) -> IncidentExplanation {
    let summary = ReportText::worded(|| DamagedDatabase::of(row).since(opened).summary());
    let [fix, verify] =
        [ReportText::worded(|| t!("check.damaged_pages.fix")), ReportText::worded(|| t!("check.damaged_pages.verify"))];
    let mut explanation = IncidentExplanation::words(DerivedClaimKind::Observed, &summary, &fix, &verify);
    explanation.add_limitation(message!("check.damaged_pages.limit"));
    explanation
}
