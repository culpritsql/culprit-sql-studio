//! Into how many pieces the transaction log is cut. A log that grew in many small steps has thousands of them, and SQL
//! Server goes through the whole list when it recovers or restores the database.
//! <https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-db-log-info-transact-sql>
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    MssqlCheck,
    capture_recipes::{CaptureLimit, limits},
    dataset::DatabaseAnalysis,
    platform::BOXED_EDITIONS,
    reads::{
        Asked, CheckedRow, CheckedRows, Cost, DatasetRead, DeclaredRecipe, Found, OnStandby, PointRead, Process, Proof,
        ReadId, ReadRow, Recipe, Repeats, Saved, Shared, Texts, WithoutRights, one_statement,
    },
    rights,
    row::{NativeRow, RowError, code, integer, invalid_data, optional_integer, text},
    safety::{Admission, DeclaredSql, Owner},
    session::SqlServerSession,
    subject::DatabaseAuthority,
};
use culprit_check_kit::{
    Applicability, CheckDecl, CheckText, Contributed, Decision, Diagnosis, Evidence, Scan, Tense, Verdict, Wording,
    Words, evidence::requirements::Requirement, workload_finding::number,
};
use culprit_model::{
    Counter, Fix, MeasurementScope, Result, SectionProvenance, Severity, Source, Unit,
    finding::{Actionability, Category, Confidence, DashboardSignalSlot, Subject, SubjectKind},
    format, key, message, t,
};
use culprit_protocol::{
    RecipePurpose, derived_diagnosis::responsibility::Responsibility, recipes::RecipeSubject, saved_scan::ScanUse,
};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use ts_rs::TS;

/// Microsoft calls a few hundred normal and several thousand too many.
const MANY: u64 = 5_000;
const PAGE_BYTES: u64 = 8 * 1024;

const SOURCE: Source = Source {
    name: "log-pieces",
    reads: Source::BY_NAME,
    delivers: &[],
    needs: rights::BOXED_STATE.named,
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct LogPieces {
    pub database: String,
    pub database_id: u32,
    pub pieces: Counter,
    /// The smallest step by which a file of the log grows. `None` if every file grows by a part of its size.
    pub smallest_step_bytes: Option<Counter>,
}

impl ReadRow for LogPieces {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        Ok(self.database_id.to_string())
    }

    fn is_valid(&self) -> bool {
        self.database_id > 0 && !self.database.is_empty()
    }
}

impl CheckedRow for LogPieces {
    const SOURCE: &'static Source = &SOURCE;
    fn subject_key(&self) -> String {
        self.database.clone()
    }
}

pub struct LogPiecesRead;

impl DeclaredRecipe for LogPiecesRead {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.log-pieces"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: BOXED_EDITIONS,
        rights: rights::BOXED_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(limits::catalog),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::EverySeconds(86_400),
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::LocalDatabase]),
            statements: |_, _| Ok(vec![SQL.to_owned()]),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![vec![(&["sys.dm_db_log_info"], vec![recorded(12_000)])]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "database": "shop", "pieces": "12000", "smallest_step_bytes": "1048576" })
    }
}

impl DatasetRead for LogPiecesRead {
    type Row = LogPieces;
    const SAVED: Saved = Saved { source: SOURCE.name, capture: "log-piece-state", process: Process::IfKnown };
    const READ_BY: ScanUse<DatabaseAnalysis> =
        ScanUse::Read(DatabaseAnalysis::TheRowItself(CheckedRows::of::<LogPieces>()));
}

#[async_trait::async_trait]
impl PointRead for LogPiecesRead {
    const PROOF: Proof = Proof::Database(DatabaseAuthority::LocalDatabase);
    async fn rows<S: SqlServerSession>(io: &mut S, asked: &Asked<'_>) -> Result<Option<Found<LogPieces>>> {
        one_statement(io, asked, SQL, decode).await
    }
}

const SQL: &str = "SELECT /* culprit */ TOP (@P1) DB_ID() AS database_id,DB_NAME() AS database_name,
 (SELECT COUNT_BIG(*) FROM sys.dm_db_log_info(DB_ID())) AS pieces,
 (SELECT MIN(growth) FROM sys.database_files WHERE type=1 AND is_percent_growth=0) AS smallest_step_pages
OPTION(MAXDOP 1)";

fn decode(row: &NativeRow) -> Result<LogPieces, RowError> {
    let step = optional_integer(row, "smallest_step_pages")?.map(|pages| Counter::new(pages as u64 * PAGE_BYTES));
    let read = LogPieces {
        database: text(row, "database_name")?,
        database_id: code(row, "database_id")?,
        pieces: Counter::new(integer(row, "pieces")? as u64),
        smallest_step_bytes: step,
    };
    if read.is_valid() { Ok(read) } else { Err(invalid_data().into()) }
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        MssqlCheck::LogPieces,
        Category::Maintenance,
        Responsibility::Nobody { reason: || message!("check.mssql.log_pieces.who") },
        &[Requirement::Source(SOURCE.name)],
        || CheckText { title: t!("check.mssql.log_pieces.info.title"), description: t!("check.mssql.log_pieces.info.description") },
    );
    declaration.applicability = Applicability::Engines(crate::APPLICABLE_ENGINES);
    declaration.dashboard_slot = Some(DashboardSignalSlot::OperationalHealth);
    declaration
});

pub struct LogPiecesDiagnosis<'a>(Contributed<Option<&'a LogPieces>>);

impl<'a> LogPiecesDiagnosis<'a> {
    pub fn bind(origin: SectionProvenance, read: Option<&'a LogPieces>) -> Self {
        Self(Contributed::new(origin, read))
    }
}

impl<'a> Diagnosis for LogPiecesDiagnosis<'a> {
    type Case<'s> = &'a LogPieces;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let many = scan.contribution(&self.0)?.filter(|read| read.pieces.get() >= MANY);
        let found = many.map(|read| Decision {
            subject_key: read.subject_key(),
            subject: Subject { kind: SubjectKind::Database, name: read.database.clone() },
            evidence: Evidence {
                metrics: vec![number(key!("check.mssql.log_pieces.metric.pieces"), read.pieces.get() as f64, Unit::Count)],
                ..Default::default()
            },
            facts: Default::default(),
            rate_basis: Default::default(),
            tense: Tense::Current,
            case: read,
        });
        Ok(found.into_iter().collect())
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: Category::Maintenance,
            severity: Severity::Medium,
            confidence: Confidence::High,
            actionability: Actionability::NeedsAttention,
        }
    }

    fn word(&self, _: &Wording<'_>, read: &Self::Case<'_>) -> Words {
        let count = format::count(read.pieces.get() as f64);
        let mut summary = vec![t!("check.mssql.log_pieces.summary", count = &count)];
        if let Some(step) = &read.smallest_step_bytes {
            summary.push(t!("check.mssql.log_pieces.summary.step", step = format::bytes(step.get() as f64)));
        }
        Words {
            title: t!("check.mssql.log_pieces.title", database = &read.database, count = &count),
            summary: summary.join(" "),
            fix: Some(Fix { summary: t!("check.mssql.log_pieces.fix"), sql: None, cost: None }),
            verify: vec![t!("check.mssql.log_pieces.verify")],
            impact_label: t!("check.mssql.log_pieces.impact", count = &count),
            metric_labels: vec![t!("check.mssql.log_pieces.metric.pieces")],
            ..Default::default()
        }
    }
}

culprit_check_kit::diagnose!(LogPiecesDiagnosis<'_>);

/// What the server answered.
#[cfg(any(test, feature = "native-test-support"))]
fn recorded(pieces: i64) -> NativeRow {
    use crate::row::Val;
    NativeRow::of(&[
        ("database_id", Val::Int(crate::reads::RECORDED_DATABASE)),
        ("database_name", Val::Text("shop".into())),
        ("pieces", Val::Int(pieces)),
        ("smallest_step_pages", Val::Int(128)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::{assert_reports, findings};

    fn found(pieces: i64) -> Vec<culprit_model::finding::Finding> {
        let read = decode(&recorded(pieces)).unwrap();
        let fixture = crate::tests::healthy().admit();
        findings(&fixture, &LogPiecesDiagnosis(fixture.contributed(Some(&read))))
    }

    #[test]
    fn a_log_in_thousands_of_pieces_is_named_with_the_step_that_it_grows_by() {
        let one = found(12_000);
        assert_eq!(one[0].title, "The log of shop is in 12K pieces");
        assert!(one[0].summary.contains("1.0 MB"), "{}", one[0].summary);
        assert_reports("log-pieces:shop", Severity::Medium, one);
        assert!(found(4_999).is_empty());
    }
}
