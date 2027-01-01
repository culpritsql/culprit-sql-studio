//! Columns whose type is STRING. SQLite knows no such type and takes the values for numbers where it can, so '007' is kept as 7.
//! <https://www.sqlite.org/datatype3.html#determination_of_column_affinity>
use crate::{
    SqliteCheck,
    evidence::SqliteFact,
    label,
    own_scans::FileAnalysis,
    reads::{FileRead, Recipe},
    session::FileSession,
};
use culprit_check_kit::{
    Applicability, CheckDecl, CheckText, Contributed, Decision, Diagnosis, Evidence, Scan, Tense, Verdict, Wording,
    Words, evidence::requirements::Requirement,
};
use culprit_model::{
    EngineId, EngineOwners, Fix, MeasurementScope, Result, SectionProvenance, Severity, Source,
    finding::{Actionability, Category, Confidence, DashboardSignalSlot, Subject, SubjectKind},
    plan::digest,
    t,
};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, CheckedRow, CheckedRows, OnStandby, ReadId, ReadRow, Repeats, Shared, Texts},
    derived_diagnosis::responsibility::Responsibility,
    saved_scan::ScanUse,
};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use ts_rs::TS;

const SOURCE: Source = Source {
    name: "string-columns",
    reads: Source::BY_NAME,
    delivers: &[],
    needs: &[],
};

const STRING_COLUMNS: &str = "/* culprit */ SELECT m.name,p.name FROM main.sqlite_schema m
 JOIN pragma_table_list t ON t.schema='main' AND t.name=m.name
 JOIN pragma_table_xinfo(CASE WHEN t.type='virtual' THEN NULL ELSE m.name END) p
 WHERE m.type='table' AND (upper(p.type)='STRING' OR upper(p.type) GLOB 'STRING(*') ORDER BY m.name,p.cid";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct StringColumn {
    pub table: String,
    pub column: String,
}

impl ReadRow for StringColumn {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.table, &self.column)).map(|bytes| digest(&bytes)).map_err(|_| crate::invalid())
    }

    fn is_valid(&self) -> bool {
        label(&self.table) && label(&self.column)
    }
}

impl CheckedRow for StringColumn {
    const SOURCE: &'static Source = &SOURCE;
    fn subject_key(&self) -> String {
        format!("{}.{}", self.table, self.column)
    }
}

pub struct StringColumns;

impl FileRead for StringColumns {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("sqlite.string-columns"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::EverySeconds(86_400),
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        source: SOURCE.name,
        max_rows: 10_000,
        sql: &[STRING_COLUMNS],
    };
    type Row = StringColumn;
    const READ_BY: ScanUse<FileAnalysis> = ScanUse::Read(FileAnalysis::TheRowItself(CheckedRows::of::<StringColumn>()));

    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<StringColumn>>> {
        let rows = file.query(STRING_COLUMNS, &[])?.into_iter().map(|row| {
            let Ok([Some(table), Some(column)]) = <[_; 2]>::try_from(row) else { return Err(crate::invalid()) };
            Ok(StringColumn { table, column })
        });
        rows.collect::<Result<_>>().map(Some)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str =
        "CREATE TABLE customers(id INTEGER PRIMARY KEY, zip STRING, phone string(20), name TEXT);";
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "table": "customers", "column": "phone" })
    }
}

const ENGINES: &[EngineId] = &[crate::ID];

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| CheckDecl {
    applicability: Applicability::Engines(ENGINES),
    dashboard_slot: Some(DashboardSignalSlot::OperationalHealth),
    ..CheckDecl::new(
        SqliteCheck::StringColumns,
        Category::Maintenance,
        Responsibility::ItsSubject,
        &[Requirement::Source(SOURCE.name)],
        || CheckText {
            title: t!("check.sqlite.string_columns.info.title"),
            description: t!("check.sqlite.string_columns.info.description"),
        },
    )
});

pub struct StringColumnsDiagnosis<'a>(Contributed<Vec<&'a StringColumn>>);

impl<'a> StringColumnsDiagnosis<'a> {
    pub fn bind(origin: SectionProvenance, observed: &[&'a SqliteFact]) -> Self {
        let columns =
            observed.iter().filter_map(|fact| if let SqliteFact::StringColumn(row) = fact { Some(&**row) } else { None });
        Self(Contributed::new(origin, columns.collect()))
    }
}

impl<'a> Diagnosis for StringColumnsDiagnosis<'a> {
    type Case<'s> = &'a StringColumn;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let found = scan.contribution(&self.0)?.iter().map(|&column| Decision {
            subject_key: column.subject_key(),
            subject: Subject { kind: SubjectKind::Table, name: column.table.clone() },
            evidence: Evidence::default(),
            facts: Default::default(),
            rate_basis: Default::default(),
            tense: Tense::Current,
            case: column,
        });
        Ok(found.collect())
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: Category::Maintenance,
            severity: Severity::Medium,
            confidence: Confidence::High,
            actionability: Actionability::NeedsAttention,
        }
    }

    fn word(&self, _: &Wording<'_>, column: &Self::Case<'_>) -> Words {
        let StringColumn { table, column } = column;
        Words {
            title: t!("check.sqlite.string_columns.title", table = table, column = column),
            summary: t!("check.sqlite.string_columns.summary", column = column),
            fix: Some(Fix {
                summary: t!("check.sqlite.string_columns.fix", table = table, column = column),
                sql: None,
                cost: None,
            }),
            verify: vec![t!("check.sqlite.string_columns.verify")],
            impact_label: t!("check.sqlite.string_columns.impact"),
            ..Default::default()
        }
    }
}

culprit_check_kit::diagnose!(StringColumnsDiagnosis<'_>);

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings};

    #[test]
    fn a_column_of_an_unknown_type_is_named_with_what_happens_to_its_values() {
        let zip = StringColumn { table: "customers".into(), column: "zip".into() };
        let found = SqliteFact::StringColumn(Box::new(zip));
        let fixture = ScanFixture::shipped(&culprit_sqlite_portable::PROFILE).admit();
        let found = findings(&fixture, &StringColumnsDiagnosis::bind(fixture.origin(), &[&found]));
        assert!(found[0].summary.contains("007"), "{}", found[0].summary);
        assert_reports("string-columns:customers.zip", Severity::Medium, found);
    }
}
