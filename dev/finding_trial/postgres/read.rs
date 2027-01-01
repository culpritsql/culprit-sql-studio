//! Published tables whose rows a subscriber can't identify. PostgreSQL refuses every UPDATE and DELETE on such a table.
//! <https://www.postgresql.org/docs/current/logical-replication-publication.html>
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::{Answers, row};
use crate::{
    PostgresCheck,
    facts::PostgresFact,
    family::{
        declared::Recipe,
        rights::OPEN,
        row_helpers::{integer, list, text},
    },
    instance::Metadata,
    own_scans::DatabaseAnalysis,
    reads::declaration::{DeclaredRecipe, ListRead, SHORT_LIST},
};
use culprit_check_kit::{
    Applicability, CheckDecl, CheckText, Contributed, Decision, Diagnosis, Evidence, Scan, Tense, Verdict, Wording,
    Words, evidence::requirements::Requirement,
};
use culprit_model::{
    EngineId, EngineOwners, Fix, GrammarProfile, MeasurementScope, Result, SectionProvenance, Severity, Source,
    error_detail::CollectionStop,
    finding::{Actionability, Category, Confidence, DashboardSignalSlot, Subject, SubjectKind},
    format, locate_error,
    plan::digest,
    t,
};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, CheckedRow, CheckedRows, OnStandby, ReadId, ReadRow, Repeats, Shared, Texts},
    derived_diagnosis::responsibility::Responsibility,
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    text_query::{LIST_SEPARATOR, Row},
};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use ts_rs::TS;

const SOURCE: Source =
    Source { name: "published-without-identity", reads: Source::BY_NAME, delivers: &[], needs: OPEN };

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
#[serde(deny_unknown_fields)]
pub struct PostgresUnidentifiedTable {
    pub database_oid: String,
    pub table_oid: String,
    pub schema: String,
    pub table: String,
    /// Those that publish its updates or its deletes.
    pub publications: Vec<String>,
}

impl ReadRow for PostgresUnidentifiedTable {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.database_oid, &self.table_oid))
            .map(|bytes| digest(&bytes))
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))
    }

    fn is_valid(&self) -> bool {
        let named = |name: &String| !name.is_empty() && name.len() <= 2048;
        [&self.database_oid, &self.table_oid].iter().all(|oid| oid.parse::<u32>().is_ok())
            && [&self.schema, &self.table].into_iter().all(named)
            && !self.publications.is_empty()
            && self.publications.iter().all(named)
    }
}

impl CheckedRow for PostgresUnidentifiedTable {
    const SOURCE: &'static Source = &SOURCE;
    fn subject_key(&self) -> String {
        format!("{}.{}", self.schema, self.table)
    }
}

pub struct PublishedWithoutIdentity;

impl DeclaredRecipe for PublishedWithoutIdentity {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.published-without-identity"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::EverySeconds(86_400),
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        sources: &[SOURCE.name],
        limit: SHORT_LIST,
        rights: OPEN,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> =
        ScanUse::Read(DatabaseAnalysis::TheRowItself(CheckedRows::of::<PostgresUnidentifiedTable>()));

    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        let table = |oid, name, publications| {
            row(&[
                ("table_oid", Some(oid)),
                ("schema_name", Some("public")),
                ("table_name", Some(name)),
                ("publications", Some(publications)),
            ])
        };
        let both = format!("archive{LIST_SEPARATOR}orders feed");
        Answers::default()
            .to(["FROM pg_publication p"], [table("17001", "events", "archive"), table("17002", "orders", &both)])
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "table": "orders", "publications": ["archive", "orders feed"] })
    }
}

impl ListRead for PublishedWithoutIdentity {
    type Row = PostgresUnidentifiedTable;

    fn sql(_: &Metadata, limit: usize) -> String {
        format!(
            "SELECT /* culprit */ c.oid::text AS table_oid, n.nspname AS schema_name, c.relname AS table_name,
 string_agg(p.pubname::text, '{LIST_SEPARATOR}' ORDER BY p.pubname) AS publications
 FROM pg_publication p JOIN pg_publication_tables t ON t.pubname = p.pubname
 JOIN pg_namespace n ON n.nspname = t.schemaname
 JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = t.tablename
 WHERE (p.pubupdate OR p.pubdelete) AND (c.relreplident = 'n' OR c.relreplident = 'd'
   AND NOT EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.oid AND i.indisprimary))
 GROUP BY c.oid, n.nspname, c.relname ORDER BY c.oid LIMIT {limit}"
        )
    }

    fn decode(row: &Row, server: &Metadata, _: &GrammarProfile) -> Result<PostgresUnidentifiedTable> {
        let table = PostgresUnidentifiedTable {
            database_oid: server.database_oid.to_string(),
            table_oid: integer(row, "table_oid")?.to_string(),
            schema: text(row, "schema_name")?,
            table: text(row, "table_name")?,
            publications: list(row, "publications"),
        };
        table.is_valid().then_some(table).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }
}

const ENGINES: &[EngineId] = &[crate::ID];

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| CheckDecl {
    applicability: Applicability::Engines(ENGINES),
    dashboard_slot: Some(DashboardSignalSlot::OperationalHealth),
    ..CheckDecl::new(
        PostgresCheck::PublishedWithoutIdentity,
        Category::Maintenance,
        Responsibility::ItsSubject,
        &[Requirement::Source(SOURCE.name)],
        || CheckText {
            title: t!("check.postgres.published_without_identity.info.title"),
            description: t!("check.postgres.published_without_identity.info.description"),
        },
    )
});

pub struct PublishedWithoutIdentityDiagnosis<'a>(Contributed<Vec<&'a PostgresUnidentifiedTable>>);

impl<'a> PublishedWithoutIdentityDiagnosis<'a> {
    pub fn bind<Point, Focus, Actor, Original, Conflicts, Replay>(
        origin: SectionProvenance,
        observed: &[&'a PostgresFact<Point, Focus, Actor, Original, Conflicts, Replay>],
    ) -> Self {
        let tables = observed.iter().filter_map(|fact| match fact {
            PostgresFact::PostgresUnidentifiedTable(table) => Some(&**table),
            _ => None,
        });
        Self(Contributed::new(origin, tables.collect()))
    }
}

impl<'a> Diagnosis for PublishedWithoutIdentityDiagnosis<'a> {
    type Case<'s> = &'a PostgresUnidentifiedTable;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let found = scan.contribution(&self.0)?.iter().map(|&table| Decision {
            subject_key: table.subject_key(),
            subject: Subject { kind: SubjectKind::Table, name: table.subject_key() },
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
        let publications: Vec<_> = case.publications.iter().map(|name| format::name(name)).collect();
        let (table, publications) = (case.subject_key(), format::list(&publications));
        Words {
            title: t!("check.postgres.published_without_identity.title", table = &table),
            summary: t!(
                "check.postgres.published_without_identity.summary",
                table = &table,
                publications = &publications
            ),
            fix: Some(Fix {
                summary: t!("check.postgres.published_without_identity.fix", table = &table),
                sql: None,
                cost: None,
            }),
            verify: vec![t!("check.postgres.published_without_identity.verify")],
            impact_label: t!("check.postgres.published_without_identity.impact"),
            ..Default::default()
        }
    }
}

culprit_check_kit::diagnose!(PublishedWithoutIdentityDiagnosis<'_>);

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings};

    #[test]
    fn a_table_is_named_with_the_publications_that_need_its_key() {
        let orders = PostgresUnidentifiedTable {
            database_oid: "16384".into(),
            table_oid: "17002".into(),
            schema: "public".into(),
            table: "orders".into(),
            publications: vec!["archive".into(), "orders feed".into()],
        };
        assert!(orders.is_valid());
        assert!(!PostgresUnidentifiedTable { publications: vec![], ..orders.clone() }.is_valid());
        let orders = PostgresFact::<(), (), (), (), (), ()>::PostgresUnidentifiedTable(Box::new(orders));
        let fixture = ScanFixture::shipped(&culprit_postgres_portable::PROFILE).admit();
        let bound = PublishedWithoutIdentityDiagnosis::bind(fixture.origin(), &[&orders]);
        let found = findings(&fixture, &bound);
        assert!(found[0].summary.contains("archive and orders feed"), "{}", found[0].summary);
        assert_reports("published-without-identity:public.orders", Severity::High, found);
    }
}
