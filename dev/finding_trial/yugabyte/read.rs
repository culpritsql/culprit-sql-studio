//! Sequences that hand out one value at a time. Each new value then costs a request to the node that has the sequence.
//! <https://docs.yugabyte.com/stable/api/ysql/exprs/sequence_functions/func_nextval/>
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::{Answers, row};
use crate::{
    YugabyteCheck,
    evidence::YugabyteFact,
    family::{declared::Recipe, rights::OPEN},
    own_scans::NodeAnalysis,
    reads::{
        NOT_MEASURED,
        declaration::{Asked, DeclaredRecipe, ListRead, PAGES, Whose, WithoutRows},
        native::{invalid, text},
    },
};
use culprit_check_kit::{
    Applicability, CheckDecl, CheckText, Contributed, Decision, Diagnosis, Evidence, Scan, Tense, Verdict, Wording,
    Words, evidence::requirements::Requirement,
};
use culprit_model::{
    EngineId, EngineOwners, Fix, MeasurementScope, Result, SectionProvenance, Severity, Source,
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
    text_query::{ArrayParameter, Row},
};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use ts_rs::TS;

const SOURCE: Source = Source { name: "uncached-sequences", reads: Source::BY_NAME, delivers: &[], needs: OPEN };

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
#[serde(deny_unknown_fields)]
pub struct YsqlUncachedSequence {
    pub schema: String,
    pub sequence: String,
}

impl ReadRow for YsqlUncachedSequence {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.schema, &self.sequence))
            .map(|bytes| digest(&bytes))
            .map_err(|_| locate_error!(invalid()))
    }

    fn is_valid(&self) -> bool {
        [&self.schema, &self.sequence].into_iter().all(|name| !name.is_empty() && name.len() <= 2048)
    }
}

impl CheckedRow for YsqlUncachedSequence {
    const SOURCE: &'static Source = &SOURCE;
    fn subject_key(&self) -> String {
        format!("{}.{}", self.schema, self.sequence)
    }
}

pub struct UncachedSequences;

impl DeclaredRecipe for UncachedSequences {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.uncached-sequences"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(NOT_MEASURED),
        on_standby: OnStandby::Answers,
        sources: &[SOURCE.name],
        limit: PAGES,
        rights: OPEN,
    };
    const READ_BY: ScanUse<NodeAnalysis> =
        ScanUse::Read(NodeAnalysis::TheRowItself(CheckedRows::of::<YsqlUncachedSequence>()));

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let sequence = |name| row(&[("schema_name", Some("public")), ("sequence_name", Some(name))]);
        vec![
            Answers::default()
                .to(["FROM pg_catalog.pg_sequence q"], [sequence("invoices_id_seq"), sequence("orders_id_seq")]),
        ]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "sequence": "orders_id_seq" })
    }
}

impl ListRead for UncachedSequences {
    type Row = YsqlUncachedSequence;
    const WHOSE: Whose = Whose::Database;
    const WITHOUT_ROWS: WithoutRows = WithoutRows::NoneThere;
    const ALL_ROWS: Option<fn(&Row) -> Result<u64>> = None;

    fn sql(asked: &Asked<'_>) -> Result<String> {
        Ok(format!(
            "SELECT /* culprit */ n.nspname AS schema_name, c.relname AS sequence_name
 FROM pg_catalog.pg_sequence q JOIN pg_catalog.pg_class c ON c.oid = q.seqrelid
 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
 WHERE q.seqcache = 1 ORDER BY n.nspname, c.relname LIMIT {}",
            asked.rows
        ))
    }

    fn parameter() -> Option<ArrayParameter> {
        None
    }

    fn decode(row: &Row, _: &Asked<'_>) -> Result<YsqlUncachedSequence> {
        let sequence =
            YsqlUncachedSequence { schema: text(row, "schema_name")?, sequence: text(row, "sequence_name")? };
        sequence.is_valid().then_some(sequence).ok_or_else(|| locate_error!(invalid()))
    }
}

const ENGINES: &[EngineId] = &[crate::ID];

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| CheckDecl {
    applicability: Applicability::Engines(ENGINES),
    dashboard_slot: Some(DashboardSignalSlot::OperationalHealth),
    ..CheckDecl::new(
        YugabyteCheck::UncachedSequences,
        Category::Maintenance,
        Responsibility::ItsSubject,
        &[Requirement::Source(SOURCE.name)],
        || CheckText {
            title: t!("check.yugabyte.uncached_sequences.info.title"),
            description: t!("check.yugabyte.uncached_sequences.info.description"),
        },
    )
});

pub struct UncachedSequencesDiagnosis<'a>(Contributed<Vec<&'a YsqlUncachedSequence>>);

impl<'a> UncachedSequencesDiagnosis<'a> {
    pub fn bind<Read>(origin: SectionProvenance, observed: &[&'a YugabyteFact<Read>]) -> Self {
        let sequences = observed.iter().filter_map(|fact| match fact {
            YugabyteFact::YsqlUncachedSequence(sequence) => Some(&**sequence),
            _ => None,
        });
        Self(Contributed::new(origin, sequences.collect()))
    }
}

impl<'a> Diagnosis for UncachedSequencesDiagnosis<'a> {
    type Case<'s> = &'a YsqlUncachedSequence;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let found = scan.contribution(&self.0)?.iter().map(|&sequence| Decision {
            subject_key: sequence.subject_key(),
            subject: Subject { kind: SubjectKind::Table, name: sequence.subject_key() },
            evidence: Evidence::default(),
            facts: Default::default(),
            rate_basis: Default::default(),
            tense: Tense::Current,
            case: sequence,
        });
        Ok(found.collect())
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: Category::Maintenance,
            severity: Severity::Low,
            confidence: Confidence::High,
            actionability: Actionability::NeedsAttention,
        }
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        let sequence = format::name(&case.subject_key());
        Words {
            title: t!("check.yugabyte.uncached_sequences.title", sequence = &sequence),
            summary: t!("check.yugabyte.uncached_sequences.summary", sequence = &sequence),
            fix: Some(Fix {
                summary: t!("check.yugabyte.uncached_sequences.fix", sequence = &sequence),
                sql: None,
                cost: None,
            }),
            verify: vec![t!("check.yugabyte.uncached_sequences.verify")],
            impact_label: t!("check.yugabyte.uncached_sequences.impact"),
            ..Default::default()
        }
    }
}

culprit_check_kit::diagnose!(UncachedSequencesDiagnosis<'_>);

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings};

    #[test]
    fn a_sequence_without_a_cache_is_named_with_its_schema() {
        let orders = YsqlUncachedSequence { schema: "public".into(), sequence: "orders_id_seq".into() };
        assert!(orders.is_valid());
        assert!(!YsqlUncachedSequence { sequence: String::new(), ..orders.clone() }.is_valid());
        let orders = YugabyteFact::<()>::YsqlUncachedSequence(Box::new(orders));
        let fixture = ScanFixture::shipped(&culprit_yugabyte_portable::PROFILE).admit();
        let bound = UncachedSequencesDiagnosis::bind(fixture.origin(), &[&orders]);
        let found = findings(&fixture, &bound);
        assert!(found[0].title.contains("public.orders_id_seq"), "{}", found[0].title);
        assert_reports("uncached-sequences:public.orders_id_seq", Severity::Low, found);
    }
}
