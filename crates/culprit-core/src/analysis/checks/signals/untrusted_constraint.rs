//! SQL Server untrusted/disabled constraints and PostgreSQL/YSQL deferred validation. Native YSQL findings describe
//! unvalidated data without assuming PostgreSQL planner or lock behavior.

use super::*;
use crate::analysis::checks::pressure::kit;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, Scan, Verdict, Wording, Words,
    evidence::Requirement,
};
use culprit_model::{CheckId, Engine, FindingFacts, Result, finding::Actionability};
use std::sync::LazyLock;

const ID: &str = "untrusted-constraint";
const METRIC: &str = crate::key!("check.untrusted_constraint.metric.constraints");

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Maintenance);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().untrusted_or_query_family);
    declaration.requires = &[Requirement::Source(crate::source_id::CONSTRAINTS)];
    declaration
});

pub(crate) struct UntrustedConstraintDiagnosis;

impl Diagnosis for UntrustedConstraintDiagnosis {
    type Case<'s> = UntrustedTable<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let exclusion_on = fields
            .settings
            .iter()
            .find(|setting| setting.name.eq_ignore_ascii_case("constraint_exclusion"))
            .is_some_and(|setting| crate::analysis::config::is_on(&setting.value));
        Ok(tables_with_untrusted_constraints(&fields.constraints, scan.engine(), exclusion_on)
            .into_iter()
            .map(decision)
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, context: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, |parts| context.qualified_name(parts), |name| context.quote_identifier(name))
    }
}

culprit_check_kit::diagnose!(UntrustedConstraintDiagnosis);

pub fn untrusted_constraint_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.untrusted_constraint.info.title"),
        category: Category::Maintenance,
        engines: engines.where_supported(|s| s.untrusted_or_query_family),
        requires: vec![],
        description: t!("check.untrusted_constraint.info.description"),
    }
}

check!(
    UntrustedConstraintCheck: untrusted_constraint_info, select = roster,
    decide = untrusted_tables, policy = admitted,
    render = untrusted_constraint_finding,
    case<'s> = UntrustedTable<'s>,
    evidence = &[Evidence::Source(crate::source_id::CONSTRAINTS)],
);

/// A table's constraints the engine doesn't vouch for the existing rows of.
pub struct UntrustedTable<'s> {
    engine_handle: Engine,
    schema: String,
    table: String,
    list: Vec<&'s ConstraintIssue>,
    /// How many are switched off altogether (SQL Server).
    disabled: usize,
    engine: Unvalidated,
}

/// What an unvalidated constraint means on this engine.
#[derive(Clone, Copy, PartialEq)]
pub enum Unvalidated {
    /// SQL Server doesn't trust it: its optimizer skips nothing on its account.
    Untrusted,
    /// YugabyteDB checks new rows but not the old ones; nothing is said of its planner.
    Deferred,
    /// PostgreSQL's planner reads CHECK constraints here (constraint exclusion): on an inheritance child, or everywhere
    /// with constraint_exclusion = on.
    PlannerReads { inheritance_child: bool },
    /// PostgreSQL's planner doesn't read them here: it is about the data, and often deliberate.
    DataOnly,
}

fn untrusted_tables(snapshot: &Snapshot, access: EngineAccess) -> Vec<UntrustedTable<'_>> {
    let exclusion_on =
        snapshot.setting("constraint_exclusion").is_some_and(|setting| crate::analysis::config::is_on(&setting.value));
    tables_with_untrusted_constraints(
        &snapshot.constraints,
        access.resolved().expect("check access is admitted"),
        exclusion_on,
    )
}

fn tables_with_untrusted_constraints(
    constraints: &[ConstraintIssue],
    engine_handle: Engine,
    exclusion_on: bool,
) -> Vec<UntrustedTable<'_>> {
    let mut by_table: BTreeMap<(String, String), Vec<&ConstraintIssue>> = BTreeMap::new();
    for c in constraints {
        by_table.entry((c.schema.clone(), c.table.clone())).or_default().push(c);
    }
    by_table
        .into_iter()
        .map(|((schema, table), list)| {
            let engine = match engine_handle.spec().constraint_validation() {
                crate::engines::ConstraintValidation::OptimizerTrust => Unvalidated::Untrusted,
                crate::engines::ConstraintValidation::Deferred => Unvalidated::Deferred,
                crate::engines::ConstraintValidation::CheckExclusion
                    if exclusion_on || list.iter().any(|constraint| constraint.inheritance_child) =>
                {
                    Unvalidated::PlannerReads { inheritance_child: list.iter().any(|c| c.inheritance_child) }
                }
                _ => Unvalidated::DataOnly,
            };
            let disabled = list.iter().filter(|c| c.disabled).count();
            UntrustedTable { engine_handle, schema, table, list, disabled, engine }
        })
        .collect()
}

fn verdict(case: &UntrustedTable<'_>) -> Verdict {
    Verdict {
        severity: if case.disabled > 0 { Severity::Medium } else { Severity::Low },
        confidence: Confidence::High,
        actionability: Actionability::OptionalImprovement,
        category: Category::Maintenance,
    }
}

fn decision(case: UntrustedTable<'_>) -> Decision<UntrustedTable<'_>> {
    use culprit_model::finding::CatalogObjectRef;
    let name = format!("{}.{}", case.schema, case.table);
    let mut catalog_refs = vec![CatalogObjectRef::Table { schema: case.schema.clone(), table: case.table.clone() }];
    catalog_refs.extend(case.list.iter().map(|constraint| CatalogObjectRef::Constraint {
        schema: constraint.schema.clone(),
        table: constraint.table.clone(),
        name: constraint.name.clone(),
    }));
    Decision {
        subject_key: name.clone(),
        subject: subject(SubjectKind::Table, name),
        evidence: CheckEvidence {
            metrics: vec![kit::number(METRIC, case.list.len() as f64, Unit::Count)],
            ..Default::default()
        },
        facts: FindingFacts { catalog_refs, ..Default::default() },
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

fn words(case: &UntrustedTable<'_>, qualified: impl Fn(&[&str]) -> String, quote: impl Fn(&str) -> String) -> Words {
    let UntrustedTable { schema, table, list, disabled, engine, .. } = case;
    let kind = |c: &ConstraintIssue| match c.kind {
        ConstraintKind::ForeignKey => "foreign_key",
        ConstraintKind::Check => "check",
    };
    let count = list.len().to_string();
    let mssql = *engine == Unvalidated::Untrusted;
    let ysql = *engine == Unvalidated::Deferred;
    let title = match (list.as_slice(), mssql) {
        ([one], _) if one.disabled => {
            t!(
                "check.untrusted_constraint.title.switched_off",
                kind = kind(one),
                name = &one.name,
                table = table.as_str()
            )
        }
        ([one], true) => {
            t!("check.untrusted_constraint.title.untrusted", kind = kind(one), name = &one.name, table = table.as_str())
        }
        ([one], false) if ysql => {
            t!("check.untrusted_constraint.title.deferred", kind = kind(one), name = &one.name, table = table.as_str())
        }
        ([one], false) => t!("check.untrusted_constraint.title.not_valid", name = &one.name, table = table.as_str()),
        (_, true) => t!("check.untrusted_constraint.title.untrusted_many", count = &count, table = table.as_str()),
        (_, false) if ysql => {
            t!("check.untrusted_constraint.title.deferred_many", count = &count, table = table.as_str())
        }
        (_, false) => t!("check.untrusted_constraint.title.not_valid_many", count = &count, table = table.as_str()),
    };
    let names = format::list(&list.iter().map(|c| c.name.clone()).collect::<Vec<_>>());
    let n = list.len();
    let summary = match engine {
        Unvalidated::Untrusted => {
            let mut summary = vec![t!("check.untrusted_constraint.summary.nocheck", names = &names, n = n)];
            if *disabled > 0 {
                summary.push(t!("check.untrusted_constraint.summary.switched_off"));
            }
            summary.join(" ")
        }
        Unvalidated::Deferred => t!("check.untrusted_constraint.summary.deferred", names = &names, n = n),
        Unvalidated::PlannerReads { inheritance_child: true } => {
            t!("check.untrusted_constraint.summary.planner_child", names = &names, n = n)
        }
        Unvalidated::PlannerReads { inheritance_child: false } => {
            t!("check.untrusted_constraint.summary.planner_on", names = &names, n = n)
        }
        // The planner reads CHECK constraints only on inheritance children (constraint_exclusion = partition, the
        // default): here a NOT VALID one is about the data, and often deliberate.
        Unvalidated::DataOnly => t!("check.untrusted_constraint.summary.data_only", names = &names, n = n),
    };
    let impact_label = if ysql {
        t!("check.untrusted_constraint.impact.not_validated", n = n, count = &count)
    } else {
        t!("check.untrusted_constraint.impact.untrusted", n = n, count = &count)
    };
    let target = qualified(&[schema, table]);
    let fix = Some(if mssql {
        Fix {
            summary: t!("check.untrusted_constraint.fix.check", n = n),
            sql: Some(
                list.iter()
                    .map(|c| format!("ALTER TABLE {target} WITH CHECK CHECK CONSTRAINT {};", quote(&c.name)))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            cost: Some(t!("check.untrusted_constraint.fix.cost_reads")),
        }
    } else {
        Fix {
            summary: if ysql {
                t!("check.untrusted_constraint.fix.validate_ysql")
            } else {
                t!("check.untrusted_constraint.fix.validate")
            },
            sql: Some(
                list.iter()
                    .map(|c| format!("ALTER TABLE {target} VALIDATE CONSTRAINT {};", quote(&c.name)))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            cost: Some(if ysql {
                t!("check.untrusted_constraint.fix.cost_ysql")
            } else {
                t!("check.untrusted_constraint.fix.cost_reads")
            }),
        }
    });
    Words {
        title,
        summary,
        impact_label,
        fix,
        verify: vec![t!("check.untrusted_constraint.verify")],
        metric_labels: vec![crate::i18n::t(METRIC, &[])],
        ..Default::default()
    }
}

fn untrusted_constraint_finding(_: &Snapshot, case: UntrustedTable<'_>) -> Finding {
    let verdict = verdict(&case);
    let dialect = case.engine_handle.dialect();
    let words = words(&case, |parts| dialect.qualified(parts), |name| dialect.quote(name));
    kit::legacy(&DECLARATION, decision(case), verdict, words)
}
