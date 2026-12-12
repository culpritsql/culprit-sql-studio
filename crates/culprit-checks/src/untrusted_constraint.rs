//! Interpret recorded validation state with the admitted constraint policy and quoting rules.

use std::collections::BTreeMap;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence as CheckEvidence, MetricEvidence, MetricValue,
    Scan, Verdict, Wording, Words, evidence::Requirement,
};
use culprit_model::catalog::{ConstraintIssue, ConstraintKind};
use culprit_model::finding::{Actionability, Category, Confidence, Subject, SubjectKind};
use culprit_model::{
    CheckId, ConstraintValidation, Engine, FindingFacts, Fix, MetricKey, Result, Severity, Unit, format, key, t,
};

const METRIC: &str = key!("check.untrusted_constraint.metric.constraints");

fn declaration(id: CheckId) -> CheckDecl {
    let mut declaration = CheckDecl::new(id, Category::Maintenance);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().untrusted_or_query_family);
    declaration.requires = &[Requirement::Source("constraints")];
    declaration
}

pub struct UntrustedConstraintDiagnosis {
    declaration: CheckDecl,
    exclusion_on: Contributed<bool>,
}

impl UntrustedConstraintDiagnosis {
    pub fn bind(id: CheckId, exclusion_on: Contributed<bool>) -> Self {
        Self { declaration: declaration(id), exclusion_on }
    }
}

impl Diagnosis for UntrustedConstraintDiagnosis {
    type Case<'s> = UntrustedTable<'s>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let exclusion_on = *scan.contribution(&self.exclusion_on)?;
        Ok(tables_with_untrusted_constraints(&fields.constraints, scan.engine(), exclusion_on)
            .into_iter()
            .map(decision)
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, context: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, context.profile())
    }
}

culprit_check_kit::diagnose!(UntrustedConstraintDiagnosis);

/// A table's constraints the engine doesn't vouch for the existing rows of.
pub struct UntrustedTable<'s> {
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
                ConstraintValidation::OptimizerTrust => Unvalidated::Untrusted,
                ConstraintValidation::Deferred => Unvalidated::Deferred,
                ConstraintValidation::CheckExclusion
                    if exclusion_on || list.iter().any(|constraint| constraint.inheritance_child) =>
                {
                    Unvalidated::PlannerReads { inheritance_child: list.iter().any(|c| c.inheritance_child) }
                }
                _ => Unvalidated::DataOnly,
            };
            let disabled = list.iter().filter(|c| c.disabled).count();
            UntrustedTable { schema, table, list, disabled, engine }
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
        subject: Subject { kind: SubjectKind::Table, name },
        evidence: CheckEvidence {
            metrics: vec![MetricEvidence {
                key: Some(MetricKey::parse(METRIC).expect("declared check metric")),
                value: MetricValue::Number { value: case.list.len() as f64, unit: Unit::Count },
            }],
            ..Default::default()
        },
        facts: FindingFacts { catalog_refs, ..Default::default() },
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

fn validation_sql(case: &UntrustedTable<'_>, profile: &culprit_model::Profile) -> Option<culprit_model::SuggestedSql> {
    use culprit_model::{AdviceIdentifierQuote::Engine, AdviceSql, SuggestedSql};
    let syntax = profile.dialect().advice_syntax()?;
    let (alter_table, validate) = syntax.validate_constraint?;
    let statements = case.list.iter().map(|constraint| {
        let mut statement = AdviceSql::builder();
        statement
            .fragment(alter_table)
            .qualified_relation(
                &[&case.schema, &case.table],
                syntax,
                profile.grammar(),
                profile.plan.plan_ident_keep_parts,
                Engine,
            )
            .fragment(validate)
            .schema_object(&constraint.name, Engine)
            .fragment(syntax.semicolon);
        statement.build()
    });
    AdviceSql::join(statements, syntax.newline).map(SuggestedSql::advice)
}

fn words(case: &UntrustedTable<'_>, profile: &culprit_model::Profile) -> Words {
    let UntrustedTable { table, list, disabled, engine, .. } = case;
    let kind = |c: &ConstraintIssue| match c.kind {
        ConstraintKind::ForeignKey => "foreign_key",
        ConstraintKind::Check => "check",
    };
    let count = list.len().to_string();
    let optimizer_trust = *engine == Unvalidated::Untrusted;
    let deferred = *engine == Unvalidated::Deferred;
    let title = match (list.as_slice(), optimizer_trust) {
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
        ([one], false) if deferred => {
            t!("check.untrusted_constraint.title.deferred", kind = kind(one), name = &one.name, table = table.as_str())
        }
        ([one], false) => t!("check.untrusted_constraint.title.not_valid", name = &one.name, table = table.as_str()),
        (_, true) => t!("check.untrusted_constraint.title.untrusted_many", count = &count, table = table.as_str()),
        (_, false) if deferred => {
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
    let impact_label = if deferred {
        t!("check.untrusted_constraint.impact.not_validated", n = n, count = &count)
    } else {
        t!("check.untrusted_constraint.impact.untrusted", n = n, count = &count)
    };
    let sql = validation_sql(case, profile);
    let fix = Some(if optimizer_trust {
        Fix {
            summary: t!("check.untrusted_constraint.fix.check", n = n),
            sql,
            cost: Some(t!("check.untrusted_constraint.fix.cost_reads")),
        }
    } else {
        Fix {
            summary: if deferred {
                t!("check.untrusted_constraint.fix.validate_ysql")
            } else {
                t!("check.untrusted_constraint.fix.validate")
            },
            sql,
            cost: Some(if deferred {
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
        metric_labels: vec![culprit_model::i18n::t(METRIC, &[])],
        ..Default::default()
    }
}
