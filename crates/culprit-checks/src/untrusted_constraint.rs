//! Interpret recorded validation state with the admitted constraint policy and quoting rules.

use std::sync::LazyLock;

use std::collections::BTreeMap;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence as CheckEvidence, MetricEvidence, MetricValue,
    Scan, Verdict, Wording, Words, evidence::requirements::Requirement,
};
use culprit_model::catalog::{ConstraintIssue, ConstraintKind};
use culprit_model::finding::{Actionability, Category, Confidence, Subject, SubjectKind};
use culprit_model::i18n;
use culprit_model::profile::{ConstraintContext, ConstraintGuidance};
use culprit_model::{
    CheckId, ConstraintValidation, Engine, FindingFacts, Fix, MetricKey, Result, Severity, Unit, format, key, t,
};

const METRIC: &str = key!("check.untrusted_constraint.metric.constraints");

fn guidance(engine: Engine) -> Option<&'static ConstraintGuidance> {
    let profile = engine.spec();
    if profile.constraint_validation() == ConstraintValidation::Unsupported {
        return None;
    }
    profile.reporting.native_readings?.constraints
}

fn applies(engine: Engine) -> bool {
    guidance(engine).is_some()
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        CheckId::parse("untrusted-constraint").expect("declared check ID"),
        Category::Maintenance,
        &[Requirement::Source(culprit_model::coverage::sources::CONSTRAINTS)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.untrusted_constraint.info.title"),
            description: culprit_model::t!("check.untrusted_constraint.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(applies);
    declaration
});

pub struct UntrustedConstraintDiagnosis {
    exclusion_on: Contributed<bool>,
}

impl UntrustedConstraintDiagnosis {
    pub fn bind(exclusion_on: Contributed<bool>) -> Self {
        Self { exclusion_on }
    }
}

impl Diagnosis for UntrustedConstraintDiagnosis {
    type Case<'s> = UntrustedTable<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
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
    disabled: usize,
    context: ConstraintContext,
    guidance: &'static ConstraintGuidance,
}

fn tables_with_untrusted_constraints(
    constraints: &[ConstraintIssue],
    engine_handle: Engine,
    exclusion_on: bool,
) -> Vec<UntrustedTable<'_>> {
    let Some(guidance) = guidance(engine_handle) else {
        return Vec::new();
    };
    let mut by_table: BTreeMap<(String, String), Vec<&ConstraintIssue>> = BTreeMap::new();
    for c in constraints {
        by_table.entry((c.schema.clone(), c.table.clone())).or_default().push(c);
    }
    by_table
        .into_iter()
        .map(|((schema, table), list)| {
            let context =
                ConstraintContext { inheritance_child: list.iter().any(|c| c.inheritance_child), exclusion_on };
            let disabled = list.iter().filter(|c| c.disabled).count();
            UntrustedTable { schema, table, list, disabled, context, guidance }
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

fn title(case: &UntrustedTable<'_>, count: &str) -> String {
    let table = case.table.as_str();
    if let [one] = case.list.as_slice() {
        let kind = match one.kind {
            ConstraintKind::ForeignKey => "foreign_key",
            ConstraintKind::Check => "check",
        };
        let key =
            if one.disabled { key!("check.untrusted_constraint.title.switched_off") } else { case.guidance.title };
        i18n::t(key, &[("kind", kind.into()), ("name", (&one.name).into()), ("table", table.into())])
    } else {
        i18n::t(case.guidance.title_many, &[("count", count.into()), ("table", table.into())])
    }
}

fn words(case: &UntrustedTable<'_>, profile: &culprit_model::Profile) -> Words {
    let n = case.list.len();
    let count = n.to_string();
    let title = title(case, &count);
    let names = format::list(&case.list.iter().map(|c| c.name.clone()).collect::<Vec<_>>());
    let summary_key = (case.guidance.summary)(case.context);
    let mut summary = i18n::t(summary_key, &[("names", names.into()), ("n", n.into())]);
    if case.disabled > 0 && profile.constraint_validation() == ConstraintValidation::OptimizerTrust {
        summary.push(' ');
        summary.push_str(&t!("check.untrusted_constraint.summary.switched_off"));
    }
    let impact_label = if profile.constraint_validation() == ConstraintValidation::Deferred {
        t!("check.untrusted_constraint.impact.not_validated", n = n, count = &count)
    } else {
        t!("check.untrusted_constraint.impact.untrusted", n = n, count = &count)
    };
    let fix = Some(Fix {
        summary: i18n::t(case.guidance.fix, &[("n", n.into())]),
        sql: validation_sql(case, profile),
        cost: Some(i18n::t(case.guidance.cost, &[])),
    });
    Words {
        title,
        summary,
        impact_label,
        fix,
        verify: vec![t!("check.untrusted_constraint.verify")],
        metric_labels: vec![i18n::t(METRIC, &[])],
        ..Default::default()
    }
}
