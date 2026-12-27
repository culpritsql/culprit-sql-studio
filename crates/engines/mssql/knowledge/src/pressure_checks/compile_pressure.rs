//! The instance-wide compilation ratio qualifies context for this database's statement families.

use crate::MssqlCheck;
use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::requirements::Requirement,
};
use culprit_model::finding::{Category, Confidence, FindingRole, SubjectKind};
use culprit_model::resources::signal_id;
use culprit_model::time::RATE_MIN_HOURS;
use culprit_model::{Fix, Platform, Result, Severity, Unit, format, key, t};
use std::sync::LazyLock;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = super::declaration(
        MssqlCheck::CompilePressure,
        Category::Configuration,
        crate::who::COMPILING,
        &[Requirement::Pressure {
            signal: Some(culprit_model::resources::signal_id::COMPILES_PER_BATCH),
            timed_files: false,
            complete: false,
        }],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.compile_pressure.info.title"),
            description: culprit_model::t!("check.compile_pressure.info.description"),
        },
    );
    declaration.refine_role = Some(FindingRole::CompilePressure);
    declaration
});

pub struct CompilePressureDiagnosis;

impl Diagnosis for CompilePressureDiagnosis {
    type Case<'s> = CompileContext;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<CompileContext>>> {
        Ok(compile_context(scan).into_iter().map(|case| decision(case, &scan.server().database)).collect())
    }

    fn verdict(&self, case: &CompileContext) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &CompileContext) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(CompilePressureDiagnosis);

/// The instance's compile ratio since it started, as context for this database's literal query families: it doesn't
/// attribute the server's cost to this database.
pub struct CompileContext {
    engine_label: &'static str,
    hours: Option<f64>,
    /// Compiles per 100 batches.
    ratio: f64,
    /// Batches a second, averaged since the start.
    batches: f64,
    /// Compiles a minute.
    per_min: f64,
    /// Recompiles per 100 batches, when there were any.
    recompiles: Option<f64>,
}

fn compile_context(scan: &Scan<'_>) -> Option<CompileContext> {
    let fields = scan.base().fields();
    let pressure = fields.pressure.as_ref()?;
    let compiled = pressure.signal(&culprit_model::MetricKey::from_static(signal_id::COMPILES_PER_BATCH))?;
    let ratio = compiled.value;
    // The instance-wide ratio is context only when this database has its own literal families.
    if scan.server().on(Platform::AzureSqlDatabase) || fields.query_families.is_empty() {
        return None;
    }
    let hours = compiled.hours_at_most(fields.taken_at.as_str()).filter(|hours| *hours >= RATE_MIN_HOURS)?;
    let batches = pressure.signal(&culprit_model::MetricKey::from_static(signal_id::BATCH_REQUESTS))?.value;
    if ratio < 15.0 || batches < 5.0 {
        return None;
    }
    let profile = scan.engine().spec();
    Some(CompileContext {
        engine_label: profile.product(&scan.server().product).map_or_else(|| profile.label(), |product| product.label),
        hours: Some(hours),
        ratio,
        batches,
        per_min: batches * ratio / 100.0 * 60.0,
        recompiles: pressure
            .signal(&culprit_model::MetricKey::from_static(signal_id::RECOMPILES_PER_BATCH))
            .map(|signal| signal.value)
            .filter(|r| *r > 0.0),
    })
}

fn verdict(_: &CompileContext) -> Verdict {
    super::verdict(Category::Configuration, Severity::Low, Confidence::Medium)
}

fn metrics(c: &CompileContext) -> Vec<culprit_check_kit::MetricEvidence> {
    let mut metrics = vec![
        super::metric(key!("check.compile_pressure.metric.compiles"), c.ratio, Unit::Count),
        super::metric(key!("check.compile_pressure.metric.per_minute"), c.per_min, Unit::Count),
    ];
    if let Some(recompiles) = c.recompiles {
        metrics.push(super::metric(key!("check.compile_pressure.metric.recompiles"), recompiles, Unit::Count));
    }
    metrics
}

fn decision(case: CompileContext, database: &str) -> Decision<CompileContext> {
    let mut decided = super::decision(case, "server", SubjectKind::Database, database);
    decided.evidence.impact.score = culprit_check_kit::ScoreBasis::Explicit(
        culprit_check_kit::severity_score(Severity::Low) + decided.case.ratio / 5.0,
    );
    decided.evidence.metrics = metrics(&decided.case);
    decided
}

fn words(c: &CompileContext) -> Words {
    let mut f = Words { metric_labels: super::metric_labels(&metrics(c)), ..Default::default() };
    let percent = format::digits(format!("{:.0}", c.ratio));
    f.title = t!("check.compile_pressure.title", percent = &percent, per_minute = format::count(c.per_min));
    f.summary = t!(
        "check.compile_pressure.summary",
        since = culprit_check_kit::settings::uptime_words(c.hours, c.engine_label, true),
        batches = format::count(c.batches),
        percent = &percent
    );
    // Historical instance-wide context, without assigning the server's cost to this database.
    f.impact_label = t!("check.compile_pressure.impact", percent = &percent);
    f.fix = Some(Fix { summary: t!("check.compile_pressure.fix"), sql: None, cost: None });
    f.verify = vec![t!("check.compile_pressure.verify")];
    f
}
