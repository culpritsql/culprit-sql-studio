//! Statements that wait for the definition of a table. A change of a table waits for each transaction that used it, and
//! every later statement on the table waits behind the change.
use super::*;
use culprit_check_kit::workload_finding::number;
use culprit_model::{MetricKey, resources::signal_id};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        MysqlCheck::MetadataLockWaits,
        Category::Queries,
        culprit_check_kit::who::LOCK_TIME,
        &[Requirement::WholeServer(&[signal_id::METADATA_LOCK_TIME])],
        || culprit_check_kit::CheckText {
            title: t!("check.metadata_lock_waits.info.title"),
            description: t!("check.metadata_lock_waits.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    declaration
});

pub struct MetadataLockWaitsDiagnosis;

pub struct MetadataLockWaits {
    an_hour_ms: f64,
    hours: f64,
    product: &'static str,
}

impl Diagnosis for MetadataLockWaitsDiagnosis {
    type Case<'s> = MetadataLockWaits;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let measured = fields.pressure.as_ref().and_then(|pressure| {
            let signal = pressure.signal(&MetricKey::from_static(signal_id::METADATA_LOCK_TIME))?;
            let since_start = signal.hours_at_most(fields.taken_at.as_str());
            Some((signal.value, counter_hours(signal.counted_hours.or(since_start))?))
        });
        let Some((an_hour_ms, hours)) = measured.filter(|(ms, _)| ms.is_finite() && *ms >= MINUTE_MS) else {
            return Ok(Vec::new());
        };
        let profile = scan.engine().spec();
        let product = profile.product(&scan.server().product).map_or_else(|| profile.label(), |product| product.label);
        Ok(vec![Decision {
            subject_key: "server".into(),
            subject: subject(SubjectKind::Database, &scan.server().database),
            evidence: Evidence {
                metrics: vec![number(
                    catalog_key!("check.metadata_lock_waits.metric.time"),
                    an_hour_ms * hours,
                    Unit::Ms,
                )],
                ..Default::default()
            },
            facts: Default::default(),
            rate_basis: Default::default(),
            tense: Tense::Current,
            case: MetadataLockWaits { an_hour_ms, hours, product },
        }])
    }

    /// The counter doesn't say what was waited for. GET_LOCK waits here too, and an application may queue with it on
    /// purpose. So this stays a small finding, however long the time is.
    fn verdict(&self, _: &MetadataLockWaits) -> Verdict {
        Verdict {
            severity: Severity::Low,
            confidence: Confidence::Low,
            category: Category::Queries,
            actionability: Default::default(),
        }
    }

    fn word(&self, _: &Wording<'_>, case: &MetadataLockWaits) -> Words {
        let total = total_wait(case.an_hour_ms * case.hours);
        let an_hour = format::duration(case.an_hour_ms);
        let since = |opening| uptime_words(Some(case.hours), case.product, opening);
        Words {
            title: t!("check.metadata_lock_waits.title", total = &total, since = since(false)),
            summary: [
                t!("check.metadata_lock_waits.summary.waits", since = since(true), total = &total, an_hour = &an_hour),
                t!("check.metadata_lock_waits.summary.causes"),
            ]
            .join(" "),
            impact_label: t!("check.metadata_lock_waits.impact", an_hour = &an_hour),
            metric_labels: vec![t!("check.metadata_lock_waits.metric.time")],
            caveats: vec![
                t!("check.metadata_lock_waits.caveat.server_wide", engine = case.product),
                t!("check.metadata_lock_waits.caveat.other_locks"),
            ],
            fix: Some(Fix { summary: t!("check.metadata_lock_waits.fix"), sql: None, cost: None }),
            verify: vec![t!("check.metadata_lock_waits.verify")],
            ..Words::default()
        }
    }
}

culprit_check_kit::diagnose!(MetadataLockWaitsDiagnosis);
