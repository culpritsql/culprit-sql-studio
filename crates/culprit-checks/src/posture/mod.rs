//! Evaluate measured control-plane posture without native capture or Core state.

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan, Verdict, Wording, Words,
};
use culprit_model::finding::{Actionability, Category, Confidence, FindingCause, FindingFacts, Subject, SubjectKind};
use culprit_model::{
    CheckId, Engine, EngineRefusal, Fix, MetricKey, PostureSnapshot, Result, ServerInfo, Severity, SnapshotBase, Unit,
    format, t,
};
use std::sync::LazyLock;

fn server_posture(engine: Engine) -> bool {
    engine.spec().check_support().server_posture
}

fn network_posture(engine: Engine) -> bool {
    engine.spec().check_support().network_and_backup_posture
}

fn verdict(severity: Severity, actionability: Actionability) -> Verdict {
    Verdict { severity, actionability, confidence: Confidence::High, category: Category::Posture }
}

fn db_decision<T>(
    scan: &Scan<'_>,
    case: T,
    metrics: Vec<MetricEvidence>,
    basis: impl FnOnce(&T) -> Option<FindingCause>,
) -> Decision<T> {
    let cause = basis(&case);
    let database = &scan.server().database;
    Decision {
        subject_key: database.clone(),
        subject: Subject { kind: SubjectKind::Database, name: database.clone() },
        evidence: Evidence {
            metrics,
            verification_basis: culprit_model::finding::VerificationBasis::Rescan,
            ..Default::default()
        },
        facts: FindingFacts { cause, ..Default::default() },
        rate_basis: Default::default(),
        tense: culprit_check_kit::Tense::Current,
        case,
    }
}

/// A posture observation belongs to the scan from which the host projected it.
#[derive(Clone, Copy)]
pub struct PostureInput<'a> {
    base: &'a SnapshotBase,
    measurements: Option<&'a PostureSnapshot>,
}

impl<'a> PostureInput<'a> {
    pub fn bind(base: &'a SnapshotBase, measurements: Option<&'a PostureSnapshot>) -> Self {
        Self { base, measurements }
    }

    fn checked(self, scan: &Scan<'_>) -> Result<Option<&'a PostureSnapshot>> {
        if !std::ptr::eq(self.base, scan.base()) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok(self.measurements)
    }
}

fn product_label(engine: Engine, server: &ServerInfo) -> &'static str {
    let profile = engine.spec();
    profile.product(&server.product).map_or_else(|| profile.label(), |product| product.label)
}

fn number(key: &'static str, value: f64, unit: Unit) -> Result<MetricEvidence> {
    Ok(MetricEvidence { key: Some(MetricKey::parse(key)?), value: MetricValue::Number { value, unit } })
}

macro_rules! posture_rule {
    ($decide:ident) => {
        posture_rule!($decide, |_| None);
    };
    ($decide:ident, $cause:expr) => {
        pub struct PostureDiagnosis<'a> {
            input: PostureInput<'a>,
        }

        pub fn bind(input: PostureInput<'_>) -> PostureDiagnosis<'_> {
            PostureDiagnosis { input }
        }

        impl Diagnosis for PostureDiagnosis<'_> {
            type Case<'s> = Case;

            fn declaration(&self) -> &CheckDecl {
                &DECLARATION
            }

            fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
                self.input
                    .checked(scan)?
                    .and_then(|measurements| $decide(scan, measurements))
                    .map(|case| {
                        let metrics = metrics(&case)?;
                        Ok(db_decision(scan, case, metrics, $cause))
                    })
                    .into_iter()
                    .collect()
            }

            fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
                judge(case)
            }

            fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
                word(wording, case)
            }
        }

        culprit_check_kit::diagnose!(PostureDiagnosis<'_>);
    };
}

pub mod audit_disabled;
pub mod backup_retention_short;
pub mod integrity_check_overdue;
pub mod password_auth_enabled;
pub mod public_endpoint;
pub mod unencrypted_connections;
