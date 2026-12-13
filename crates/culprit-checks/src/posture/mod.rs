//! Evaluate measured control-plane posture without native capture or Core state.

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan, Verdict, Wording, Words,
};
use culprit_model::finding::{Actionability, Category, Confidence, FindingCause, FindingFacts, Subject, SubjectKind};
use culprit_model::{
    CheckId, Engine, EngineRefusal, Fix, MetricKey, Result, ServerInfo, Severity, SnapshotBase, Unit, format, t,
};

/// Only separately observed posture fields are carried into decisions.
#[derive(Clone, Default)]
pub struct Measurements {
    pub public_network_access: Option<bool>,
    pub tls_enforced: Option<bool>,
    pub unencrypted_sessions: Option<u64>,
    pub min_tls_version: Option<String>,
    pub password_auth_enabled: Option<bool>,
    pub auditing_enabled: Option<bool>,
    pub backup_retention_days: Option<u32>,
    pub last_full_backup_days: Option<f64>,
    pub last_integrity_check_days: Option<f64>,
}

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
#[derive(Clone)]
pub struct PostureInput<'a> {
    base: &'a SnapshotBase,
    measurements: Option<Measurements>,
}

impl<'a> PostureInput<'a> {
    pub fn bind(base: &'a SnapshotBase, measurements: Option<Measurements>) -> Self {
        Self { base, measurements }
    }

    fn checked<'s>(&'s self, scan: &Scan<'_>) -> Result<Option<&'s Measurements>> {
        if !std::ptr::eq(self.base, scan.base()) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok(self.measurements.as_ref())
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
    ($supported:ident, $decide:ident) => {
        posture_rule!($supported, $decide, |_| None);
    };
    ($supported:ident, $decide:ident, $cause:expr) => {
        pub fn declaration(id: CheckId) -> CheckDecl {
            let mut declaration = CheckDecl::new(id, Category::Posture);
            declaration.applicability = Applicability::Where($supported);
            declaration
        }

        pub struct PostureDiagnosis<'a> {
            input: PostureInput<'a>,
            declaration: CheckDecl,
        }

        pub fn bind(input: PostureInput<'_>, id: CheckId) -> PostureDiagnosis<'_> {
            PostureDiagnosis { input, declaration: declaration(id) }
        }

        impl Diagnosis for PostureDiagnosis<'_> {
            type Case<'s> = Case;

            fn declaration(&self) -> &CheckDecl {
                &self.declaration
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
