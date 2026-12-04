//! Security, transport encryption, authentication, auditing, backup retention, and physical
//! integrity posture checks (`Category::Posture`).
//!
//! Posture checks never claim a share of `db-time` (`db_time_share == None`) and lock as
//! `Insufficient` when control-plane or catalog posture fields were not observed.

use std::sync::LazyLock;

use crate::analysis::checks::maintenance::kit::{
    Bound, kit_entry, legacy_info, native_assessment, number, product_label,
};
use crate::analysis::evidence::{PostureMeasure, Requirement as UpperEvidence};
use crate::{Check, CheckPlans, EngineAccess, SnapshotDraft as Snapshot};
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, MetricEvidence, Scan, Verdict, Wording, Words,
    evidence::Requirement,
};
use culprit_model::finding::CheckInfo;
use culprit_model::{
    CheckId, Engine, Fix, Result, Severity, Unit,
    finding::{Actionability, Category, Confidence, Subject, SubjectKind},
    format, t,
};

/// Only separately observed posture fields are carried into decisions.
#[derive(Default)]
pub(super) struct Measurements {
    public_network_access: Option<bool>,
    tls_enforced: Option<bool>,
    unencrypted_sessions: Option<u64>,
    min_tls_version: Option<String>,
    password_auth_enabled: Option<bool>,
    auditing_enabled: Option<bool>,
    backup_retention_days: Option<u32>,
    last_full_backup_days: Option<f64>,
    last_integrity_check_days: Option<f64>,
}

fn posture<'a>(snapshot: &Snapshot, base: &'a culprit_model::SnapshotBase) -> Option<Bound<'a, Measurements>> {
    let posture = snapshot.posture()?;
    Some(Bound::new(
        base,
        Measurements {
            public_network_access: posture.public_network_access,
            tls_enforced: posture.tls_enforced,
            unencrypted_sessions: posture.unencrypted_sessions,
            min_tls_version: posture.min_tls_version.clone(),
            password_auth_enabled: posture.password_auth_enabled,
            auditing_enabled: posture.auditing_enabled,
            backup_retention_days: posture.backup_retention_days,
            last_full_backup_days: posture.last_full_backup_days,
            last_integrity_check_days: posture.last_integrity_check_days,
        },
    ))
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

fn db_decision<T>(scan: &Scan<'_>, case: T, metrics: Vec<MetricEvidence>) -> Decision<T> {
    let database = &scan.server().database;
    Decision {
        subject_key: database.clone(),
        subject: Subject { kind: SubjectKind::Database, name: database.clone() },
        evidence: Evidence {
            metrics,
            verification_basis: culprit_model::finding::VerificationBasis::Rescan,
            ..Default::default()
        },
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: culprit_check_kit::Tense::Current,
        case,
    }
}

macro_rules! posture_check {
    ($legacy:ident: $info:ident, $id:literal, $supported:ident, $measure:ident, decide = $decide:ident) => {
        static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
            let mut decl = CheckDecl::new(CheckId::parse($id).expect("a valid check id"), Category::Posture);
            decl.applicability = Applicability::Where($supported);
            decl.requires = &[Requirement::Observed(native_assessment)];
            decl
        });

        pub(super) struct PostureDiagnosis<'a> {
            proof: Option<Bound<'a, Measurements>>,
        }

        pub(super) fn prepare<'a>(
            snapshot: &Snapshot, _: EngineAccess, _: CheckPlans<'_>, base: &'a culprit_model::SnapshotBase,
        ) -> PostureDiagnosis<'a> {
            PostureDiagnosis { proof: posture(snapshot, base) }
        }

        impl Diagnosis for PostureDiagnosis<'_> {
            type Case<'s> = Case;

            fn declaration(&self) -> &CheckDecl {
                &DECLARATION
            }

            fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
                self.proof
                    .as_ref()
                    .and_then(|proof| proof.get(scan))
                    .and_then(|measurements| $decide(scan, measurements))
                    .map(|case| {
                        let metrics = metrics(&case)?;
                        Ok(db_decision(scan, case, metrics))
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
        kit_entry!($legacy: $info, decide = prepare, evidence = &[UpperEvidence::Posture(PostureMeasure::$measure)]);
    };
}

mod audit_disabled;
mod backup_retention_short;
mod integrity_check_overdue;
mod password_auth_enabled;
mod public_endpoint;
mod unencrypted_connections;

#[cfg(test)]
mod tests;

pub(crate) const CHECKS: &[&dyn Check] = &[
    &public_endpoint::PublicEndpointCheck,
    &unencrypted_connections::UnencryptedConnectionsCheck,
    &password_auth_enabled::PasswordAuthEnabledCheck,
    &audit_disabled::AuditDisabledCheck,
    &backup_retention_short::BackupRetentionShortCheck,
    &integrity_check_overdue::IntegrityCheckOverdueCheck,
];

pub(crate) fn portable<'a>(
    snapshot: &'a Snapshot,
    access: EngineAccess,
    plans: CheckPlans<'_>,
    base: &'a culprit_model::SnapshotBase,
) -> Vec<Box<dyn culprit_check_kit::Check + 'a>> {
    vec![
        Box::new(public_endpoint::prepare(snapshot, access, plans, base)),
        Box::new(unencrypted_connections::prepare(snapshot, access, plans, base)),
        Box::new(password_auth_enabled::prepare(snapshot, access, plans, base)),
        Box::new(audit_disabled::prepare(snapshot, access, plans, base)),
        Box::new(backup_retention_short::prepare(snapshot, access, plans, base)),
        Box::new(integrity_check_overdue::prepare(snapshot, access, plans, base)),
    ]
}
