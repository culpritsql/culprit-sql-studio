//! A published analysis whose original acquisition and author are both known.
use culprit_model::{
    CaptureIdentity, CaptureRevision, ComponentVersion,
    analysis_provenance::AnalysisOrigin,
    derived_diagnosis::{
        DerivedDiagnosisCounts, DerivedDisplayContext, DerivedInputRole, DerivedOutputCoverage,
        DerivedOutputCoverageSet,
    },
    plan::digest,
};
use culprit_protocol::{
    DiagnosticCaptureRef,
    derived_diagnosis::{DerivedDiagnosisDescription, DerivedInputReference},
};

pub(crate) fn diagnosis() -> DerivedDiagnosisDescription {
    let capture = DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: "original".into(),
            revision: Some(CaptureRevision {
                outbox_id: "controlled-owner".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        manifest_sha256: digest(b"original").into(),
        source_scope_id: digest(b"controlled-scope"),
    };
    let display = DerivedDisplayContext {
        connection_alias: "Production alias".into(),
        environment: Some("prod".into()),
        database_name: None,
    };
    let mut description = DerivedDiagnosisDescription {
        analysis_id: String::new(),
        analyzer: ComponentVersion {
            component: "controlled-analyzer".into(),
            version: Some("1".into()),
            revision: None,
        },
        rules_version: "rules-1".into(),
        language: "en".into(),
        display,
        recorded_at: "2026-11-21T11:00:00Z".into(),
        observed_from: "2026-11-21T10:00:00Z".into(),
        observed_until: "2026-11-21T10:01:00Z".into(),
        judged_read_from: "2026-11-21T10:00:00Z".into(),
        judged_read_until: "2026-11-21T10:01:00Z".into(),
        inputs: vec![DerivedInputReference { capture, role: DerivedInputRole::Revision, catalog: None }],
        origin: AnalysisOrigin::Collected,
        finding_evaluations: Default::default(),
        change_evaluations: vec![],
        context_issues: vec![],
        left_out: None,
        input_read_complete: true,
        counts: DerivedDiagnosisCounts { incidents: 1, findings: 0, changes: 0 },
        output_coverage: DerivedOutputCoverageSet {
            incidents: DerivedOutputCoverage::Evaluated,
            findings: DerivedOutputCoverage::Evaluated,
            changes: DerivedOutputCoverage::Evaluated,
        },
    };
    description.analysis_id = description.expected_analysis_id().unwrap();
    description
}
