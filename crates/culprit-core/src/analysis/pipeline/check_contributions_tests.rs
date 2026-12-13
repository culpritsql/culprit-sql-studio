use super::{Arc, Contributions, Pipeline, Prepare, t};
use crate::SnapshotDraft as Snapshot;
use culprit_check_kit::{ConfigCase, Contributed};
use culprit_model::{
    EngineRefusal,
    catalog::Setting,
    coverage::{SourceOutcome, SourceState},
};
use culprit_model::{GenericSection, SectionHeader, SectionProvenance, SectionStatus};
use culprit_mssql::agent_jobs::query_store as native;

fn settings(engine: culprit_model::EngineId, values: &[(&str, &str)]) -> Snapshot {
    let mut snapshot = crate::analysis::waits::snapshot_with(engine);
    snapshot.workload = None;
    snapshot.runtime_populations = None;
    snapshot.options = None;
    snapshot.settings = values
        .iter()
        .map(|(name, value)| Setting {
            name: (*name).into(),
            value: (*value).into(),
            default_value: None,
            scope: "database".into(),
        })
        .collect();
    snapshot.sources = vec![SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_model::coverage::sources::SETTINGS).unwrap(),
        state: SourceState::Collected,
        reason: None,
    }];
    snapshot
}

fn provenance(snapshot: &Snapshot) -> SectionProvenance {
    SectionProvenance {
        engine: snapshot.server.engine.clone(),
        scan_id: Some(snapshot.id.clone()),
        database: snapshot.identity.clone(),
        taken_at: culprit_model::UtcInstant::parse(&snapshot.taken_at).unwrap(),
    }
}

fn capture_off(origin: SectionProvenance) -> Contributions {
    Contributions {
        config_cases: Some(Contributed::new(origin, vec![ConfigCase::WorkloadCaptureOff])),
        ..Default::default()
    }
}

fn assert_invalid_source(error: culprit_model::error::Error) {
    let expected = culprit_model::error::Error::from(EngineRefusal::InvalidSource);
    assert_eq!(error.code, expected.code);
    assert_eq!(error.message, expected.message);
    assert_eq!(error.hint, expected.hint);
}

#[test]
fn live_pipeline_runs_the_ordered_config_slot_once() {
    let snapshot = settings(
        culprit_portable_roster::engine_ids::MSSQL,
        &[
            (native::ACTUAL_STATE, "READ_ONLY"),
            (native::READ_ONLY_REASON, "65536"),
            ("is_auto_create_stats_on", "0"),
            (native::CAPTURE_MODE, "ALL"),
            (native::WAIT_MODE, "OFF"),
            ("LEGACY_CARDINALITY_ESTIMATION", "ON"),
        ],
    );
    let expected = [
        "config:query-store",
        "config:auto_create_statistics",
        "config:query-store-capture",
        "config:query-store-waits",
        "config:legacy-cardinality-estimation",
    ];
    let full = culprit_portable_roster::builtin_roster();
    let narrow = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let pipeline = Pipeline::builtin();
    for roster in [&full, &narrow] {
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let report = pipeline.run_admitted(snapshot.clone(), roster, owner).unwrap();
        let config: Vec<_> = report.findings.iter().filter(|f| f.check == "config").map(|f| f.id.as_str()).collect();
        assert_eq!(config, expected);
        let assessments: Vec<_> = report.assessments.iter().filter(|row| row.check == "config").collect();
        assert_eq!(assessments.len(), 1);
        assert_eq!(assessments[0].status, culprit_model::check_evidence::CheckStatus::Findings);
        let check_order = report.provenance.unwrap().pipeline.checks;
        assert_eq!(check_order.iter().filter(|id| id.as_str() == "config").count(), 1);
        let input = &report.evidence.unwrap().input;
        assert_eq!(input.settings, snapshot.settings);
    }
}

#[test]
fn pipeline_binds_injected_config_before_it_can_publish_a_finding() {
    let snapshot = settings(culprit_portable_roster::engine_ids::MSSQL, &[]);
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let pipeline = Pipeline::builtin();
    let origin = provenance(&snapshot);
    assert!(origin.database.is_some());
    let report =
        pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &capture_off(origin.clone())).unwrap();
    let findings: Vec<_> = report.findings.iter().filter(|f| f.id == "config:query-store").collect();
    assert_eq!(findings.len(), 1, "an authenticated case works without a second copy of the raw setting");
    assert!(findings[0].fix.as_ref().unwrap().sql.is_none());

    let repeated = Contributions {
        config_cases: Some(Contributed::new(
            origin.clone(),
            vec![ConfigCase::WorkloadCaptureOff, ConfigCase::WorkloadCaptureOff],
        )),
        ..Default::default()
    };
    assert_invalid_source(pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &repeated).unwrap_err());

    for malformed in [
        SectionProvenance { engine: culprit_portable_roster::engine_ids::POSTGRES, ..origin.clone() },
        SectionProvenance { scan_id: Some("different-scan".into()), ..origin.clone() },
        SectionProvenance { database: None, ..origin.clone() },
        SectionProvenance {
            taken_at: culprit_model::UtcInstant::parse("2000-01-01T00:00:00Z").unwrap(),
            ..origin.clone()
        },
    ] {
        let err =
            pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &capture_off(malformed)).unwrap_err();
        assert_invalid_source(err);
    }

    for (state, agrees) in [("OFF", true), ("READ_WRITE", false)] {
        let snapshot = settings(culprit_portable_roster::engine_ids::MSSQL, &[(native::ACTUAL_STATE, state)]);
        let contributions = capture_off(provenance(&snapshot));
        let result = pipeline.run_with_contributions(snapshot, &roster, owner, &contributions);
        if agrees {
            let report = result.unwrap();
            assert_eq!(report.findings.iter().filter(|f| f.id == "config:query-store").count(), 1);
        } else {
            assert_invalid_source(result.unwrap_err());
        }
    }

    let postgres = settings(culprit_portable_roster::engine_ids::POSTGRES, &[]);
    let owner = roster.require(&postgres.server.engine).unwrap();
    let contributions = capture_off(provenance(&postgres));
    let err = pipeline.run_with_contributions(postgres, &roster, owner, &contributions).unwrap_err();
    assert_invalid_source(err);
}

#[test]
fn prepare_cannot_change_the_acquisition_for_an_injected_case() {
    struct ChangeAcquisition;

    impl Prepare for ChangeAcquisition {
        fn name(&self) -> &str {
            "change-acquisition"
        }

        fn prepare_in_roster(
            &self,
            snapshot: &mut Snapshot,
            _owner: culprit_model::engine_access::EngineAccess,
            _roster: &culprit_model::Roster,
        ) -> culprit_model::error::Result<()> {
            snapshot.id = "different-scan".into();
            Ok(())
        }
    }

    let snapshot = settings(culprit_portable_roster::engine_ids::MSSQL, &[]);
    let origin = SectionProvenance { scan_id: Some("different-scan".into()), ..provenance(&snapshot) };
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let pipeline = Pipeline::builtin().with_prepare(Arc::new(ChangeAcquisition));
    assert_invalid_source(pipeline.run_with_contributions(snapshot, &roster, owner, &capture_off(origin)).unwrap_err());
}

#[test]
fn live_pipeline_coalesces_identical_sections_and_refuses_conflicts() {
    let snapshot = settings(culprit_portable_roster::engine_ids::MSSQL, &[]);
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let pipeline = Pipeline::builtin();
    let section = GenericSection {
        header: SectionHeader {
            id: "fixture-reading".into(),
            title: culprit_model::LocalizedText::raw("Fixture reading"),
            provenance: provenance(&snapshot),
            status: SectionStatus::Empty,
            sources: Vec::new(),
            observed_rows: Some(0),
            unavailable_reasons: Vec::new(),
            limitations: Vec::new(),
        },
        body: Default::default(),
    };
    let mut supplied = Contributions { sections: vec![section.clone(), section.clone()], ..Default::default() };
    let report = pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &supplied).unwrap();
    let projected: Vec<_> =
        report.sections.generic().filter(|section| section.header.id == "fixture-reading").collect();
    assert_eq!(projected, [&section]);

    for reserved in ["jobs", "counter_ratios", "page_waits"] {
        let mut forged = section.clone();
        forged.header.id = reserved.into();
        let injection = Contributions { sections: vec![forged], ..Default::default() };
        assert_invalid_source(
            pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &injection).unwrap_err(),
        );
    }

    supplied.sections[1].header.observed_rows = None;
    assert_invalid_source(pipeline.run_with_contributions(snapshot, &roster, owner, &supplied).unwrap_err());
}

#[test]
fn live_regression_words_the_bound_tuning_flag() {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.tuning = None;
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let mut pipeline = Pipeline::builtin();
    let engines = crate::CheckEngines::Admitted(&roster);
    pipeline.checks.retain(|check| check.info_in(engines).id == "regression");
    let render_fix = |enabled| {
        let contributions = Contributions {
            automatic_plan_correction: Some(Contributed::new(provenance(&snapshot), enabled)),
            ..Default::default()
        };
        let report = pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &contributions).unwrap();
        report.findings.into_iter().find(|f| f.id == "regression:8").unwrap().fix.take().unwrap()
    };
    let off = render_fix(false);
    let on = render_fix(true);
    assert_eq!(on.sql, off.sql);
    assert_eq!(on.summary, format!("{} {}", off.summary, t!("check.tuning_advice.hand_forcing_note")));
}
