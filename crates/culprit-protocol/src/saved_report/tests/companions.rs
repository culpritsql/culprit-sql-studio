use super::*;
use std::cell::Cell;

#[test]
fn each_report_accepts_only_its_declared_companion_families() {
    use WarehousePrimary::*;
    for (primary, activity, baseline, queries, objects) in [
        (None, false, false, false, false),
        (Some(PageWaits), true, false, false, false),
        (Some(MaintenanceProgress), false, false, false, false),
        (Some(CacheEntryMemory), false, true, false, false),
        (Some(QueryCompilation), false, true, true, false),
        (Some(QueryRuntime), false, false, true, false),
        (Some(CachedStatements), false, false, false, true),
    ] {
        let allowed = |inputs: ReportInputs<()>| inputs.check(primary).is_ok();
        assert!(allowed(ReportInputs::default()));
        assert_eq!(allowed(ReportInputs { activity: Some(()), ..Default::default() }), activity);
        assert_eq!(allowed(ReportInputs { baseline: Some(()), ..Default::default() }), baseline);
        assert_eq!(allowed(ReportInputs { query_definitions: Some(()), ..Default::default() }), queries);
        assert_eq!(allowed(ReportInputs { object_definitions: Some(()), ..Default::default() }), objects);
        assert!(!allowed(ReportInputs {
            object_definitions: Some(()),
            query_definitions: Some(()),
            ..Default::default()
        }));
    }
}

#[test]
fn archive_selection_routes_the_definition_range_without_dropping_an_unexpected_input() {
    use WarehousePrimary::*;
    let pair = ReportInputs::from_archive(Some(QueryCompilation), None, Some("before"), Some("queries")).unwrap();
    assert_eq!(pair.baseline, Some("before"));
    assert_eq!(pair.query_definitions, Some("queries"));
    assert!(pair.object_definitions.is_none());
    let objects = ReportInputs::from_archive(Some(CachedStatements), None, None, Some("objects")).unwrap();
    assert_eq!(objects.object_definitions, Some("objects"));
    assert!(objects.query_definitions.is_none());
    let activity = ReportInputs::from_archive(Some(PageWaits), Some("poll"), None, None).unwrap();
    assert_eq!(activity.activity, Some("poll"));
    for invalid in [
        ReportInputs::from_archive(None, None, None, Some("objects")),
        ReportInputs::from_archive(Some(QueryRuntime), None, Some("before"), Some("queries")),
        ReportInputs::from_archive(Some(CacheEntryMemory), Some("poll"), Some("before"), None),
    ] {
        assert_refused(invalid, DeliveryProblem::UnsupportedSchema);
    }
}

#[test]
fn a_plain_report_refuses_an_unrelated_baseline_before_opening_it_or_walking_owners() {
    let capture = Capture::basin();
    let read = capture.lend(true).unwrap();
    let admission = SavedAdmission::new(&|| panic!("owner access was not requested"));
    let mut companions = SavedCompanions::none().with_deferred_access(&admission);
    let plain = report(RiverReport::Basin);
    assert_eq!(plain.explain_with(&read, &companions).unwrap().0, RiverReport::Basin);
    companions.baseline = Some(SavedBaseline::deferred(|| panic!("must not open an unrelated baseline")));
    assert_refused(plain.explain_with(&read, &companions), DeliveryProblem::UnsupportedSchema);
}

#[test]
fn a_report_cannot_credit_an_unread_baseline_or_open_it_before_primary_integrity() {
    let flood = report(RiverReport::Flood);
    let empty = Capture::new(database(), FLOOD, &[("gauges", 0)]);
    let mut malformed = Capture::flood();
    malformed.rows[0].fact = Some(HostFact::Well);
    let companions = SavedCompanions {
        baseline: Some(SavedBaseline::deferred(|| panic!("these reads do not need a baseline"))),
        ..SavedCompanions::none()
    };
    assert_refused(flood.explain_with(&empty.lend(true).unwrap(), &companions), DeliveryProblem::UnsupportedSchema);
    assert_refused(flood.explain_with(&malformed.lend(true).unwrap(), &companions), DeliveryProblem::Integrity);
}

#[test]
fn the_host_and_a_narrowed_report_share_the_same_lazy_owner_decision() {
    let walks = Cell::new(0);
    let check = || {
        walks.set(walks.get() + 1);
        Err(DeliveryProblem::Integrity.error())
    };
    let admission = SavedAdmission::new(&check);
    let host: SavedCompanions<'_, HostFact, HostDataset> = SavedCompanions::none().with_deferred_access(&admission);
    let own = host.narrow(river, FLOOD).unwrap();
    assert_eq!(walks.get(), 0);
    assert_refused(own.require_access(), DeliveryProblem::Integrity);
    assert_refused(host.require_access(), DeliveryProblem::Integrity);
    assert_refused(admission.require(), DeliveryProblem::Integrity);
    assert_eq!(walks.get(), 1);
}

#[test]
fn baseline_failure_is_propagated_and_a_previous_read_cannot_credit_a_later_report() {
    let report = report(RiverReport::Flood);
    let primary = Capture::flood();
    let empty = Capture::new(database(), FLOOD, &[("gauges", 0)]);
    let prior = Capture::flood();
    let loads = Cell::new(0);
    let companions = SavedCompanions {
        baseline: Some(SavedBaseline::deferred(|| {
            loads.set(loads.get() + 1);
            if loads.get() == 1 { prior.lend(true) } else { Err(DeliveryProblem::InvalidContract.error()) }
        })),
        ..SavedCompanions::none()
    };
    let current = primary.lend(true).unwrap();
    assert!(report.explain_with(&current, &companions).is_ok());
    assert_refused(report.explain_with(&empty.lend(true).unwrap(), &companions), DeliveryProblem::UnsupportedSchema);
    assert_eq!(loads.get(), 1);
    assert_refused(report.explain_with(&current, &companions), DeliveryProblem::InvalidContract);
    assert_eq!(loads.get(), 2);
}
