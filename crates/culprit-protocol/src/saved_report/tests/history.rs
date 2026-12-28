//! The river also keeps a history of its tides, in rows that no other engine has.

use super::*;

#[derive(Debug, PartialEq)]
pub struct Tide(u32);

/// The host's union of every engine's intervals.
enum HostInterval {
    River(Tide),
    Well,
}

impl SavedHistories for RiverFact {
    type Interval = Tide;
    type History = Vec<Tide>;
    const HISTORIES: &'static [SavedHistoryDecl<Self>] = &[SavedHistoryDecl {
        kind: RiverReport::Mouth,
        place: ReportPlace::Shared(&[SharedResourceKind::Instance]),
        archive: Archive::Masked("tides"),
        attach_option: None,
        without_query_grant: WithoutQueryGrant::Masked,
        json: |report, policy| Ok(json!({ "tides": report.1, "operator": policy.is_none() })),
        explain: |history| {
            let RiverFact::Basin(river) = history.scope else {
                return Err(DeliveryProblem::UnsupportedSchema.error());
            };
            let tides = history.rows.iter().map(|tide| format!("{river} {}", tide.0)).collect();
            let state = if history.complete { SourceState::Collected } else { SourceState::Partial };
            Ok((RiverReport::Mouth, tides, vec![state]))
        },
    }];

    fn keep_history<Scan: ScanFacts<Self>>(scan: &mut Scan, tides: Box<Vec<Tide>>) -> Result<()> {
        tides.iter().for_each(|tide| scan.add("tides", MeasurementScope::Server, Self::Level(tide.0)));
        Ok(())
    }
}

fn tides() -> SavedHistoryReport<HostFact, HostInterval, RiverReport, Made> {
    let place = Place::<RiverFact, HostFact, RiverReport, Made> {
        engine: RIVER,
        fact: river,
        kind: |kind| kind,
        report: |made| made,
        // The report of a flood has another owner here, so that one can be told from the other.
        own_report: |made| (made.0 == RiverReport::Mouth).then_some(made),
    };
    bind_saved_histories(place, tide).next().unwrap()
}

fn tide(interval: &HostInterval) -> Option<&Tide> {
    if let HostInterval::River(tide) = interval { Some(tide) } else { None }
}

fn explained(scope: &HostFact, rows: &[HostInterval], complete: bool) -> Result<Made> {
    tides().explain(&SavedHistory { source: "tides", scope, rows: rows.iter().collect(), complete })
}

const DANUBE: HostFact = HostFact::River(RiverFact::Basin("Danube"));

#[test]
fn a_report_gets_every_interval_and_what_the_engine_recorded_about_the_history() {
    let rows = [HostInterval::River(Tide(3)), HostInterval::River(Tide(7))];
    let made = explained(&DANUBE, &rows, true).unwrap();
    assert_eq!(made, (RiverReport::Mouth, vec!["Danube 3".into(), "Danube 7".into()], vec![SourceState::Collected]));
    assert_eq!(explained(&DANUBE, &rows[..1], false).unwrap().2, [SourceState::Partial]);
}

#[test]
fn an_interval_or_a_scope_of_another_engine_refuses_the_history() {
    let rows = [HostInterval::River(Tide(3)), HostInterval::Well];
    assert_refused(explained(&DANUBE, &rows, true), DeliveryProblem::Integrity);
    assert_refused(explained(&HostFact::Well, &rows[..1], true), DeliveryProblem::Integrity);
}

#[test]
fn a_history_of_something_else_is_refused_before_its_intervals_are_read() {
    assert!(tides().accepts(&shared(SharedResourceKind::Instance)).is_ok());
    assert_refused(tides().accepts(&shared(SharedResourceKind::Pool)), DeliveryProblem::UnsupportedSchema);
    assert_refused(tides().accepts(&database()), DeliveryProblem::UnsupportedSchema);
    let of_a_well = shared_of(WELL, SharedResourceKind::Instance);
    assert_refused(tides().accepts(&of_a_well), DeliveryProblem::UnsupportedSchema);
}

#[test]
fn a_local_report_is_shown_by_its_own_engine_only() {
    let made = explained(&DANUBE, &[HostInterval::River(Tide(3))], true).unwrap();
    assert_eq!(tides().json(&made, None).unwrap(), json!({ "tides": ["Danube 3"], "operator": true }));
    let flood = Capture::flood().explain(RiverReport::Flood, true).unwrap();
    assert_refused(tides().json(&flood, None), DeliveryProblem::Integrity);
}

#[test]
fn a_later_scan_keeps_a_history_beside_its_own_facts() {
    let mut scan = Scan::of_the_river(vec![HostFact::Well, HostFact::River(RiverFact::Level(1))]);
    RiverFact::keep_history(&mut scan, Box::new(vec![Tide(3)])).unwrap();
    assert_eq!(scan.facts().collect::<Vec<_>>(), [&RiverFact::Level(1), &RiverFact::Level(3)]);
}
