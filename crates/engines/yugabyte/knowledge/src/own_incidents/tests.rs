use super::*;
use crate::{
    capture_dataset::YugabyteCaptureDataset,
    evidence::YSQL_ASH_SOURCE,
    evidence::ended_query::{EndedProcess, TooLargeFiles},
    evidence::rows::FactIn,
    long_waits::{HeldRows, NotAsked, SlowStorage, WaitedFor, YsqlStorageOperation},
    operational_fixture::{FROM, NODE, OTHER, Row, UNTIL, source},
};
use culprit_check_kit::{
    incident_limit::LimitedIncident as _,
    test_support::{extents, opens_from_its_limit_on, saved_incidents},
};
use culprit_model::{StateSourceCoverage, UtcInstant};
use culprit_protocol::{
    diagnostic_revision::NativeIncident,
    own_incidents::OwnIncident as _,
    own_rows::{Lends, test_support::SavedRead},
};
use culprit_yugabyte_portable::reports::TerminationReason;

type Fact = FactIn<Row>;

/// A schedule takes only reads with an approval, and each of them records its server.
#[test]
fn a_capture_that_names_its_server_can_open_the_same_incidents() {
    let source = source(vec![]);
    for recorded in [Recorded::Nothing, Recorded::Acquisition] {
        let read = IncidentRead { source: &source, dataset: DatasetFields::Operational, recorded };
        let families = <Fact as OwnIncidents<SavedRead<YugabyteCaptureDataset>, Row>>::families(&read);
        assert_eq!(families, [Family::Operational]);
    }
}

fn observe(
    row: &Row,
    check: impl FnOnce(&IncidentRead<'_, Fact, SavedRead<YugabyteCaptureDataset>>, &IncidentRow<'_, Fact, Row>),
) {
    let source = source(vec![StateSourceCoverage::collected(row.source.as_str().into(), 1)]);
    let read = IncidentRead { source: &source, dataset: DatasetFields::Operational, recorded: Recorded::Nothing };
    let view = IncidentRow::Operational(RowView { own: row.lend(), row });
    check(&read, &view);
}

#[test]
fn every_incident_keeps_its_saved_form_and_opens_from_its_limit_on() {
    let kinds = YugabyteDiagnosticIncident::CASES;
    let lines = include_str!("../diagnostic_incident/saved.jsonl");
    let saved = saved_incidents::<YugabyteDiagnosticIncident>(kinds, lines, |_| None);
    // Their rows say how far these go, and not what a case keeps.
    let slow = |ms| WaitedFor::Storage { node: NODE.into(), slow_ms: ms };
    let held = |ms| WaitedFor::Row { waited_ms: ms };
    let waits = [slow(29_999), slow(30_000), held(29_999), held(30_000)];
    let waits = waits.map(|why| (kept(&waited(why)), Extent::default()));
    let ended = Row::ended(TerminationReason::TempFileLimit, NODE);
    let extent = Lends::<Fact>::lend(&ended).unwrap().incident_extent();
    let mut shown: Vec<_> = extents(&saved).collect();
    for (row, extent) in waits.into_iter().chain([(ended, extent)]) {
        observe(&row, |read, view| {
            let IncidentRow::Operational(own) = view else { unreachable!() };
            let incident = Fact::incident(Family::Operational, read, view).unwrap();
            let was_over = incident.recovery_policy().old_moment().is_some();
            assert_eq!(incident.moment(Fact::dated_row(read, view)).is_some(), was_over);
            let extent = Fact::extent(read, own).unwrap_or(extent);
            shown.push((incident.trigger().name(), incident.incident_limit(), extent));
        });
    }
    opens_from_its_limit_on(kinds, shown);
}

fn waited(waited_for: WaitedFor) -> LongWait {
    LongWait {
        node: NODE.into(),
        database_oid: 1,
        query_id: "-42".into(),
        request_id: "12345678-1111-2222-3333-444444444444".into(),
        session_on: None,
        operation: Some(YsqlStorageOperation::Write),
        process: Some(34),
        first: "2026-01-03T00:04:10Z".into(),
        last: "2026-01-03T00:04:50Z".into(),
        waited_for,
    }
}

fn kept(wait: &LongWait) -> Row {
    Row::counters(LONG_WAITS_SOURCE, wait.counters("2026-01-03T00:00:00Z", FROM).unwrap())
}

#[test]
fn memory_requires_the_same_node_qualified_row_to_open_and_to_resolve() {
    for (used, open, over) in [(99, false, true), (100, true, false), (101, true, false)] {
        let mut row = Row::memory(NODE, used, 100);
        observe(&row, |read, view| {
            assert_eq!(Fact::incident(Family::Operational, read, view).is_some(), open);
            assert_eq!(Fact::is_over(Family::Operational, read, view), over);
        });
        row.key = Row::memory(OTHER, used, 100).key;
        observe(&row, |read, view| {
            assert!(Fact::incident(Family::Operational, read, view).is_none());
            assert!(!Fact::is_over(Family::Operational, read, view));
        });
    }
    let mut row = Row::memory(NODE, 1, 100);
    row.source = culprit_protocol::ObservedSourceId::new("other");
    observe(&row, |read, view| assert!(!Fact::is_over(Family::Operational, read, view)));
    let point = row.counters.as_mut().unwrap();
    point.identity.qualifiers.insert("node".into(), OTHER.into());
    assert!(!node_below_hard_limit(point, FROM, UNTIL));
}

#[test]
fn a_local_termination_is_grouped_by_cause_and_needs_its_original_key() {
    use TerminationReason::*;
    for (reason, group) in [(TempFileLimit, vec![NODE]), (Sigkill, vec![NODE, "kill"]), (Sigsegv, vec![NODE, "crash"])]
    {
        let mut row = Row::ended(reason, NODE);
        observe(&row, |read, view| {
            let incident = Fact::incident(Family::Operational, read, view).unwrap();
            assert!(incident.is_valid());
            assert_eq!(incident.happens_to(), Some(group));
        });
        row.key.push('0');
        observe(&row, |read, view| assert!(Fact::incident(Family::Operational, read, view).is_none()));
        observe(&Row::ended(reason, OTHER), |read, view| {
            assert!(Fact::incident(Family::Operational, read, view).is_none())
        });
    }
    let ended = |node: &str, reason| {
        let ended_at = UtcInstant::parse(FROM).unwrap();
        YugabyteDiagnosticIncident::YsqlTermination(EndedProcess { node: node.into(), reason, ended_at })
    };
    assert!(!ended(NODE, Other).is_valid());
    assert!(!ended("missing", Sigkill).is_valid());
    assert!(!YugabyteDiagnosticIncident::TempFileLimit(TooLargeFiles { node: "missing".into() }).is_valid());
}

#[test]
fn a_long_wait_explains_only_its_own_incident_and_only_from_its_own_source() {
    let storage = YugabyteDiagnosticIncident::YsqlStorageWait(SlowStorage { node: OTHER.into() });
    let rows = YugabyteDiagnosticIncident::YsqlLockWait(HeldRows { node: NODE.into() });
    let unknown = |slow_node| WaitedFor::Unknown { why: NotAsked::NotAllowed, waited_ms: 40_000, slow_node };
    for (why, expected) in [
        (WaitedFor::Storage { node: OTHER.into(), slow_ms: 40_000 }, Some(&storage)),
        (unknown(Some(OTHER.into())), Some(&storage)),
        (WaitedFor::Row { waited_ms: 40_000 }, Some(&rows)),
        (unknown(None), None),
    ] {
        let wait = waited(why);
        let mut row = kept(&wait);
        observe(&row, |read, view| {
            assert_eq!(Fact::incident(Family::Operational, read, view).as_ref(), expected);
            for incident in [&storage, &rows] {
                let said = (Some(incident) == expected).then(|| wait.explanation());
                assert_eq!(Fact::detail(incident, read, view), said);
            }
        });
        row.source = culprit_protocol::ObservedSourceId::new(YSQL_ASH_SOURCE);
        observe(&row, |read, view| assert_eq!(Fact::incident(Family::Operational, read, view), None));
    }
}
