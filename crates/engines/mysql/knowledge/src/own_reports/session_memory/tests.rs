use super::*;
use crate::{
    capture_dataset::MysqlCaptureDataset,
    own_reports::captures::{Capture, Fact, Row, context, redacted},
    reads::{Flavor, ReadRow, sources::SESSION_MEMORY},
    session_memory::tests::observation,
};
use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{
    MeasurementScope, SharedResourceIdentity, SourceId, SourceOutcome, SourceState, StateSourceCoverage,
    engine_access::EngineAccess, t,
};
use culprit_protocol::{own_scan::Place, saved_report::Kept};

const SERVER: &str = "b4571c74-3001-4000-8000-000000000001";

fn server() -> SharedResourceIdentity {
    crate::instance::resource(Flavor::Mysql, SERVER).unwrap()
}

/// A session of that server, read inside the second that the capture lasted.
fn session(thread: &str) -> SessionMemoryObservation {
    let mut session = observation(thread);
    session.source = SESSION_MEMORY.name.into();
    session.identity.qualifiers.insert("server_uuid".into(), SERVER.into());
    session.observed_at = "2020-01-01T00:00:00.250Z".into();
    session.current_context.as_mut().unwrap().observed_at = "2020-01-01T00:00:00.750Z".into();
    session
}

fn capture(sessions: &[SessionMemoryObservation]) -> Capture {
    let rows: Vec<_> = sessions
        .iter()
        .map(|session| {
            Row::own(&session.source, session.key().unwrap(), Fact::SessionMemory(Box::new(session.clone())))
        })
        .collect();
    Capture {
        context: context(server()),
        source: SESSION_MEMORY.name,
        dataset: MysqlCaptureDataset::SessionMemory,
        measured: MeasurementScope::Server,
        scope: None,
        sources: vec![StateSourceCoverage::collected(SESSION_MEMORY.name.into(), rows.len() as u32)],
        records: rows.len() as u32,
        rows,
    }
}

fn report(made: MysqlReport) -> MemoryParticipantsReport {
    let MysqlReport::SessionMemory(report) = made else { panic!("another report") };
    *report
}

/// The facts of a scan. A report only reads them.
struct Facts(Vec<Fact>);

impl ScanFacts<Fact> for Facts {
    fn facts<'a>(&'a self) -> impl Iterator<Item = &'a Fact>
    where
        Fact: 'a,
    {
        self.0.iter()
    }
    fn place(&self, _: Place<'_, Fact>) -> Result<Option<&Fact>> {
        unreachable!()
    }
    fn place_mut(&mut self, _: Place<'_, Fact>) -> Result<Option<&mut Fact>> {
        unreachable!()
    }
    fn fill(&mut self, _: Place<'_, Fact>, _: Option<Fact>) -> Result<()> {
        unreachable!()
    }
    fn add(&mut self, _: &str, _: MeasurementScope, _: Fact) {
        unreachable!()
    }
    fn remove(&mut self, _: &dyn Fn(&Fact) -> bool) {
        unreachable!()
    }
}

fn in_a_scan(fact: Fact) -> Explained<MysqlReport> {
    let scan = ScanFixture::healthy().admit();
    let source = SourceId::parse(SESSION_MEMORY.name).unwrap();
    let sources = [SourceOutcome { source, state: SourceState::Collected, reason: None }];
    let server = &scan.base().fields().server;
    let access = EngineAccess::admitted(scan.engine());
    scanned(&ReportContext { server, identity: None, taken_at: "", sources: &sources, access }, &Facts(vec![fact]))
}

fn kept_by_a_scan(sessions: &[SessionMemoryObservation]) -> Fact {
    let context = context(server());
    Fact::SessionMemorySnapshot(Box::new(SessionMemorySnapshot {
        source: SESSION_MEMORY.name.into(),
        observed_from: context.observed_from,
        observed_until: context.observed_until,
        resource: server(),
        observations: sessions.to_vec(),
    }))
}

#[test]
fn a_scan_and_a_saved_capture_say_the_same_about_the_same_sessions() {
    let sessions = [session("thread-1"), session("thread-2")];
    let live = report(in_a_scan(kept_by_a_scan(&sessions)).report.unwrap());
    assert_eq!(live, report(capture(&sessions).read(Kept::Everything, saved).unwrap()));
    assert_eq!((live.entries.len(), live.source_state), (2, Some(SourceState::Collected)));
}

#[test]
fn a_scan_without_the_read_has_no_report_and_a_broken_read_says_so_under_its_source() {
    let never_asked = in_a_scan(Fact::SessionMemory(Box::new(session("thread-1"))));
    assert!(never_asked.report.is_none() && never_asked.refused.is_empty());
    let broken = in_a_scan(kept_by_a_scan(&[session("thread-1"), session("thread-1")]));
    let [refused] = broken.refused.as_slice() else { panic!("one source") };
    assert!(broken.report.is_none());
    assert_eq!(refused.source, SESSION_MEMORY.name);
    assert_eq!(refused.reason, message!("view.session_memory.invalid_capture"));
}

#[test]
fn a_session_of_another_server_or_another_time_breaks_the_saved_capture() {
    let whole = |change: &dyn Fn(&mut SessionMemoryObservation)| {
        let mut changed = session("thread-1");
        change(&mut changed);
        capture(&[changed]).read(Kept::Everything, saved)
    };
    assert!(whole(&|_| {}).is_ok());
    let late = "2020-01-01T00:00:02Z";
    for broken in [
        whole(&|session| session.observed_at = late.into()),
        whole(&|session| session.current_context.as_mut().unwrap().observed_at = late.into()),
        whole(&|session| {
            session.identity.qualifiers.insert("server_uuid".into(), "another-server".into());
        }),
    ] {
        assert!(broken.is_err());
    }
    let mut foreign = capture(&[session("thread-1")]);
    *foreign.rows[0].fact() = kept_by_a_scan(&[]);
    assert!(foreign.read(Kept::Everything, saved).is_err(), "a row of another kind");
}

#[test]
fn a_lost_row_makes_the_source_partial_and_leaves_the_others() {
    let mut cut = capture(&[session("thread-1"), session("thread-2")]);
    cut.rows.truncate(1);
    let report = report(cut.read(Kept::Unproven, saved).unwrap());
    assert_eq!((report.entries.len(), report.source_state), (1, Some(SourceState::Partial)));
    assert!(report.source_reason.is_some());
}

#[test]
fn a_reader_gets_the_first_sessions_and_never_what_one_was_running() {
    let sessions: Vec<_> = (0..ENTRY_LIMIT + 1).map(|index| session(&format!("thread-{index}"))).collect();
    let report = report(capture(&sessions).read(Kept::Everything, saved).unwrap());
    let shown = shown(&report, redacted());
    assert_eq!(shown["entries_retained"], ENTRY_LIMIT + 1);
    assert_eq!(shown["entries"].as_array().unwrap().len(), ENTRY_LIMIT);
    assert_eq!(shown["entries"][0]["investigation"], t!("view.session_memory.investigation"));
    assert!(!shown.to_string().contains("context-only-"));
}

#[test]
fn only_the_memory_of_sessions_is_listed_by_a_window_over_the_archive() {
    let made = capture(&[session("thread-1")]).read(Kept::Everything, saved).unwrap();
    assert_eq!(in_window(&made).unwrap().entries.len(), 1);
    assert!(in_window(&MysqlReport::Galera(vec![])).is_none());
}
