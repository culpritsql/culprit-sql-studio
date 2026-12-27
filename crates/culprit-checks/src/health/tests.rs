use culprit_check_kit::test_support::{ScanFixture, counted_for, profile::PROFILE};
use culprit_model::{
    CounterStart, Profile, ServerPolicyInput, catalog_key,
    deadlock::DeadlockReport,
    finding::{Actionability, Category, SubjectKind},
    profile::{NativeReadingPresentation, ReportingProfile},
    resources::{DataIoAccounting, ResourceSample, SignalRule, SignalUnit, signal_id},
    t,
};

use super::*;
use crate::refine::test_support;

fn finding(check: &str) -> Finding {
    let subject = test_support::subject(SubjectKind::Database, "orders");
    test_support::finding(check, "7", Category::Configuration, subject)
}

fn measured(label: Message, scope: MeasurementScope) -> Signal {
    let mut signal = Signal::new("signal", label, 1.0, SignalUnit::Count, SignalScope::Now);
    signal.measurement_scope = Some(scope);
    signal
}

#[test]
fn a_server_wide_label_reads_without_its_scope_only_where_the_label_words_it() {
    let server = MeasurementScope::Server;
    // The scope this module wraps around a label.
    let wrapped = message!("health.label.whole_server", label = message!("provider.mssql.signal.shared"));
    assert_eq!(label_within_server(&measured(wrapped, server)).unwrap(), t!("provider.mssql.signal.shared"));
    // SQL Server's labels carry the scope in a keyword.
    let page_life = |whole: MessageValue| message!("provider.mssql.signal.page_life", whole = whole);
    let plain = message!("provider.mssql.signal.page_life", whole = MessageValue::keyword("other")).render();
    let signal = measured(page_life(MessageValue::keyword("server")), server);
    assert_ne!(signal.label_message.render(), plain);
    assert_eq!(label_within_server(&signal).unwrap(), plain);
    let mut saved = page_life(MessageValue::keyword("server"));
    if let Message::Catalog { arguments, .. } = &mut saved {
        arguments.insert("whole".into(), MessageValue::Text("server".into()));
    }
    assert_eq!(label_within_server(&measured(saved, server)), None);
    // MySQL labels specify how to read a server-wide signal within a group.
    let row_locks = measured(message!("provider.mysql.signal.row_lock_time"), server);
    let within = message!("provider.mysql.signal.row_lock_time", whole = MessageValue::keyword("within")).render();
    assert_ne!(row_locks.label_message.render(), within);
    assert_eq!(label_within_server(&row_locks).unwrap(), within);
    // A whole instance is not the server; a database's label and one without the choice are left alone.
    let instance = message!("provider.mssql.signal.plans_compiled", whole = MessageValue::keyword("instance"));
    assert_eq!(label_within_server(&measured(instance, server)), None);
    assert_eq!(
        label_within_server(&measured(page_life(MessageValue::keyword("server")), MeasurementScope::Database)),
        None
    );
    assert_eq!(label_within_server(&measured(message!("provider.mssql.signal.shared"), server)), None);
}

#[test]
fn declared_signal_key_governs_current_grade_and_zero_queue() {
    let decl: &culprit_check_kit::CheckDecl = &crate::worker_pressure::DECLARATION;
    assert_eq!(decl.id, "worker-pressure");
    let key = decl.graded_signal.as_ref().expect("declared graded signal").key.as_str();
    let declarations = [decl];
    let mut signal = Signal::new(key, "test", 4.0, SignalUnit::Count, SignalScope::Now);
    signal.measurement_scope = Some(culprit_model::MeasurementScope::Database);
    assert_eq!(graded_check(&signal.key, declarations), Some((&declarations[0].id, SignalGradeKind::Queue)));
    apply_grade(
        &mut signal,
        SignalGradeKind::Queue,
        [(Severity::Medium, LocalizedText::engine("observed queue"))].into_iter(),
    );
    assert_eq!(signal.status, SignalStatus::Watch);
    assert_eq!(signal.healthy.as_deref(), Some("observed queue"));
    signal.value = 0.0;
    apply_grade(
        &mut signal,
        SignalGradeKind::Queue,
        [(Severity::High, LocalizedText::engine("earlier queue"))].into_iter(),
    );
    assert_eq!(signal.status, SignalStatus::Good);
    assert_eq!(signal.healthy.as_deref(), Some(t!("health.queue_empty").as_str()));
    signal.scope = SignalScope::Cumulative;
    apply_grade(
        &mut signal,
        SignalGradeKind::Queue,
        [(Severity::High, LocalizedText::engine("cumulative queue"))].into_iter(),
    );
    assert_eq!(signal.status, SignalStatus::Info);
}

/// Declares one rule of each kind. Its `shared` signals count the whole server.
static READS_SIGNALS: Profile = Profile {
    reporting: &ReportingProfile {
        native_readings: Some(&NativeReadingPresentation {
            signal_rules: &[
                SignalRule::explain("explained", catalog_key!("health.explain.rollbacks")),
                SignalRule { label: Some(catalog_key!("health.label.signal_wait")), ..SignalRule::new("relabelled") },
                SignalRule { watch_nonzero_now: true, ..SignalRule::new("queue") },
                SignalRule::new(signal_id::THREADPOOL_WAITING),
            ],
            ..*PROFILE.reporting.native_readings.unwrap()
        }),
        signal_scope: |_: ServerPolicyInput<'_>, key| {
            if key.starts_with("shared") { MeasurementScope::Server } else { MeasurementScope::Database }
        },
        ..*PROFILE.reporting
    },
    ..PROFILE
};

fn signal(key: &str, value: f64, scope: SignalScope) -> Signal {
    let mut signal = Signal::new(key, "Its own label", value, SignalUnit::Count, scope);
    signal.status = SignalStatus::Bad;
    signal
}

/// As a scan shows a number that was counted for these hours.
fn normalized(hours: Option<f64>, signal: Signal) -> Signal {
    let taken_at = ScanFixture::TAKEN_AT;
    let scan = ScanFixture::of(&READS_SIGNALS).admit();
    let counted_from = hours.and_then(|hours| counted_for(hours, taken_at, CounterStart::ServerStart));
    let mut pressure = Pressure { signals: vec![Signal { counted_from, ..signal }], ..Default::default() };
    normalize_pressure_signals(&mut pressure, &scan.base().fields().server, taken_at, scan.engine());
    pressure.signals.remove(0)
}

#[test]
fn a_total_is_graded_only_after_an_hour_of_counting() {
    let status = |scope, hours| normalized(hours, signal("plain", 5.0, scope)).status;
    use SignalScope::{Cumulative, Now, SinceStartup};
    assert_eq!(status(SinceStartup, Some(1.0)), SignalStatus::Bad);
    assert_eq!(status(SinceStartup, Some(0.99)), SignalStatus::Info);
    assert_eq!(status(SinceStartup, None), SignalStatus::Info);
    assert_eq!(status(Now, None), SignalStatus::Bad, "it is read now");
    assert_eq!(status(Cumulative, Some(1_000.0)), SignalStatus::Info);
}

#[test]
fn a_server_wide_signal_says_so_once_and_is_never_this_databases_alarm() {
    let declared = normalized(None, signal("shared", 5.0, SignalScope::Now));
    assert_eq!((declared.label.as_str(), declared.status), ("Its own label (whole server)", SignalStatus::Info));
    assert_eq!(declared.measurement_scope, Some(MeasurementScope::Server));
    let mut known = signal("shared", 5.0, SignalScope::Now);
    known.measurement_scope = Some(MeasurementScope::Server);
    let known = normalized(None, known);
    assert_eq!((known.label.as_str(), known.status), ("Its own label", SignalStatus::Info));
    let own = normalized(None, signal("plain", 5.0, SignalScope::Now));
    assert_eq!((own.label.as_str(), own.status), ("Its own label", SignalStatus::Bad));

    let relabelled = |scope| {
        let mut read = signal("relabelled", 5.0, SignalScope::Now);
        read.measurement_scope = Some(scope);
        normalized(None, read).label
    };
    assert_eq!(relabelled(MeasurementScope::Database), "Scheduling share of recorded waits");
    assert_eq!(relabelled(MeasurementScope::Server), "Scheduling share of recorded waits (whole server)");
}

#[test]
fn an_explained_signal_is_context_and_a_queue_now_is_worth_a_look() {
    let explained = normalized(Some(1_000.0), signal("explained", 5.0, SignalScope::Now));
    assert_eq!(explained.status, SignalStatus::Info);
    assert!(explained.healthy.unwrap().starts_with("Rollbacks can be deliberate"));
    let queue = |waiting: f64, scope| normalized(Some(1_000.0), signal("queue", waiting, scope)).status;
    assert_eq!(queue(1.0, SignalScope::Now), SignalStatus::Watch);
    assert_eq!(queue(0.0, SignalScope::Now), SignalStatus::Info);
    assert_eq!(queue(1.0, SignalScope::SinceStartup), SignalStatus::Info, "a total isn't a queue");
}

#[test]
fn a_signal_takes_its_grade_from_its_own_checks_findings() {
    let scan = ScanFixture::of(&READS_SIGNALS).admit();
    let mut own = finding("worker-pressure");
    (own.severity, own.title) = (Severity::High, "Requests wait for a worker.".into());
    let graded = |found: Vec<Finding>| {
        let mut queue = signal(signal_id::THREADPOOL_WAITING, 4.0, SignalScope::Now);
        queue.measurement_scope = Some(MeasurementScope::Database);
        let mut pressure = Pressure { signals: vec![queue], ..Default::default() };
        grade_signals(scan.engine(), &mut pressure, &[&*crate::worker_pressure::DECLARATION], found.iter());
        pressure.signals[0].status
    };
    assert_eq!(graded(vec![own.clone()]), SignalStatus::Bad);
    let mut another = finding("lock-time");
    another.severity = Severity::High;
    assert_eq!(graded(vec![another]), SignalStatus::Info);
    own.actionability = Actionability::Information;
    assert_eq!(graded(vec![own]), SignalStatus::Info);
}

/// No queue is good. A cleanup holder that keeps nothing is too, and its finding speaks for it.
#[test]
fn an_empty_signal_is_good_only_where_zero_means_nothing_waits() {
    let status = |kind, value: f64, scope, severity: Option<Severity>| {
        let mut read = signal("worker-queue", value, SignalScope::Now);
        read.measurement_scope = scope;
        apply_grade(
            &mut read,
            kind,
            severity.map(|severity| (severity, LocalizedText::engine("It waits."))).into_iter(),
        );
        (read.status, read.healthy)
    };
    use SignalGradeKind::{CleanupHolder, Queue};
    let database = Some(MeasurementScope::Database);
    assert_eq!(status(Queue, 0.0, database, None).0, SignalStatus::Good);
    assert_eq!(status(Queue, 0.0, None, None), (SignalStatus::Info, None), "whose queue it is wasn't read");
    assert_eq!(
        status(CleanupHolder, 0.0, None, None),
        (SignalStatus::Good, Some(message!("health.cleanup_holder").into()))
    );
    assert_eq!(status(CleanupHolder, 5.0, None, None).0, SignalStatus::Info);
    assert_eq!(
        status(CleanupHolder, 5.0, None, Some(Severity::High)),
        (SignalStatus::Bad, Some(LocalizedText::engine("It waits.")))
    );
}

fn sample(at: &str) -> ResourceSample {
    ResourceSample {
        measurement: (),
        data_io_accounting: DataIoAccounting::default(),
        at: at.into(),
        cpu_pct: None,
        data_io_pct: None,
        log_write_pct: None,
        memory_pct: None,
        workers_pct: None,
    }
}

#[test]
fn a_selected_stretch_keeps_what_was_measured_inside_it() {
    let taken_at = "2026-10-11T12:00:00Z";
    let kept = |selected: Option<u32>, hours: f64| {
        let times = [
            "2026-10-11T12:00:01Z",
            "2026-10-11T12:00:00Z",
            "2026-10-11T11:00:01Z",
            "2026-10-11T11:00:00Z",
            "2026-10-11T11:30:00Z",
            "2026-10-11T11:30:00Z",
            "unreadable",
        ];
        let mut samples: Vec<_> = times.map(sample).into();
        let mut deadlocks = DeadlockReport { since_hours: hours, ..Default::default() };
        deadlocks.deadlocks = times
            .into_iter()
            .map(Some)
            .chain([None])
            .map(|at| {
                serde_json::from_value(serde_json::json!({
                    "id": "one", "at": at, "source": "retained", "pattern": "cycle", "objects": [], "processes": [],
                    "resources": [], "headline": "", "explanation": "", "fixes": [],
                }))
                .expect("deadlock")
            })
            .collect();
        select_measurements(&mut samples, Some(&mut deadlocks), taken_at, selected);
        let samples: Vec<_> = samples.iter().map(|sample| sample.at[11..19].to_owned()).collect();
        (samples, deadlocks.deadlocks.len(), deadlocks.since_hours)
    };
    let hour = ["11:00:01", "11:30:00", "12:00:00"].map(String::from).to_vec();
    // Four at a time inside the hour, one that nobody can place and one without a time.
    assert_eq!(kept(Some(60), 48.0), (hour.clone(), 6, 1.0));
    // The deadlocks were kept for half of it.
    assert_eq!(kept(Some(60), 0.5), (hour.clone(), 3, 0.5));
    let mut all = hour;
    all.insert(0, "11:00:00".into());
    all.push("12:00:01".into());
    assert_eq!(kept(None, 48.0), (all, 8, 48.0));
}
