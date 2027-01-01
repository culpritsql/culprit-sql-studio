use crate::{
    collect_cmd::AzureIdentityArgs,
    output::{Format, Out},
};
use clap::Args;
use culprit_core::telemetry::*;
use culprit_model::error::{Error, Result};
use culprit_model::error_detail::CollectionStop;
use culprit_native_collector::collector::fleet::FleetJournal;
use culprit_native_collector::collector::fleet::FleetRunner;
use culprit_native_collector::collector::outbox::Outbox;
use culprit_native_collector::collector::service::collect_fleet;
use culprit_protocol::collector_fleet::MissingIdentity;
use culprit_protocol::{CollectionStatus, FleetCollectionEvent, FleetWork};
use culprit_workspace::Workspace;
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

const MAX_INVENTORY_BYTES: u64 = 16 * 1024 * 1024;
#[derive(Args)]
pub(crate) struct FleetArgs {
    #[arg(long,help=culprit_model::t!("fleet.cli.inventory"))]
    inventory: PathBuf,
    #[arg(long,help=culprit_model::t!("fleet.cli.shard"))]
    shard: String,
    #[arg(long,help=culprit_model::t!("fleet.cli.state"))]
    state: PathBuf,
    #[arg(long,help=culprit_model::t!("outbox.cli.destination"))]
    outbox: PathBuf,
    #[arg(long,value_parser=clap::value_parser!(u32).range(1..),help=culprit_model::t!("fleet.cli.limit"))]
    max_work: Option<u32>,
    #[command(flatten)]
    pub(crate) identity: AzureIdentityArgs,
}
pub(crate) async fn run(ws: &Workspace, args: FleetArgs, out: &Out) -> Result<u8> {
    let inventory = read_inventory(ws.blocking(), &args.inventory).await?;
    inventory.validate(&args.shard)?;
    let journal = FleetJournal::open(&args.state, &inventory, &args.shard).await?;
    let mut outbox = Outbox::open(ws.shared_roster(), &args.outbox)?;
    outbox.recover().await?;
    let cancellation = CancellationToken::new();
    let summary = crate::collection_shutdown::run(&cancellation, async {
        let delivery = outbox.delivery();
        ws.restore_qualifications(&delivery, Default::default(), &cancellation).await?;
        let mut runner = FleetRunner::new(ws, &inventory, &args.shard, &journal, &mut outbox)?;
        let reporter = crate::service_cmd::Reporter::new(out);
        let report = |event: &_| print(event, out);
        collect_fleet(&mut runner, &delivery, &cancellation, args.max_work, &reporter, report).await
    })
    .await?;
    Ok(if summary.incomplete > 0 { 2 } else { 0 })
}
async fn read_inventory(blocking: &culprit_workspace::BlockingPool, path: &Path) -> Result<FleetInventory> {
    let path = path.to_path_buf();
    let bytes = blocking
        .run(move || {
            culprit_admission::durable_fs::read_regular_bounded(&path, MAX_INVENTORY_BYTES)
                .map_err(|_| invalid_inventory())
        })
        .await?;
    serde_json::from_slice(&bytes).map_err(|_| invalid_inventory())
}
fn invalid_inventory() -> Error {
    Error::invalid(culprit_model::t!("fleet.invalid_inventory"))
}
pub(crate) fn print(event: &FleetCollectionEvent, out: &Out) -> Result<()> {
    let line = event_line(event, out.format())?;
    out.event(line)
}

fn event_line(event: &FleetCollectionEvent, format: Format) -> Result<String> {
    if format == Format::Json {
        return serde_json::to_string(event)
            .map_err(|_| Error::internal(culprit_model::t!("collection.manifest_failed")));
    }
    let mut line = description(event);
    if let Some(refused) = &event.refused_followup {
        let (connection, recipe) = (&event.connection, &event.schedule);
        let delay = culprit_model::format::duration(f64::from(refused.rest_hours) * 3_600_000.0);
        line = if event.error_code == Some(culprit_model::ErrorCode::PermissionDenied) {
            culprit_model::t!("fleet.cli.followup_refused", connection = connection, recipe = recipe, delay = delay)
        } else {
            culprit_model::t!("fleet.cli.followup_unsupported", connection = connection, recipe = recipe, delay = delay)
        };
        if let Some(right) = &refused.missing_right {
            line.push('\n');
            line.push_str(right);
        }
    }
    for source in &event.unavailable_sources {
        let nothing = (source.state == culprit_model::SourceState::Unavailable)
            .then(|| culprit_model::t!("evidence.named_source_unavailable", name = &source.source));
        let why = source.missing_rows_message().map(|why| why.render());
        let told = nothing.into_iter().chain(why).collect::<Vec<_>>().join(" ");
        if !told.is_empty() {
            line.push('\n');
            line.push_str(&told);
        }
    }
    for reason in event.cut_lists.iter().filter_map(culprit_model::StateSourceCoverage::cut_message) {
        line.push('\n');
        line.push_str(&reason.render());
    }
    if let Some(untracked) = &event.untracked_sessions {
        let part = if untracked.missing == MissingIdentity::Epoch { "epoch" } else { "member" };
        line.push('\n');
        line.push_str(&culprit_model::t!("fleet.cli.untracked_sessions", connection = &event.connection, part = part));
        if let Some(answer) = &untracked.answer {
            line.push(' ');
            line.push_str(&answer.message().render());
        }
    }
    if let Some(hidden) = &event.hidden_start {
        line.push('\n');
        line.push_str(&hidden.message().render());
    }
    for diagnostic in crate::output::diagnostic_lines(event.diagnostic.as_ref()) {
        line.push('\n');
        line.push_str(&diagnostic);
    }
    if let Some(seconds) = event.next_allowed_seconds {
        let delay = culprit_model::format::duration(f64::from(seconds) * 1_000.0);
        line.push('\n');
        line.push_str(&culprit_model::t!("fleet.cli.next_allowed", delay = delay));
    }
    Ok(line)
}

fn description(event: &FleetCollectionEvent) -> String {
    if event.status == CollectionStatus::Complete {
        match event.work {
            FleetWork::Capture => {
                let state = match event.native_coverage {
                    Some(culprit_model::coverage::SourceState::Partial) => Some("partial"),
                    Some(culprit_model::coverage::SourceState::Unavailable) => Some("unavailable"),
                    Some(culprit_model::coverage::SourceState::NotApplicable) => Some("not-applicable"),
                    Some(
                        culprit_model::coverage::SourceState::Collected | culprit_model::coverage::SourceState::Empty,
                    )
                    | None => None,
                };
                if let Some(state) = state {
                    return culprit_model::t!(
                        "fleet.cli.native_coverage",
                        connection = &event.connection,
                        schedule = &event.schedule,
                        state = state
                    );
                }
                culprit_model::t!("fleet.cli.complete", connection = &event.connection, schedule = &event.schedule)
            }
            FleetWork::DiscoverIntervals => {
                culprit_model::t!("fleet.cli.discovered", connection = &event.connection, schedule = &event.schedule)
            }
            FleetWork::ReadDefinitions => {
                culprit_model::t!("fleet.cli.definitions", connection = &event.connection, schedule = &event.schedule)
            }
            FleetWork::SkipCommitted => {
                culprit_model::t!("fleet.cli.skipped", connection = &event.connection, schedule = &event.schedule)
            }
        }
    } else if event.status == CollectionStatus::Incomplete(CollectionStop::ClockMovedBack) {
        culprit_model::t!("fleet.cli.clock_moved_back", connection = &event.connection, schedule = &event.schedule)
    } else if event.status == CollectionStatus::Incomplete(CollectionStop::AdmissionExpired) {
        culprit_model::t!("fleet.cli.admission_expired", connection = &event.connection, schedule = &event.schedule)
    } else {
        culprit_model::t!("fleet.cli.incomplete", connection = &event.connection, schedule = &event.schedule)
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::error::{DeclaredRight, ExpectedValue, FoundValue, RefusedAnswer, SourceRefusal};
    use culprit_model::{
        ErrorCode, StateSourceCoverage, UnplacedAnswer,
        coverage::{HiddenStart, SourceFailure},
        coverage::{UnreadFiles, UnreadLog},
    };
    use culprit_protocol::{CollectionStatus, FleetCollectionEvent, FleetWork, RefusedFollowup, UntrackedSessions};

    use super::*;
    use clap::Parser;
    #[test]
    fn a_fleet_requires_explicit_inventory_owner_outbox_and_state() {
        let args = [
            "culprit",
            "collect",
            "fleet",
            "--inventory",
            "inventory.json",
            "--shard",
            "alpha",
            "--state",
            "state",
            "--outbox",
            "outbox",
            "--azure-identity",
            "identity.json",
        ];
        let cli = crate::Cli::try_parse_from(args).unwrap();
        let crate::Command::Collect(crate::collect_cmd::CollectCommand::Fleet(args)) = cli.command else {
            panic!("fleet command")
        };
        assert_eq!(args.shard, "alpha");
        assert!(crate::Cli::try_parse_from(["culprit", "collect", "fleet", "--inventory", "inventory.json"]).is_err());
    }

    #[test]
    fn rejected_capture_adds_its_rule_to_the_fleet_event() {
        let failure =
            culprit_model::locate_error!(CollectionStop::InvalidPage.error(), "fleet.capture.manifest_matches_request");
        let mut event = FleetCollectionEvent {
            target: "database".into(),
            connection: "shop".into(),
            schedule: "health".into(),
            work: FleetWork::Capture,
            status: CollectionStatus::Incomplete(CollectionStop::InvalidPage),
            native_coverage: None,
            unavailable_sources: vec![],
            cut_lists: vec![],
            untracked_sessions: None,
            hidden_start: None,
            resting_definitions: None,
            capture: None,
            error_code: Some(failure.code),
            diagnostic: None,
            next_allowed_seconds: None,
            gap: None,
            refused_followup: None,
            followup_delay_ms: None,
            past_load: false,
            times: Default::default(),
        };
        let prior = event_line(&event, Format::Text).unwrap();
        let prior_json = event_line(&event, Format::Json).unwrap();
        event.diagnostic = failure.diagnostic().cloned();
        assert_eq!(
            event_line(&event, Format::Text).unwrap(),
            format!("{prior}\nRule: fleet.capture.manifest_matches_request")
        );
        let json = event_line(&event, Format::Json).unwrap();
        assert_eq!(
            json.replace(",\"diagnostic\":{\"locator\":\"fleet.capture.manifest_matches_request\"}", ""),
            prior_json
        );
    }

    #[test]
    fn a_schedule_that_waits_for_the_clock_says_so() {
        let error =
            culprit_model::locate_error!(CollectionStop::ClockMovedBack.error(), "fleet.window.clock_moved_back");
        let event = FleetCollectionEvent {
            target: "database".into(),
            connection: "shop".into(),
            schedule: "resources".into(),
            work: FleetWork::Capture,
            status: CollectionStatus::Incomplete(CollectionStop::ClockMovedBack),
            native_coverage: None,
            unavailable_sources: vec![],
            cut_lists: vec![],
            untracked_sessions: None,
            hidden_start: None,
            resting_definitions: None,
            capture: None,
            error_code: Some(error.code),
            diagnostic: error.diagnostic().cloned(),
            next_allowed_seconds: None,
            gap: None,
            refused_followup: None,
            followup_delay_ms: None,
            past_load: false,
            times: Default::default(),
        };
        assert_eq!(
            event_line(&event, Format::Text).unwrap(),
            "The clock of this machine was set back, so shop (resources) waits. It goes on when the clock has passed the \
             end of its last read again.\nRule: fleet.window.clock_moved_back"
        );
    }

    #[test]
    fn a_read_that_the_collector_started_too_late_is_no_fault_of_the_database() {
        let error = CollectionStop::AdmissionExpired.error();
        let event = FleetCollectionEvent {
            target: "database".into(),
            connection: "shop".into(),
            schedule: "activity".into(),
            work: FleetWork::Capture,
            status: CollectionStatus::Incomplete(CollectionStop::AdmissionExpired),
            native_coverage: None,
            unavailable_sources: vec![],
            cut_lists: vec![],
            untracked_sessions: None,
            hidden_start: None,
            resting_definitions: None,
            capture: None,
            error_code: Some(error.code),
            diagnostic: None,
            next_allowed_seconds: None,
            gap: None,
            refused_followup: None,
            followup_delay_ms: None,
            past_load: false,
            times: Default::default(),
        };
        assert_eq!(
            event_line(&event, Format::Text).unwrap(),
            "Nothing was sent for shop (activity). The collector wasn't ready to start the read within five seconds."
        );
    }

    #[test]
    fn a_refused_followup_says_how_long_it_rests_and_which_right_is_missing() {
        let event = FleetCollectionEvent {
            target: "database".into(),
            connection: "shop".into(),
            schedule: "mssql.worker-starvation".into(),
            work: FleetWork::Capture,
            status: CollectionStatus::Incomplete(CollectionStop::SourceUnavailable),
            native_coverage: None,
            unavailable_sources: vec![],
            cut_lists: vec![],
            capture: None,
            error_code: Some(culprit_model::ErrorCode::PermissionDenied),
            diagnostic: None,
            next_allowed_seconds: None,
            gap: None,
            untracked_sessions: None,
            hidden_start: None,
            resting_definitions: None,
            refused_followup: Some(RefusedFollowup {
                rest_hours: 1,
                missing_right: Some("It needs a role.".into()),
                repeated: false,
            }),
            followup_delay_ms: None,
            past_load: false,
            times: Default::default(),
        };
        assert_eq!(
            event_line(&event, Format::Text).unwrap(),
            "shop refused mssql.worker-starvation because the login lacks a right. The collector asks again in \
             1 h at the earliest.\nIt needs a role."
        );
        let start = culprit_model::UnplacedAnswer::new("ServerStartTime", None).needs("##MS_ServerStateReader##");
        let hidden = culprit_model::error::SourceRefusal::hidden_server(&start).into_error();
        let without_the_start = FleetCollectionEvent {
            schedule: "mssql.blocking".into(),
            error_code: Some(hidden.code),
            diagnostic: hidden.diagnostic().cloned(),
            refused_followup: Some(RefusedFollowup { rest_hours: 1, missing_right: None, repeated: false }),
            ..event.clone()
        };
        assert_eq!(
            event_line(&without_the_start, Format::Text).unwrap(),
            "shop refused mssql.blocking because the login lacks a right. The collector asks again in 1 h at the \
             earliest.\nFailure class: database.permission\nThe login doesn't have the right \
             ##MS_ServerStateReader##, which this read needs."
        );
        let refusal = culprit_model::error::SourceRefusal::unapproved_release("MySQL 8.0.40", &["MySQL 8.4"]);
        let unsupported = FleetCollectionEvent {
            schedule: "mysql.metadata-locks".into(),
            error_code: Some(culprit_model::ErrorCode::Unsupported),
            diagnostic: refusal.clone().into_error().diagnostic().cloned(),
            refused_followup: Some(RefusedFollowup { rest_hours: 24, missing_right: None, repeated: false }),
            ..event
        };
        assert_eq!(
            event_line(&unsupported, Format::Text).unwrap(),
            format!(
                "shop can't answer mysql.metadata-locks. The collector asks again in 24 h at the earliest, or \
                 when the server restarts.\n{}",
                refusal.message().render()
            )
        );
    }

    #[test]
    fn a_read_that_was_put_off_shows_the_load_that_decided_and_the_next_attempt() {
        use culprit_model::{
            LimitedResource, MeasurementScope,
            error::{DatabaseCode, DatabaseFailure, PressureReading},
        };
        let reading = PressureReading {
            scope: MeasurementScope::Server,
            resource: Some(LimitedResource::Cpu),
            metric: Some("avg_instance_cpu_percent".into()),
            value: Some(78.4),
            limit: Some(70.0),
            sample_age_seconds: Some(12),
        };
        let shown = |error: culprit_model::Error| {
            let event = FleetCollectionEvent {
                target: "database".into(),
                connection: "shop".into(),
                schedule: "health".into(),
                work: FleetWork::Capture,
                status: CollectionStatus::Incomplete(CollectionStop::from_error(&error)),
                native_coverage: None,
                unavailable_sources: vec![],
                cut_lists: vec![],
                untracked_sessions: None,
                hidden_start: None,
                resting_definitions: None,
                capture: None,
                error_code: Some(error.code),
                diagnostic: error.diagnostic().cloned(),
                next_allowed_seconds: Some(120),
                followup_delay_ms: None,
                past_load: false,
                times: Default::default(),
                gap: None,
                refused_followup: None,
            };
            event_line(&event, Format::Text).unwrap()
        };
        let line = |reading: PressureReading| shown(reading.refusal());
        let busy = line(reading.clone());
        for part in ["avg_instance_cpu_percent", "78", "70", "the server", "12.0 s", "2 min"] {
            assert!(busy.contains(part), "{part}: {busy}");
        }
        let unknown = line(PressureReading { value: None, ..reading });
        assert!(unknown.contains("gave no value for avg_instance_cpu_percent"), "{unknown}");
        assert!(line(PressureReading::without_sample(MeasurementScope::Pool, Some(300))).contains("5 min"));
        let absent = line(PressureReading::without_sample(MeasurementScope::Pool, None));
        assert!(absent.contains("the elastic pool") && !absent.contains(" 0"), "{absent}");

        // The server itself had no room for the read, so its number takes the place of a load.
        let (kind, code) = (DatabaseFailure::Unavailable, DatabaseCode::Number(10928));
        let full = culprit_model::Error::database(culprit_model::ErrorCode::ConnectionFailed, kind, Some(code))
            .with_detail(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::Pressure));
        let full = shown(full);
        assert!(full.contains("\nDatabase error 10928\n") && full.contains("2 min"), "{full}");
    }

    #[test]
    fn a_completed_operation_reports_native_coverage_gaps_without_claiming_a_failed_transfer() {
        let mut event = FleetCollectionEvent {
            target: "database".into(),
            connection: "shop".into(),
            schedule: "health".into(),
            work: FleetWork::Capture,
            status: CollectionStatus::Complete,
            native_coverage: None,
            unavailable_sources: vec![],
            cut_lists: vec![],
            untracked_sessions: None,
            hidden_start: None,
            resting_definitions: None,
            capture: None,
            error_code: None,
            diagnostic: None,
            next_allowed_seconds: None,
            gap: None,
            refused_followup: None,
            followup_delay_ms: None,
            past_load: false,
            times: Default::default(),
        };
        let complete = description(&event);
        for state in [
            culprit_model::coverage::SourceState::Partial,
            culprit_model::coverage::SourceState::Unavailable,
            culprit_model::coverage::SourceState::NotApplicable,
        ] {
            event.native_coverage = Some(state);
            let text = description(&event);
            assert_ne!(text, complete);
            assert!(text.contains("shop") && text.contains("health"));
            let json = serde_json::to_value(&event).unwrap();
            assert_eq!(json["native_coverage"], serde_json::to_value(state).unwrap());
            assert_eq!(event.status, CollectionStatus::Complete);
        }
        event.native_coverage = Some(culprit_model::coverage::SourceState::Empty);
        assert_eq!(description(&event), complete);
        let missing = StateSourceCoverage::unavailable("local-state".into(), ErrorCode::NotFound, None);
        let answer = RefusedAnswer::column("is_local", ExpectedValue::Flag, FoundValue::Null);
        let refused = CollectionStop::InvalidPage.error().with_refused_answer(answer.clone());
        let refused =
            StateSourceCoverage::unavailable("topology".into(), refused.code, None).with_refused_answer(&refused);
        let role = SourceFailure::missing(&[DeclaredRight::everywhere("SEE THE LOG")]);
        let hidden = StateSourceCoverage::unavailable("log".into(), role.clone(), None);
        let half = StateSourceCoverage::observed("history".into(), 1, false).with_failure(Some(role));
        let left_out = UnreadFiles { without_zone: 2, ..UnreadFiles::default() };
        let logged = StateSourceCoverage::collected("native-failures".into(), 0)
            .with_unread_log(Some(UnreadLog::Files(left_out)));
        event.unavailable_sources = vec![missing, refused, hidden, half, logged];
        let needs = "The login doesn't have the right SEE THE LOG, which this read needs.";
        assert_eq!(
            event_line(&event, Format::Text).unwrap(),
            format!(
                "{complete}\nlocal-state was unavailable.\ntopology was unavailable. {}\nlog was unavailable. {needs}\n{needs}\n{}",
                answer.message().render(),
                "The times of 2 entries in the server's log don't say how they relate to UTC, so the entries were left \
                 out. Culprit can read them if the server writes the times of its log in UTC."
            )
        );
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["unavailable_sources"][1]["refused"]["column"], "is_local");
        event.unavailable_sources.clear();
        assert!(serde_json::to_value(&event).unwrap().get("unavailable_sources").is_none());
        let unnamed = || UnplacedAnswer::new("ReplicaID", Some("Shop Tier"));
        for (missing, answer, reason) in [
            (MissingIdentity::Epoch, None, "the server's start time couldn't be read."),
            (MissingIdentity::Member, None, "the server that answered couldn't be identified."),
            (
                MissingIdentity::Member,
                Some(unnamed()),
                "the server that answered couldn't be identified. On Shop Tier, the server didn't return a usable ReplicaID.",
            ),
        ] {
            event.untracked_sessions = Some(UntrackedSessions { missing, answer });
            assert_eq!(
                event_line(&event, Format::Text).unwrap(),
                format!("{complete}\nSession incidents can't be tracked for shop, because {reason}")
            );
        }
        event.untracked_sessions = None;
        let answer = UnplacedAnswer::new("started_at", Some("Shop Tier")).needs("SEE THE START");
        event.hidden_start = Some(Box::new(HiddenStart { answer, ran_since: None }));
        assert_eq!(
            event_line(&event, Format::Text).unwrap(),
            format!(
                "{complete}\nThe server doesn't say when it was started, because the login lacks SEE THE START. Culprit \
                 still follows the sessions, but it can't always tell whether the server was restarted between two reads."
            )
        );
        event.hidden_start = None;
        let refused =
            SourceRefusal::missing_for_every_read("sys.first_view", &[DeclaredRight::everywhere("SEE THE VIEW")])
                .into_error();
        event.diagnostic = refused.diagnostic().cloned();
        let lines = event_line(&event, Format::Text).unwrap();
        for said in ["sys.first_view", "SEE THE VIEW", "nothing can be collected here"] {
            assert!(lines.contains(said), "{lines}");
        }
    }
}
