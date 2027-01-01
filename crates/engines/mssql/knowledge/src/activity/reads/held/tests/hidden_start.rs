//! A server that hides only when it was started: elastic pools and the Basic, S0 and S1 service objectives show it to a
//! server role alone. The poll follows the sessions all the same, says which role is missing, and says since when the
//! server has certainly been running.
use super::replicas::{OTHER_REPLICA, Reconnecting};
use crate::activity::reads::IdentityDetail;
use crate::activity::reads::held::ActivityReader;
use crate::activity::reads::held::database_context::fixture::epoch_fields;
use crate::activity::reads::held::fixture::{authority, metadata, reader, replace};
use crate::row::{NativeRow, Val};
use culprit_model::{Result, SourceState, StateSourceCoverage, UnplacedAnswer, coverage::HiddenStart};
use culprit_protocol::{CollectionStop, SourceShutdown};

const ROLE: &str = "##MS_ServerStateReader##";
const OWN_LOGIN: &str = "2020-01-01T05:50:00.003";

fn text(value: &str) -> Val {
    Val::Text(value.into())
}

/// The session of the fixture as Azure SQL Database shows it, whose clock is UTC.
fn session(fields: &[(&str, Val)]) -> NativeRow {
    let row = metadata(42);
    let in_utc = |value: &Val| match value {
        Val::Text(at) if at.starts_with("2020-01-01T07:") => Val::Text(at.replace("T07:", "T05:")),
        Val::Text(at) if at.starts_with("2020-01-01T08:") => Val::Text(at.replace("T08:", "T06:")),
        other => other.clone(),
    };
    let columns: Vec<_> = row.columns().map(|(name, value)| (name, in_utc(value))).collect();
    replace(&NativeRow::of(&columns), fields)
}

fn tier(name: &str, role: &str) -> [(&'static str, Val); 3] {
    [("replica_id", Val::Null), ("database_edition", text(name)), ("updateability", text(role))]
}

fn server(row: &NativeRow, shows_start: bool, login: &str) -> NativeRow {
    let row = replace(&authority(row), &epoch_fields(shows_start));
    let login = [("collector_session_id", Val::Int(71)), ("collector_login_without_offset", text(login))];
    let columns: Vec<_> = row.columns().map(|(name, value)| (name, value.clone())).chain(login).collect();
    NativeRow::of(&columns)
}

async fn answered(before: NativeRow, row: NativeRow, after: NativeRow) -> Result<StateSourceCoverage> {
    let replies = vec![Ok(vec![before]), Ok(vec![row]), Ok(vec![after])];
    let (inner, options) = reader(replies, IdentityDetail::AzureDatabase).fixture_parts();
    let session = Reconnecting { inner, after: usize::MAX };
    let mut owner = ActivityReader::new(session, options, "fixture.invalid".into(), 1433);
    let frame = crate::activity::reads::held::census::capture(&mut owner, None).await;
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
    let frame = frame?;
    assert_eq!(frame.rows.len(), 1);
    assert_eq!(frame.context.partition.native_epoch(), None);
    Ok(frame.snapshot.coverage)
}

async fn hides(row: &NativeRow, login: &str) -> StateSourceCoverage {
    let server = server(row, false, login);
    answered(server.clone(), row.clone(), server).await.unwrap()
}

fn since(coverage: &StateSourceCoverage) -> Option<String> {
    coverage.hidden_start.as_ref()?.ran_since.as_ref().map(ToString::to_string)
}

#[tokio::test]
async fn a_poll_without_the_start_is_whole_and_names_the_role_that_shows_it() {
    for (row, product) in [
        (session(&[]), "Hyperscale"),
        (session(&[("updateability", text("READ_ONLY"))]), "Hyperscale"),
        (session(&tier("GeneralPurpose", "READ_WRITE")), "GeneralPurpose"),
        (session(&tier("Basic", "READ_WRITE")), "Basic"),
        (session(&tier("Standard", "READ_WRITE")), "Standard"),
    ] {
        let coverage = hides(&row, OWN_LOGIN).await;
        assert_eq!((coverage.state, coverage.complete_scope), (SourceState::Collected, true), "{product}");
        assert_eq!((&coverage.unplaced, &coverage.server_started_at), (&None, &None), "{product}");
        let HiddenStart { answer, .. } = *coverage.hidden_start.clone().unwrap();
        assert_eq!(answer, UnplacedAnswer::new("sqlserver_start_time", Some(product)).needs(ROLE));
        assert!(coverage.is_valid());
        assert!(coverage.missing_rows_message().unwrap().render().contains(ROLE));
    }
}

#[tokio::test]
async fn a_poll_that_misses_more_than_the_start_follows_nothing() {
    let read_only = session(&tier("GeneralPurpose", "READ_ONLY"));
    let several = UnplacedAnswer::new("sqlserver_start_time", Some("GeneralPurpose")).needs(ROLE);
    let unnamed = session(&[("replica_id", Val::Null)]);
    let state = session(&[("database_wide", Val::Int(0))]);
    for (row, answer, why) in [
        (read_only, Some(several), "all copies that are only read share this name"),
        (unnamed, Some(UnplacedAnswer::new("ReplicaID", Some("Hyperscale"))), "nobody knows which replica it was"),
        (state, None, "sessions of others can be missing"),
        (session(&[("updateability", Val::Null)]), None, "nobody knows whether it takes writes"),
    ] {
        let coverage = hides(&row, OWN_LOGIN).await;
        assert_eq!((coverage.state, coverage.complete_scope), (SourceState::Partial, false), "{why}");
        assert_eq!(coverage.hidden_start, None, "{why}");
        if answer.is_some() {
            assert_eq!(coverage.unplaced, answer, "{why}");
        }
    }
}

#[tokio::test]
async fn the_oldest_login_says_since_when_the_server_has_been_running() {
    let seen = session(&[]);
    assert_eq!(since(&hides(&seen, OWN_LOGIN).await).as_deref(), Some("2020-01-01T05:00:00.153Z"));
    assert_eq!(since(&hides(&seen, "2020-01-01T04:30:00").await).as_deref(), Some("2020-01-01T04:30:00Z"));

    // After a failover this name belongs to another server, and somebody can have logged in there long before.
    let writable = session(&tier("GeneralPurpose", "READ_WRITE"));
    assert_eq!(since(&hides(&writable, OWN_LOGIN).await).as_deref(), Some("2020-01-01T05:50:00.003Z"));
}

#[tokio::test]
async fn a_login_that_is_not_done_and_a_clock_that_is_not_utc_prove_nothing() {
    let seen = session(&[]);
    let unfinished = "1900-01-01T00:00:00";
    assert_eq!(since(&hides(&seen, unfinished).await).as_deref(), Some("2020-01-01T05:00:00.153Z"));
    assert_eq!(since(&hides(&session(&tier("Basic", "READ_WRITE")), unfinished).await), None);

    let local = metadata(42);
    let coverage = hides(&local, OWN_LOGIN).await;
    assert!(coverage.hidden_start.is_some(), "the sessions can still be followed");
    assert_eq!(since(&coverage), None);
}

#[tokio::test]
async fn another_server_or_another_right_in_the_middle_of_a_poll_is_never_followed() {
    let row = session(&[]);
    let closed = server(&row, false, OWN_LOGIN);
    let open = server(&row, true, OWN_LOGIN);
    for (before, after) in [(&closed, &open), (&open, &closed)] {
        let coverage = answered(before.clone(), row.clone(), after.clone()).await.unwrap();
        assert_eq!((coverage.state, &coverage.hidden_start), (SourceState::Partial, &None));
    }
    let other = replace(&closed, &[("replica_id", text(OTHER_REPLICA))]);
    let error = answered(closed, row, other).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
}
