//! What the scripted servers answer when the driver asks them every read that a schedule can have.
use super::{Answers, MINUTE, Scripted, Server, Troubles, resource, start};
use crate::{MysqlProvider, telemetry::MysqlNativeSource};
use culprit_model::{ErrorCode, Result, SharedResourceIdentity, UtcInstant};
use culprit_mysql_knowledge::{
    read_request::{CaptureSelection, ReadDeclaration, ReadKind},
    reads::capture::recipes::DECLARED,
};
use culprit_protocol::{CollectionBudget, RecipePurpose, SourceShutdown, connection::ConnectionSpec};
use culprit_read::{
    NativePagedCapture as _,
    scripted_trouble::{Clock, Loopback, Moment, Running, ServerTime},
};
use std::{collections::BTreeMap, sync::Arc, time::SystemTime};

/// Asks one server of this release that has all troubles at once. Gives what went wrong, and what it answered.
pub async fn asks_of_release(version: &'static str) -> (Vec<String>, Answers) {
    let server = Server { version, is_replica: false, troubles: Troubles::Every };
    let running = start(server, in_the_trouble()).await;
    let options = [("ssl-mode".to_owned(), "DISABLED".to_owned())].into();
    let wrong = asks(&running, &server, options, None).await;
    let answered = std::mem::take(&mut *running.server.downcast_ref::<Scripted>().unwrap().answered.lock().unwrap());
    (wrong, answered)
}

fn in_the_trouble() -> Clock {
    let lasts_from = ServerTime::from(SystemTime::now()) - 10 * MINUTE;
    let over_from = lasts_from + 60 * MINUTE;
    Arc::new(move || Moment { now: SystemTime::now().into(), lasts_from, over_from })
}

/// `has` is the read that this server can't refuse.
async fn asks(running: &Running, server: &Server, options: BTreeMap<String, String>, has: Option<&str>) -> Vec<String> {
    let provider = MysqlProvider::new(&ConnectionSpec {
        host: "db.invalid".into(),
        transport: Some(Arc::new(Loopback(running.port))),
        user: Some("culprit".into()),
        password: Some("made up".into()),
        database: Some("shop".into()),
        options,
        ..Default::default()
    });
    let (provider, member) = (provider.unwrap(), resource(server));
    let mut wrong = vec![];
    for declared in DECLARED.iter().filter(|read| read.purpose == RecipePurpose::Baseline) {
        match read(&provider, declared, &member).await {
            Ok(true) => {}
            Err(error) if error.code == ErrorCode::Unsupported && has != Some(declared.id) => {}
            other => wrong.push(format!("{}: {other:?}", declared.id)),
        }
    }
    wrong.extend(running.unknown.all().into_iter().map(|sql| format!("no answer to {sql}")));
    wrong
}

/// Whether it was the same server until its end.
async fn read(provider: &MysqlProvider, declared: &ReadDeclaration, server: &SharedResourceIdentity) -> Result<bool> {
    let at = |time: SystemTime| {
        let since = time.duration_since(SystemTime::UNIX_EPOCH).unwrap();
        UtcInstant::from_millis(since.as_millis().try_into().unwrap()).unwrap().into_string()
    };
    let now = SystemTime::now();
    let selection = match declared.kind {
        ReadKind::Activity => CaptureSelection::Activity,
        ReadKind::DeadlockHistory => CaptureSelection::DeadlockHistory { from: at(now - 5 * MINUTE), until: at(now) },
        ReadKind::Snapshot(kind) => CaptureSelection::Paged(kind),
        ReadKind::Instance(read) => CaptureSelection::Instance { identity: server.clone(), read },
        _ => panic!("no schedule has {}", declared.id),
    };
    let budget = declared.bounded(&CollectionBudget::default());
    match provider.open_capture(selection, &budget)? {
        MysqlNativeSource::Frozen(mut capture) => {
            let verified = match capture.observe().await {
                Ok(_) => capture.verify().await,
                Err(error) => Err(error),
            };
            let closed = capture.close().await;
            verified.map(|is_same| is_same && closed == SourceShutdown::Quiescent)
        }
        MysqlNativeSource::Paged(mut capture) => {
            let verified = async {
                capture.describe().await?;
                capture.begin().await?;
                while !capture.next_batch().await?.complete {}
                Ok(capture.recheck().await?.unchanged)
            };
            let verified = verified.await;
            let closed = capture.close().await;
            verified.map(|is_same| is_same && closed == SourceShutdown::Quiescent)
        }
    }
}

/// The test of the whole collector takes minutes, so a statement without an answer shows here first. The clock is that of
/// the collector's test too: it runs on whenever every task waits.
#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn the_driver_gets_an_answer_from_each_server_to_every_read_that_a_schedule_can_have() {
    let mut wrong = vec![];
    for trouble in super::troubles() {
        let version = if trouble.shown_by.starts_with("mariadb.") { super::MARIADB } else { super::MYSQL };
        let server = super::server(trouble.kind, version);
        let running = (trouble.start)(in_the_trouble()).await;
        let options = trouble.options.into_iter().map(|(name, value)| (name.into(), value)).collect();
        let found = asks(&running, &server, options, Some(trouble.shown_by)).await;
        wrong.extend(found.into_iter().map(|problem| format!("{}: {problem}", trouble.kind)));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
