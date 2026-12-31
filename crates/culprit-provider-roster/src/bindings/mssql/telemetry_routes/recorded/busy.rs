//! A read of event files asks for as many events as it has time for, and it knows that from the time of its answers. A
//! recording has the events of one way through the files.
use super::*;
use culprit_mssql_provider::native_test_support::scripted::recorded::late_provider;
use std::time::Duration;

const EVENTS: &str = "sys.fn_xe_file_target_read_file(@P2";
/// With such an answer, a read asks for fewer events the next time.
const LATE: Duration = Duration::from_millis(500);

#[tokio::test]
async fn a_recording_is_played_the_same_way_on_a_busy_machine() {
    let mut played = BTreeSet::new();
    for (read, servers) in recorded() {
        for server in &servers {
            let (on, request) = (format!("{} on {:?}", read.id, server.product), request(read, server).await);
            if !read.sql.templates(&request.budget).unwrap().iter().any(|sql| sql.contains(EVENTS)) {
                continue;
            }
            let opened = (server, OpenedBy::Somebody);
            let usual = play(read, &request, opened, None).await.asked.sent;
            let busy = played_by(late_provider(server, (EVENTS, LATE)), read, &request, opened).await;
            assert!(busy.answer.is_ok(), "{on}: {:?}", busy.answer.err());
            assert_eq!(busy.asked.sent, usual, "{on}");
            played.insert(read.id);
        }
    }
    assert!(played.len() > 1, "{played:?}");
}
