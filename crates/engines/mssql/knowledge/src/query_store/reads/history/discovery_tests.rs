use super::fixture::{authority, native_platform, options, pressure, replies, request};
use crate::activity::reads::held::database_context::fixture::epoch_fields;
use crate::query_store::reads::history::discovery::read;
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use crate::sql_parameter::SqlParameter;
use culprit_protocol::{CollectionStop, SourcePartition};

fn interval(id: i64, from: &str, until: &str) -> NativeRow {
    NativeRow::of(&[("id", Val::Int(id)), ("starts", Val::Text(from.into())), ("ends", Val::Text(until.into()))])
}
#[tokio::test]
async fn discovery_pages_preserve_native_boundaries_and_one_fixed_closed_horizon() {
    for edition in [5, 3, 8] {
        let mut request = request();
        let first = interval(17, "2026-11-10T06:00:00.1234567Z", "2026-11-10T07:00:00.1234567Z");
        let second = interval(18, "2026-11-10T07:00:00.1234567Z", "2026-11-10T08:00:00Z");
        let mut reader = replies(edition, vec![first, second.clone()], "2026-11-10T08:01:00Z", authority(edition));
        let page = read(&mut reader, "fixture.invalid", 1433, &request).await.unwrap();
        assert_eq!(page.intervals.len(), 1);
        assert_eq!(page.intervals[0].from, "2026-11-10T06:00:00.123456700Z");
        assert_eq!(page.metadata_from, None, "interval metadata never invents a retained-data horizon");
        assert_eq!(page.database.incarnation.is_some(), edition == 5);
        assert_eq!(page.partition, SourcePartition::Target);
        assert_eq!(reader.calls.len(), if edition == 5 { 7 } else { 10 });
        request.cursor = page.next_cursor.clone();
        assert!(request.cursor.is_some());
        let mut reader = replies(edition, vec![second], "2026-11-10T08:10:00Z", authority(edition));
        let next = read(&mut reader, "fixture.invalid", 1433, &request).await.unwrap();
        assert_eq!(next.observed_at, page.observed_at);
        assert_eq!(next.intervals[0].native_id, "18");
        assert!(next.next_cursor.is_none());
        assert!(reader.calls[if edition == 5 { 5 } else { 6 }].sql.contains("runtime_stats_interval_id>@P6"));
    }
}
#[tokio::test]
async fn pressure_and_unknown_pressure_stop_discovery_before_history_reads() {
    for (cpu, reason) in
        [(Val::Float(80.0), CollectionStop::Pressure), (Val::Null, CollectionStop::PressureUnavailable)]
    {
        let mut reader = FakeRead::new(vec![
            Ok(vec![native_platform(5)]),
            Ok(vec![authority(5)]),
            Ok(vec![replace(&pressure(), &[("avg_cpu_percent", cpu)])]),
        ]);
        assert_eq!(
            CollectionStop::from_error(&read(&mut reader, "fixture.invalid", 1433, &request()).await.err().unwrap()),
            reason
        );
        assert_eq!(reader.calls.len(), 3);
    }
}
#[tokio::test]
async fn a_changed_native_owner_or_repeated_interval_cannot_complete_discovery() {
    for edition in [5, 3, 8] {
        let field = if edition == 5 { "physical_incarnation" } else { "recovery_fork_guid" };
        let mut reader = replies(
            edition,
            vec![],
            "2026-11-10T08:01:00Z",
            replace(&authority(edition), &[(field, Val::Text("changed-native-key".into()))]),
        );
        assert_eq!(
            CollectionStop::from_error(&read(&mut reader, "fixture.invalid", 1433, &request()).await.err().unwrap()),
            CollectionStop::SourceChanged
        );
        let row = interval(17, "2026-11-10T06:00:00Z", "2026-11-10T07:00:00Z");
        let mut reader = replies(edition, vec![row.clone(), row], "2026-11-10T08:01:00Z", authority(edition));
        assert!(read(&mut reader, "fixture.invalid", 1433, &request()).await.is_err());
    }
}
/// Without the right to see when its server started, a primary is saved as the same place before and after a failover.
/// Query Store moves with the database, so the next page starts where the last one ended. `commit_evidence::increases` has
/// the other side: no counter is compared there.
#[tokio::test]
async fn after_a_failover_that_nobody_can_see_the_history_goes_on_where_it_stopped() {
    let hours = ["2026-11-10T05:45:00Z", "2026-11-10T06:45:00Z", "2026-11-10T07:45:00Z"];
    let kept = [interval(17, hours[0], hours[1]), interval(18, hours[1], hours[2])];
    let server = |database: &str, replica: &str, rows: &[NativeRow], at: &str| {
        let says = [
            ("physical_incarnation", Val::Text(database.into())),
            ("replica_id", Val::Text(replica.into())),
            ("observed_at", Val::Text(at.into())),
        ];
        let itself = replace(&replace(&authority(5), &epoch_fields(false)), &says);
        let clock = NativeRow::of(&[("observed_at", Val::Text(at.into())), ("metadata_from", Val::Null)]);
        let answers = [native_platform(5), itself.clone(), pressure(), options(5, true), clock];
        let answers = answers.into_iter().map(|row| vec![row]).chain([rows.to_vec(), vec![itself]]);
        FakeRead::new(answers.map(Ok).collect())
    };
    let before = "11111111-2222-3333-4444-555555555555";
    let after = "66666666-7777-8888-9999-000000000000";

    let mut request = request();
    let mut first = server("physical-before", before, &kept, "2026-11-10T08:01:00Z").with_generation(1);
    let page = read(&mut first, "fixture.invalid", 1433, &request).await.unwrap();
    request.cursor.clone_from(&page.next_cursor);
    let mut second = server("physical-after", after, &kept[1..], "2026-11-10T08:10:00Z").with_generation(2);
    let next = read(&mut second, "fixture.invalid", 1433, &request).await.unwrap();

    assert_eq!((&next.partition, &next.observed_at), (&page.partition, &page.observed_at), "one list of hours");
    let asked =
        &second.calls.iter().find(|call| call.sql.contains("runtime_stats_interval_id>@P6")).unwrap().parameters;
    assert!(matches!(asked.last(), Some(SqlParameter::Integer(17))), "{asked:?}");
    let given: Vec<_> = page.intervals.iter().chain(&next.intervals).collect();
    let [one, two] = given.as_slice() else { panic!("no hour is missing and none comes twice: {given:?}") };
    assert_eq!((one.native_id.as_str(), two.native_id.as_str()), ("17", "18"));
    assert_eq!(one.until, two.from);
    assert!(next.next_cursor.is_none());

    // The new server can't repeat an hour that the old one has already given.
    let mut again = server("physical-after", after, &kept, "2026-11-10T08:10:00Z").with_generation(2);
    assert!(read(&mut again, "fixture.invalid", 1433, &request).await.is_err());
}
