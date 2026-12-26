//! What a saved run of MySQL's event scheduler is called, and that its local clock places nothing.
use super::*;

#[test]
fn a_saved_last_start_keeps_its_name_and_never_reaches_the_timeline() {
    let saved = r#"{"kind":"mysql-last-start","schema":"shop","name":"purge","created_without_offset":null,"altered_without_offset":null,"started_without_offset":"2026-10-01 02:00:00"}"#;
    let run: EventRunIdentity = serde_json::from_str(saved).unwrap();
    assert_eq!(serde_json::to_string(&run).unwrap(), saved);
    let more = saved.replacen('{', r#"{"position":1,"#, 1);
    assert!(serde_json::from_str::<EventRunIdentity>(&more).is_err());
    let subject = run.subject().unwrap();
    assert_eq!((subject.id.as_ref(), subject.kind), ("shop.purge", JobExecutionKind::LastStart));
    assert!(matches!(subject.timeline, JobTimeline::Unplaced));

    let time = EventRunTime::Local(EventLocalTime {
        started_without_offset: "2026-10-01 02:00:00".into(),
        event_time_zone: None,
        catalog_time_zone: None,
    });
    assert_eq!(serde_json::to_value(&time).unwrap()["kind"], "event-local");
    assert_eq!(time.active_window(), None);
}
