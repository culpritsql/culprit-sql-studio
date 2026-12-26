use super::{fixture::row, read};
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;

async fn answered(rows: Vec<NativeRow>) -> Option<(String, f64)> {
    let started = read(&mut FakeRead::new(vec![Ok(rows)])).await.ok()?;
    Some((started.from.at.as_str().into(), started.seconds))
}

#[tokio::test]
async fn a_start_is_known_only_with_its_time_and_age() {
    let start = row("2020-01-01T06:00:00Z", 7_200.0);
    assert_eq!(answered(vec![start.clone()]).await, Some(("2020-01-01T06:00:00Z".into(), 7_200.0)));
    for wrong in [
        replace(&start, &[("started_at", Val::Null)]),
        replace(&start, &[("started_at", Val::Text("2020-01-01T06:00:00".into()))]),
        replace(&start, &[("seconds", Val::Null)]),
        replace(&start, &[("seconds", Val::Float(-1.0))]),
    ] {
        assert_eq!(answered(vec![wrong]).await, None);
    }
    assert_eq!(answered(vec![]).await, None);
    assert_eq!(answered(vec![start.clone(), start]).await, None);
}
