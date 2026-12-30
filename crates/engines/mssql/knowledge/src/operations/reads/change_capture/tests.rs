use super::{Capture, MssqlChangeCaptureFamily, require_owner};
use crate::activity::reads::held::database_context::fixture::{epoch_fields, row};
use crate::activity::reads::held::fixture::replace;
use crate::instance::fixture::azure_metadata;
use crate::local_source::Context;
use crate::row::Val;
use crate::session::FrozenDeclaration;
use crate::session::scripted::FakeRead;

/// Only a connection with a number can show at the end of the read that it is still the same one.
#[tokio::test]
async fn a_read_needs_a_connection_that_it_can_recognise() {
    let asked_over = async |generation: Option<u64>| {
        let io = FakeRead::new(vec![Ok(vec![azure_metadata()]), Ok(vec![row(5)])]);
        let mut io = match generation {
            Some(generation) => io.with_generation(generation),
            None => io.without_generation(),
        };
        let context = Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
        require_owner(&context).is_ok()
    };
    assert!(asked_over(Some(1)).await);
    assert!(!asked_over(Some(0)).await && !asked_over(None).await);
}

/// Without the right to see when its server started, a primary keeps its name and its place over a failover.
#[tokio::test]
async fn a_read_ends_on_the_server_where_it_started() {
    let on = |physical: &str| {
        let hidden = replace(&row(5), &epoch_fields(false));
        replace(&hidden, &[("physical_incarnation", Val::Text(physical.into()))])
    };
    for (last, is_same) in [("physical-before", true), ("physical-after", false)] {
        let answers = vec![Ok(vec![azure_metadata()]), Ok(vec![on("physical-before")]), Ok(vec![on(last)])];
        let mut io = FakeRead::new(answers).with_generation(1);
        let before = Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
        let until = before.activity.at.clone();
        let family = MssqlChangeCaptureFamily::Cdc;
        let context = Some((before, until));
        let capture = Capture { limit: 10, host: "fixture.invalid".into(), port: 1433, context, family };
        assert_eq!(capture.verify(&mut io).await.unwrap(), is_same, "{last}");
    }
}
