use super::fixture::azure_platform;
use super::*;
use crate::activity::reads::held::database_context::fixture::row;
use crate::instance::fixture::{epoch, metadata};
use crate::row::{Val, replace};
use crate::session::scripted::{FakeRead, refusal};
use crate::session::{ReadError, ReadResult, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::{Error, ErrorCode, error::SourceRefusal};
use culprit_protocol::{CollectionStop, SourceShutdown};

#[tokio::test]
async fn a_backwards_observation_clock_or_changed_transport_cannot_finish_the_source_context() {
    let backwards = replace(&row(5), &[("observed_at", Val::Text("2020-01-01T05:59:59Z".into()))]);
    let mut reader = FakeRead::new(vec![Ok(vec![azure_platform()]), Ok(vec![row(5)]), Ok(vec![backwards])]);
    let before = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
    let after = before.recheck(&mut reader, "fixture.invalid", 1433).await.unwrap();
    assert_eq!(CollectionStop::from_error(&before.completed(&after).unwrap_err()), CollectionStop::InvalidPage);

    let mut reader = GenerationalRead {
        inner: FakeRead::new(vec![Ok(vec![azure_platform()]), Ok(vec![row(5)]), Ok(vec![row(5)])]),
        generation: 1,
    };
    let before = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
    reader.generation = 2;
    let after = before.recheck(&mut reader, "fixture.invalid", 1433).await.unwrap();
    assert_eq!(CollectionStop::from_error(&before.completed(&after).unwrap_err()), CollectionStop::SourceChanged);
}

/// Every read of Azure SQL Database begins with one of these two statements.
#[tokio::test]
async fn a_server_that_refuses_the_first_view_is_told_with_its_right_and_with_what_stays_unread() {
    for (code, number) in [(ErrorCode::PermissionDenied, 300), (ErrorCode::PermissionDenied, 262)] {
        let denied = || Err(refusal(code, number));
        let mut of_server = FakeRead::new(vec![Ok(vec![azure_platform()]), denied()]);
        let mut of_database = FakeRead::new(vec![denied()]);
        for error in [
            Context::read(&mut of_server, "fixture.invalid", 1433).await.err().unwrap(),
            crate::database_identity::read_azure(&mut of_database).await.unwrap_err(),
        ] {
            let diagnostic = error.diagnostic().unwrap();
            let Some(SourceRefusal::MissingRight { rights, every_read_asks }) = &diagnostic.refusal else {
                panic!("{error:?}")
            };
            assert_eq!(every_read_asks.as_deref(), Some("sys.dm_user_db_resource_governance"));
            let named = ["VIEW DATABASE STATE (Azure SQL", "##MS_ServerStateReader## (Azure SQL elastic pool, Basic"];
            assert!(rights.len() == 2 && rights.iter().zip(named).all(|(right, name)| right.starts_with(name)));
            assert_ne!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
            let said = error.to_string();
            assert!(said.contains("nothing can be collected here"), "{said}");
            assert!(diagnostic.native_code().is_some(), "the number of the server's own error stays");
        }
    }
    let mut busy = FakeRead::new(vec![Err(refusal(ErrorCode::QueryFailed, 1205))]);
    let error = crate::database_identity::read_azure(&mut busy).await.unwrap_err();
    assert_eq!(error.diagnostic().and_then(|diagnostic| diagnostic.refusal.as_ref()), None);
}

struct GenerationalRead {
    inner: FakeRead,
    generation: u64,
}
#[async_trait::async_trait]
impl SqlServerSession for GenerationalRead {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::test_support::engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) -> ReadResult<Vec<NativeRow>> {
        self.inner.query(sql, parameters, limit).await
    }
    fn queries(&self) -> u32 {
        self.inner.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        Some(self.generation)
    }
    async fn close(&mut self) -> SourceShutdown {
        self.inner.close().await
    }
}

/// Script the same current-owned transition as ReadSession, including legitimate first acquisition.
struct HeldEpochRead {
    inner: FakeRead,
    held: Option<u64>,
    lose_epoch_owner: bool,
}
#[async_trait::async_trait]
impl SqlServerSession for HeldEpochRead {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::test_support::engine()
    }
    async fn query(
        &mut self,
        sql: &str,
        parameters: Vec<SqlParameter>,
        limit: usize,
    ) -> crate::session::ReadResult<Vec<NativeRow>> {
        let result = self.inner.query(sql, parameters, limit).await;
        match self.inner.queries() {
            1 if result.is_ok() => self.held = Some(1),
            2 if self.lose_epoch_owner => self.held = None,
            _ => (),
        }
        result
    }
    fn queries(&self) -> u32 {
        self.inner.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        self.held
    }
    async fn close(&mut self) -> SourceShutdown {
        self.held = None;
        self.inner.close().await
    }
}

#[tokio::test]
async fn optional_epoch_transport_loss_stops_before_projection_and_preserves_the_original_error() {
    for failure in [false, true] {
        let original = Error::new(ErrorCode::PermissionDenied, "controlled optional epoch failure");
        let mut reader = HeldEpochRead {
            inner: FakeRead::new(vec![
                Ok(vec![metadata()]),
                if failure { Err(ReadError::Source(original.clone())) } else { Ok(vec![epoch(100)]) },
            ]),
            held: None,
            lose_epoch_owner: true,
        };
        assert_eq!(reader.connection_generation(), None);
        let error = Context::read(&mut reader, "fixture.invalid", 1433).await.err().unwrap();
        assert_eq!(reader.connection_generation(), None);
        if failure {
            assert_eq!(error.code, original.code);
            assert_eq!(error.detail, original.detail);
            assert_eq!(error.message, original.message);
        } else {
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        }
        assert_eq!(reader.queries(), 2, "no database projection or replacement authority read after ownership loss");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.inner.closed, 1);
    }
}
#[tokio::test]
async fn optional_epoch_unavailability_on_the_unchanged_held_connection_preserves_raw_unqualified_context() {
    let original = Error::new(ErrorCode::PermissionDenied, "controlled optional epoch failure");
    let mut reader = HeldEpochRead {
        inner: FakeRead::new(vec![Ok(vec![metadata()]), Err(ReadError::Source(original)), Ok(vec![row(3)])]),
        held: None,
        lose_epoch_owner: false,
    };
    let context = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
    assert_eq!(reader.connection_generation(), Some(1));
    assert!(!context.is_qualified());
    let state = culprit_model::SourceFailure::missing(crate::rights::SERVER_STATE.named);
    assert_eq!(context.qualification_error, Some(state), "what the views about the server need");
    assert_eq!(context.capture_context().unwrap().epoch, None);
    assert_eq!(reader.queries(), 3);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// The hint and the declared right come from the host. These words say who has to run what.
#[tokio::test]
async fn whoever_may_not_see_which_server_answers_learns_what_an_administrator_has_to_run() {
    let refused = || Err(crate::session::scripted::refusal(ErrorCode::PermissionDenied, 300));
    for (major, right) in [("15", "VIEW SERVER STATE"), ("16", "VIEW SERVER PERFORMANCE STATE")] {
        let platform = replace(&metadata(), &[("major", Val::Text(major.into()))]);
        let database = replace(&row(3), &[("major", Val::Int(major.parse().unwrap()))]);
        let mut reader = FakeRead::new(vec![Ok(vec![platform.clone()]), refused(), Ok(vec![database])]);
        let context = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        let of_a_database = context.require_server().unwrap_err();
        // The server says who asks only together with its database, so a read of the whole server doesn't know it yet.
        let of_the_server = instance::read(&mut FakeRead::new(vec![Ok(vec![platform]), refused()])).await;
        for (error, login) in [(of_a_database, "monitor"), (of_the_server.err().unwrap(), "<login>")] {
            let says = format!(
                "This login may not see the state of the server, and this read needs it. Ask an administrator to run \
                 GRANT {right} TO [{login}];"
            );
            assert_eq!(error.message, says);
            assert!(error.is_about_a_right(), "the host adds the right that the read declares");
        }
    }
}
