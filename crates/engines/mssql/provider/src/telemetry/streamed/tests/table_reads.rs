//! Plays each read of the table against the answers that it recorded, on every server that it admits, and checks what every
//! read has to keep. So a new read needs no script here.
use super::*;
use crate::telemetry::{
    held::tests::{
        Captured,
        server::{HOST, PORT, ScriptedSession, Server},
    },
    streamed::table_script::{self, Product},
};
use culprit_mssql_knowledge::{
    activity::{MssqlActivityPoint, reads::page_server_reads::Availability},
    capture_recipes::CaptureRead,
    facts::MssqlFact,
    reads::{
        Answers, CUSTOMER_VALUE, DatasetRead, Listed, Paged, PagedRead, Point, PointRead, ReadRow, ReadVisitor, Texts,
    },
    session::{FrozenDeclaration, FrozenRequest, Opening, StreamDeclaration, StreamHolder, StreamRequest},
    test_support::engine,
};
use culprit_protocol::{CollectionBudget, CollectionSubject, DefinitionFields, SourceShutdown};
use futures_util::{FutureExt, future::LocalBoxFuture};
use serde_json::Value;
use std::collections::BTreeSet;

type Fact = MssqlFact<MssqlActivityPoint, (), ()>;

pub(in crate::telemetry) struct Play<'a>(pub(in crate::telemetry) &'a CaptureRead);

impl<'a> ReadVisitor for Play<'a> {
    type Output = LocalBoxFuture<'a, Vec<Captured>>;

    fn point<R: PointRead>(self) -> Self::Output {
        async move {
            let mut captured = Vec::new();
            for (server, mut session) in sessions::<R>(self.0) {
                let mut capture = Point::<R>::default().capture(opening(self.0)).unwrap();
                let frame = capture.observe(&mut session).await.unwrap();
                assert!(capture.verify(&mut session).await.unwrap());
                keeps_the_rules::<R>(self.0, frame.rows);
                captured.push(Captured { server, statements: session.sent, sources: vec![frame.coverage.source] });
            }
            captured
        }
        .boxed_local()
    }

    fn paged<R: PagedRead>(self) -> Self::Output {
        async move {
            let mut captured = Vec::new();
            for (server, session) in sessions::<R>(self.0) {
                let (statements, rows) = Paged::<R>::default().declare(opening(self.0), Drained(session)).await;
                keeps_the_rules::<R>(self.0, rows);
                captured.push(Captured { server, statements, sources: vec![R::RECIPE.source.into()] });
            }
            captured
        }
        .boxed_local()
    }
}

/// Reads a stream to its end as a capture does, and keeps what it sent and its rows.
struct Drained(ScriptedSession);

impl<Header: Send + Sync + 'static, Row: Send + 'static> StreamHolder<Header, Row> for Drained {
    type Held = LocalBoxFuture<'static, (Vec<String>, Vec<Row>)>;
    fn hold(self, stream: impl StreamDeclaration<Header = Header, Row = Row> + 'static) -> Self::Held {
        async move {
            let mut reader = StreamReader::bind(self.0, stream);
            reader.describe().await.unwrap();
            reader.begin().await.unwrap();
            let mut rows = Vec::new();
            loop {
                let batch = reader.next_batch().await.unwrap();
                rows.extend(batch.rows);
                if batch.complete {
                    break;
                }
            }
            assert!(reader.recheck().await.unwrap().unchanged);
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
            (reader.io.sent, rows)
        }
        .boxed_local()
    }
}

fn opening(read: &CaptureRead) -> Opening {
    let budget = crate::capture_budgets::bind(read.limit, &CollectionBudget::default());
    Opening { subject: CollectionSubject::Database, budget, host: HOST.into(), port: PORT, approval: None }
}

/// Each server that the read admits, with each of its recordings.
fn sessions<R: DatasetRead>(read: &CaptureRead) -> Vec<(String, ScriptedSession)> {
    let recordings = R::recordings();
    assert!(!recordings.is_empty(), "{} has no recording", read.id);
    if matches!(R::Row::TEXTS, Texts::Masked(_)) {
        let said = |answers: &Answers| format!("{:?}", answers.iter().map(|(_, rows)| rows).collect::<Vec<_>>());
        let all = recordings.iter().all(|answers| said(answers).contains(CUSTOMER_VALUE));
        assert!(all, "{}: CUSTOMER_VALUE has to be in the texts that the server answered", read.id);
    }
    let budget = crate::capture_budgets::after_setup(opening(read).budget).unwrap();
    let played = table_script::played::<R>(read).into_iter().map(|(product, answers)| {
        let server = match product {
            Product::SqlServer => Server::Boxed(16),
            Product::ManagedInstance => Server::ManagedInstance(16),
            Product::AzureDatabase => Server::AzureDatabase(Availability::NotApplicable),
        };
        let session = ScriptedSession { query_limit: budget.max_queries, ..server.answering(answers) };
        (format!("{server:?}"), session)
    });
    played.collect()
}

/// What has to hold for the rows of every read.
fn keeps_the_rules<R: Listed>(read: &CaptureRead, rows: Vec<R::Row>) {
    let id = read.id;
    assert!(!rows.is_empty(), "{id}: a recording without a row shows nothing");
    let mut keys = BTreeSet::new();
    for row in rows {
        assert!(row.is_valid(), "{id}: its own row is invalid");
        assert!(keys.insert(row.key().unwrap()), "{id}: two rows have the same key");
        let saved = serde_json::to_value(&row).unwrap();
        let again: R::Row = serde_json::from_value(saved.clone()).unwrap();
        assert_eq!(serde_json::to_value(again).unwrap(), saved, "{id}: a saved row comes back as another one");

        let mut fact: Fact = R::into_fact(row);
        assert_eq!(texts_of(&fact), texts_in(&saved), "{id}: the row declares other texts than it has");
        fact.redact_sample(engine().grammar());
        let masked = serde_json::to_string(&fact).unwrap();
        assert!(!masked.contains(CUSTOMER_VALUE), "{id} shows a customer's value: {masked}");
    }
}

/// Where the row says that its texts are.
fn texts_of(fact: &Fact) -> BTreeSet<String> {
    let mut fields = DefinitionFields::new("");
    fact.record_definitions(&mut fields);
    fields.into_references().into_iter().map(|text| text.pointer.to_string()).collect()
}

/// Where the saved row has a text of the customer. Each one says in its state whether it's there.
fn texts_in(row: &Value) -> BTreeSet<String> {
    fn walk(value: &Value, at: String, found: &mut BTreeSet<String>) {
        match value {
            Value::Object(fields) => {
                if fields.contains_key("sha256") && fields.contains_key("redaction_version") {
                    found.insert(at.clone());
                }
                for (name, value) in fields {
                    walk(value, format!("{at}/{name}"), found);
                }
            }
            Value::Array(values) => {
                for (position, value) in values.iter().enumerate() {
                    walk(value, format!("{at}/{position}"), found);
                }
            }
            _ => {}
        }
    }
    let mut found = BTreeSet::new();
    walk(row, String::new(), &mut found);
    found
}
