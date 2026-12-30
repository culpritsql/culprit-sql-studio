use super::*;
use crate::read::SESSION_SETUP;
use culprit_model::plan::digest;
use culprit_sqlite_knowledge::reads::READS;
use std::collections::BTreeSet;

#[tokio::test]
async fn every_capture_sends_exactly_the_statements_of_its_row() {
    /// For the reads that have no type of their own yet, and so no example.
    const ITEMS: &str = "CREATE TABLE items(id INTEGER PRIMARY KEY AUTOINCREMENT, parent INTEGER REFERENCES items(id));
         CREATE INDEX by_parent ON items(parent); INSERT INTO items DEFAULT VALUES; ANALYZE;";
    let directory = tempfile::tempdir().unwrap();
    for read in READS {
        let path = directory.path().join(format!("{}.sqlite", read.id));
        let file = rusqlite::Connection::open(&path).unwrap();
        file.execute_batch(read.dataset.example().unwrap_or(ITEMS)).unwrap();
        drop(file);
        let mut capture = CaptureReader::new(FileReader::new(path.clone()), read, &Default::default()).unwrap();
        assert_eq!(capture.describe().await.unwrap().read.id, read.id);
        let sent: BTreeSet<_> =
            capture.read_metrics().unwrap().templates.into_iter().map(|template| template.template_id).collect();
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
        assert!(read.statements().all(|sql| sql.starts_with("/* culprit */ ")), "{}", read.id);
        let session = SESSION_SETUP.into_iter().chain(["BEGIN DEFERRED", "ROLLBACK"]);
        let declared: BTreeSet<_> = session.chain(read.statements()).map(|sql| digest(sql.as_bytes())).collect();
        assert_eq!(sent, declared, "{} sends other statements than its row declares", read.id);
    }
}
