//! A provider whose server answers a read as its declaration recorded it. So a new read needs no script of its own.
use crate::{MssqlProvider, read::scripted};
use culprit_model::ErrorCode;
pub use culprit_mssql_knowledge::test_support::elastic_pool;
pub use culprit_mssql_knowledge::test_support::recorded::{
    Asked, Lacks, Needed, OnlyRead, Product, RealColumns, Recorded, Sent, asks_for_columns,
};
use culprit_mssql_knowledge::{
    session::scripted::refusal,
    test_support::recorded::{HOST, PORT},
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

/// A provider that is connected to this server.
pub fn provider(server: &Recorded, lacks: Option<&Lacks>) -> (MssqlProvider, Arc<Mutex<Asked>>) {
    let asked = Arc::new(Mutex::new(Asked::default()));
    let (server, trace, lacks) = (server.clone(), asked.clone(), lacks.cloned());
    let answered = move |sql: &str, parameters: &[_], limits: &[usize]| {
        (server.answer(&mut trace.lock().unwrap(), lacks.as_ref(), sql, parameters, limits), None)
    };
    (scripted::batch_provider(HOST, PORT, Arc::new(answered)).unwrap(), asked)
}

/// The same server for a whole scan. Its login may read nothing else than what the recording has.
pub fn scanned(server: &Recorded, lacks: Option<&Lacks>) -> MssqlProvider {
    let asked = Mutex::new(Asked::default());
    let (server, lacks) = (server.clone(), lacks.cloned());
    let answered = move |sql: &str, parameters: &[_], limits: &[usize]| {
        let answer = if sql.contains("AS version_banner") {
            Ok(vec![vec![server.probed()]])
        } else if server.is_asked(sql, parameters) {
            server.answer(&mut asked.lock().unwrap(), lacks.as_ref(), sql, parameters, limits)
        } else {
            Err(refusal(ErrorCode::PermissionDenied, 300))
        };
        (answer, None)
    };
    scripted::batch_provider(HOST, PORT, Arc::new(answered)).unwrap()
}

/// The same server on a busy machine. The first answer to a statement with this text comes so late.
pub fn late_provider(server: &Recorded, (text, late): (&'static str, Duration)) -> (MssqlProvider, Arc<Mutex<Asked>>) {
    let asked = Arc::new(Mutex::new(Asked::default()));
    let (server, trace) = (server.clone(), asked.clone());
    let answered = move |sql: &str, parameters: &[_], limits: &[usize]| {
        let mut asked = trace.lock().unwrap();
        if sql.contains(text) && !asked.sent.iter().any(|sent| sent.sql.contains(text)) {
            std::thread::sleep(late);
        }
        (server.answer(&mut asked, None, sql, parameters, limits), None)
    };
    (scripted::batch_provider(HOST, PORT, Arc::new(answered)).unwrap(), asked)
}
