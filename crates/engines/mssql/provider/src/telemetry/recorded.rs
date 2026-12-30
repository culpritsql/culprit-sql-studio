//! A provider whose server answers a read as its declaration recorded it. So a new read needs no script of its own.
use crate::{MssqlProvider, read::scripted};
pub use culprit_mssql_knowledge::test_support::elastic_pool;
pub use culprit_mssql_knowledge::test_support::recorded::{
    Asked, Lacks, Needed, OnlyRead, Product, RealColumns, Recorded, Sent, asks_for_columns,
};
use culprit_mssql_knowledge::test_support::recorded::{HOST, PORT};
use std::sync::{Arc, Mutex};

/// A provider that is connected to this server.
pub fn provider(server: &Recorded, lacks: Option<&Lacks>) -> (MssqlProvider, Arc<Mutex<Asked>>) {
    let asked = Arc::new(Mutex::new(Asked::default()));
    let (server, trace, lacks) = (server.clone(), asked.clone(), lacks.cloned());
    let answered = move |sql: &str, parameters: &[_], limits: &[usize]| {
        (server.answer(&mut trace.lock().unwrap(), lacks.as_ref(), sql, parameters, limits), None)
    };
    (scripted::batch_provider(HOST, PORT, Arc::new(answered)).unwrap(), asked)
}
