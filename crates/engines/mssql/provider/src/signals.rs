//! Scripted scan observations use the same settlement and publication path as production.

pub(crate) use culprit_mssql_knowledge::resources::scan_pressure::signals::{
    compile_signals, connection_reuse_signals,
};

#[path = "signals/compilation_tests.rs"]
mod compilation_tests;
