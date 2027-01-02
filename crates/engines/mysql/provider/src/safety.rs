//! Bind each guarded source to its own SQL and resolved driver versions.
mod drivers;
use crate::{
    connect::{Flavor, SESSION_SETUP, session_timeout_sql},
    read::{AUTOCOMMIT, VERSION},
};
use culprit_model::Result;
use culprit_mysql_knowledge::{read_request::ReadDeclaration, reads::session::statement_limit};
use culprit_protocol::declared_read_fingerprint;

pub fn compiled_read_signature(declaration: &ReadDeclaration) -> Result<String> {
    let limit = statement_limit(&declaration.budget());
    // Hash the request SQL, before the driver adds per-session cancellation markers.
    let mut statements = vec![VERSION.to_owned(), AUTOCOMMIT.to_owned()];
    statements
        .extend(SESSION_SETUP.iter().flat_map(|line| [Some(line.sql), line.otherwise]).flatten().map(str::to_owned));
    for flavor in [Flavor::Mysql, Flavor::Mariadb] {
        statements.push(session_timeout_sql(flavor, limit));
    }
    statements.extend(declaration.guarded_templates()?);
    Ok(declared_read_fingerprint(drivers::DRIVERS, &[], statements.iter().map(String::as_str)))
}
