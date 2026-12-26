use crate::read::ReadResult;
use crate::resources::test_support::replace;
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::native_failures::reads::fixture::{
    azure_database, database_ring, database_session, error_xml, newest_events, sys_health_config, xel_row,
};

/// An instance whose own session kept one failed statement.
pub(crate) fn instance_replies() -> Vec<ReadResult<Vec<Rec>>> {
    use crate::instance::test_support::{epoch, metadata};
    let at = "2026-10-11T12:00:00.2234567Z";
    let event = xel_row("/var/opt/mssql/log/system_health_0_100.xel", 512, at, &error_xml(at, 701, 17, false));
    let server = |at: &str| Ok(vec![replace(&metadata(), &[("observed_at", Val::Text(at.into()))])]);
    vec![
        server("2026-10-11T12:00:01Z"),
        Ok(vec![epoch(100)]),
        Ok(vec![sys_health_config()]),
        Ok(vec![newest_events(1)]),
        Ok(vec![event]),
        Ok(vec![sys_health_config()]),
        server("2026-10-11T12:00:02Z"),
        Ok(vec![epoch(100)]),
    ]
}

/// An Azure SQL database whose own session kept one failed statement.
pub(crate) fn database_replies() -> Vec<ReadResult<Vec<Rec>>> {
    let (config, target) = (database_session(), database_ring());
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![azure_database()]),
        Ok(vec![config.clone()]),
        Ok(vec![target]),
        Ok(vec![azure_database()]),
        Ok(vec![config]),
    ]
}
