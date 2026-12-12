//! A source-free SQL Server event accepted by both the CLI log reader and the MCP document tool.
use super::disclosure_probe::{DATABASE, HOST, LOGIN, VALUE};

pub fn marked_event_xml() -> String {
    format!(
        r#"<event name="attention" package="sqlserver" timestamp="2020-01-01T12:00:00Z">
            <action name="sql_text" package="sqlserver"><value>SELECT '{VALUE}'</value></action>
            <action name="database_name" package="sqlserver"><value>{DATABASE}</value></action>
            <action name="client_hostname" package="sqlserver"><value>{HOST}</value></action>
            <action name="username" package="sqlserver"><value>{LOGIN}</value></action>
        </event>"#
    )
}
