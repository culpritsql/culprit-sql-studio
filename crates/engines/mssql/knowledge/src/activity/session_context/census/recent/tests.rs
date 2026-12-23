use super::*;

fn session<'a>(application: Option<&'a str>, last_end_age_ms: Option<&'a str>) -> RecentSession<'a> {
    RecentSession {
        client: ClientDetails {
            last_end_age_ms,
            application,
            login: Some("reported-login"),
            protocol: Some("42"),
            physical_reads: Some(culprit_model::Counter::new(200)),
            idle_connection: None,
        },
        request_connections: Vec::new(),
    }
}

#[test]
fn management_tool_labels_match_prefixes_only() {
    assert!(excluded_label("MICROSOFT SQL SERVER MANAGEMENT STUDIO - Query"));
    assert!(!excluded_label("customer-SqlServerExtension"));
    assert_eq!(session(Some("AzData"), None).disposition(), RecentClientDisposition::Excluded);
    assert_eq!(session(Some("client-AzData"), Some("0")).disposition(), RecentClientDisposition::Recent);
}

#[test]
fn completion_window_is_exclusive_and_needs_a_client_label_for_inclusion() {
    let program = Some("client");
    assert_eq!(session(program, Some("3599999")).disposition(), RecentClientDisposition::Recent);
    assert_eq!(session(program, Some("3600000")).disposition(), RecentClientDisposition::OutsideWindow);
    assert_eq!(session(None, Some("3600000")).disposition(), RecentClientDisposition::OutsideWindow);
    assert_eq!(session(None, Some("1")).disposition(), RecentClientDisposition::Unknown);
    assert_eq!(session(program, None).disposition(), RecentClientDisposition::Unknown);
    assert_eq!(session(program, Some("-1")).disposition(), RecentClientDisposition::Unknown);
}

#[test]
fn mars_requires_the_same_session_facts_and_counts_distinct_request_tokens_only_once() {
    let request = |connection: &'static str| {
        let mut next = session(Some("client"), Some("0"));
        next.request_connections.push(connection);
        next
    };
    let mut conflict = request("first");
    conflict.client.physical_reads = None;
    assert!(request("second").combine(conflict).is_none());
    let owner = request("first").combine(request("second")).unwrap().combine(request("first")).unwrap();
    let mut fields = Vec::new();
    RecentSession::append_group_fields(&mut fields, std::iter::once(&owner));
    let value = |key: &str| fields.iter().find(|field| field.key == key).unwrap().value.as_deref();
    assert_eq!(value("request_connection_tokens"), Some("2"));
    assert_eq!(value("session_physical_reads"), Some("200"));
    assert_eq!(value("known_idle_primary_connections"), Some("0"));
    assert_eq!(value("unconfirmed_primary_sessions"), Some("1"));
}
