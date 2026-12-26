use super::{ActivityCounters, CounterLifetime, append_counter_fields};

mod own;
mod reads;

#[test]
fn optional_request_page_server_counts_remain_exact_and_never_turn_session_context_into_request_work() {
    let counters = ActivityCounters {
        page_server_reads: Some(culprit_model::Counter::new(9007199254740993)),
        ..Default::default()
    };
    let mut fields = Vec::new();
    append_counter_fields(&mut fields, &counters, CounterLifetime::CurrentRequest);
    assert_eq!(
        fields.iter().find(|field| field.key == "request_page_server_reads").unwrap().value.as_deref(),
        Some("9007199254740993")
    );
    fields.clear();
    append_counter_fields(&mut fields, &counters, CounterLifetime::Session);
    assert!(!fields.iter().any(|field| field.key == "request_page_server_reads"));
    let session_fields = fields.clone();
    append_counter_fields(&mut fields, &ActivityCounters::default(), CounterLifetime::CurrentRequest);
    assert!(fields.starts_with(&session_fields));
    assert!(!fields.iter().any(|field| field.key == "request_page_server_reads"));
}
