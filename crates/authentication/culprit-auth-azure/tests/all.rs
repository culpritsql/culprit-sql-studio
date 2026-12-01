use culprit_auth_azure::interactive_http::Reply;

#[test]
fn interactive_reply_exposes_the_http_status_to_callers() {
    for status in [200, 400, 429] {
        let reply = Reply::from_json(status, serde_json::Value::Null);
        let observed: u16 = reply.status;
        assert_eq!(observed, status);
    }
}
