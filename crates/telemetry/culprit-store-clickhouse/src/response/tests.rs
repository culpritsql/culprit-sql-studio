use super::{Column, MAX_RESPONSE_BYTES, parse};
use culprit_model::{ErrorDetail, error_detail::DeliveryProblem};
use serde_json::json;
fn columns() -> Vec<Column> {
    vec![Column { name: "Exact".into(), kind: "String".into() }]
}
#[test]
fn typed_complete_rows_are_required_even_with_http_success() {
    let value =
        json!({"meta":[{"name":"Exact","type":"String"}],"data":[["18446744073709551615"]],"rows":1,"statistics":{}});
    let bytes = serde_json::to_vec(&value).unwrap();
    assert_eq!(parse(&bytes, &columns(), 1, bytes.len()).unwrap().response_bytes, bytes.len());
    assert!(parse(&bytes, &columns(), 1, bytes.len() - 1).is_err());
    assert_eq!(
        parse(&bytes, &columns(), 1, MAX_RESPONSE_BYTES).unwrap().rows,
        vec![vec![json!("18446744073709551615")]]
    );
    let problem = |bytes: &[u8]| parse(bytes, &columns(), 1, MAX_RESPONSE_BYTES).err().unwrap().detail;
    let changed = json!({"meta":[{"name":"Exact","type":"Float64"}],"data":[[1]],"rows":1});
    let changed_table = Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema));
    assert_eq!(problem(&serde_json::to_vec(&changed).unwrap()), changed_table);
    let more = json!({"meta":[{"name":"Exact","type":"String"}],"data":[["1"],["2"]],"rows":2});
    let too_many = Some(ErrorDetail::Delivery(DeliveryProblem::Capacity));
    assert_eq!(problem(&serde_json::to_vec(&more).unwrap()), too_many);
    // The answer says nothing about the rows that were asked for, so the request failed.
    let unreadable = Some(ErrorDetail::Delivery(DeliveryProblem::Transport));
    for bad in [
        json!({"meta":[{"name":"Exact","type":"String"}],"data":[[]],"rows":1}),
        json!({"meta":[{"name":"Exact","type":"String"}],"data":[["1"]],"rows":2}),
        json!({"meta":[{"name":"Exact","type":"String"}],"data":[["1"]],"rows":1,"exception":"private-error"}),
    ] {
        assert_eq!(problem(&serde_json::to_vec(&bad).unwrap()), unreadable);
    }
    let mut late = bytes.clone();
    late.extend_from_slice(b"\nCode: late database exception");
    for cut in [&late[..], &bytes[..bytes.len() - 2], b"<html>502 Bad Gateway</html>"] {
        assert_eq!(problem(cut), unreadable);
    }
    assert!(parse(&vec![b' '; MAX_RESPONSE_BYTES + 1], &columns(), 1, MAX_RESPONSE_BYTES).is_err());
    assert!(parse(&bytes, &columns(), 0, MAX_RESPONSE_BYTES).is_err());
}
