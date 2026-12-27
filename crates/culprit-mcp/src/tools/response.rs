//! Shared MCP response admission. This bounds presentation, independently of original-read limits.
pub(super) use super::registry::OUTPUT_LIMIT as MAX_OUTPUT_BYTES;
use culprit_model::{
    ErrorDetail,
    advice_sql::for_any_reader,
    error::{Error, Result},
    error_detail::DeliveryProblem,
    serialization::{JsonSizeError, json_size},
};
use rmcp::model::{CallToolResult, ContentBlock};
use serde::Serialize;
use serde_json::Value;
fn fits(value: &impl Serialize) -> Result<bool> {
    match json_size(value, MAX_OUTPUT_BYTES) {
        Ok(_) => Ok(true),
        Err(JsonSizeError::LimitExceeded) => Ok(false),
        Err(JsonSizeError::Serialization) => Err(DeliveryProblem::Integrity.error()),
    }
}
/// An answer that can't be sent, and how to ask for less.
fn too_large() -> Error {
    let limit = culprit_model::format::bytes(MAX_OUTPUT_BYTES as f64);
    Error::invalid(culprit_model::t!("mcp.error.answer_too_large", limit = limit))
        .with_hint(culprit_model::t!("mcp.error.answer_too_large_hint"))
        .with_detail(ErrorDetail::Delivery(DeliveryProblem::Capacity))
}

pub(super) fn presentation_too_large() -> Error {
    culprit_workspace::RequestOperation::presentation_failed();
    too_large()
}

/// Whether the answer fits as it's sent: the JSON inside the envelope is escaped a second time.
pub(super) fn admits(value: &impl Serialize) -> Result<bool> {
    let sent = enveloped(value, false);
    sent.map(|sent| sent.is_some()).inspect_err(|_| culprit_workspace::RequestOperation::presentation_failed())
}

pub(super) fn bounded<T: Serialize>(value: T) -> Result<T> {
    if admits(&value)? { Ok(value) } else { Err(presentation_too_large()) }
}

pub(crate) fn value(data: impl Serialize) -> Result<Value> {
    wire_value(data).inspect_err(|_| culprit_workspace::RequestOperation::presentation_failed())
}

pub(crate) fn wire_value(data: impl Serialize) -> Result<Value> {
    for_any_reader(|| serde_json::to_value(data)).map_err(|_| DeliveryProblem::Integrity.error())
}

/// Check the inner JSON before allocating its string, then admit the actual envelope with its second escaping.
fn enveloped(body: &impl Serialize, failed: bool) -> Result<Option<CallToolResult>> {
    if !fits(body)? {
        return Ok(None);
    }
    let content =
        vec![ContentBlock::text(serde_json::to_string(body).map_err(|_| DeliveryProblem::Integrity.error())?)];
    let response = if failed { CallToolResult::error(content) } else { CallToolResult::success(content) };
    Ok(fits(&response)?.then_some(response))
}

/// The answer as it's sent. If it's too large, its longest lists lose their last rows until it fits, and each says how
/// many rows there were. An answer that is large for another reason is refused. A page bounds itself before this, with
/// [`bounded`]: the page after it would skip a row that is left out here.
pub(crate) fn tool_result(mut body: Value, failed: bool) -> Result<CallToolResult> {
    loop {
        if let Some(response) = enveloped(&body, failed)? {
            return Ok(response);
        }
        let mut heaviest = (0, None);
        weigh(&body, "", &mut heaviest);
        let (_, Some((list, rows))) = heaviest else { return Err(too_large()) };
        culprit_workspace::presentation::records::cut(&mut body, &list, rows - rows.div_ceil(8));
    }
}

/// How much text a value holds, without the lists in it. `heaviest` gets the path and the length of the list whose own
/// rows hold the most. A list with one row has nothing left to leave out.
fn weigh(value: &Value, path: &str, heaviest: &mut (usize, Option<(String, usize)>)) -> usize {
    match value {
        Value::Object(fields) => fields
            .iter()
            .map(|(name, field)| {
                // A name with these characters has another spelling in a path. No list of ours has one.
                if name.contains(['/', '~']) {
                    return field.to_string().len();
                }
                let path = format!("{path}/{name}");
                let weight = weigh(field, &path, heaviest);
                let Value::Array(rows) = field else { return name.len() + weight };
                if rows.len() > 1 && weight > heaviest.0 {
                    *heaviest = (weight, Some((path, rows.len())));
                }
                name.len()
            })
            .sum(),
        Value::Array(rows) => {
            rows.iter().enumerate().map(|(index, row)| weigh(row, &format!("{path}/{index}"), heaviest)).sum()
        }
        Value::String(text) => text.len(),
        _ => 8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sent(body: Value) -> Value {
        let result = tool_result(body, false).unwrap();
        assert!(serde_json::to_vec(&result).unwrap().len() <= MAX_OUTPUT_BYTES);
        serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap()
    }

    #[test]
    fn a_long_list_loses_its_last_rows_and_says_how_many_there_were() {
        let tables: Vec<_> = (0..300).map(|n| json!({"table": format!("{n}.{}", "long".repeat(100))})).collect();
        // An earlier limit already left rows out here.
        let answer = sent(json!({"scan": {"id": "a"}, "tables": tables, "tables_total": 500, "indexes": [1, 2]}));
        let shown = answer["tables"].as_array().unwrap();
        assert!((100..300).contains(&shown.len()), "{}", shown.len());
        assert_eq!(shown[..], tables[..shown.len()]);
        assert_eq!((&answer["tables_total"], &answer["indexes"]), (&json!(500), &json!([1, 2])));
        assert!(answer.get("indexes_total").is_none());
    }

    #[test]
    fn a_result_that_loses_rows_says_that_it_is_truncated() {
        let rows: Vec<_> = (0..300).map(|n| json!([format!("{n}.{}", "long".repeat(100))])).collect();
        let answer = sent(json!({"columns": ["note"], "rows": rows, "truncated": false}));
        assert!(answer["rows"].as_array().unwrap().len() < 300);
        assert_eq!((&answer["rows_total"], &answer["truncated"]), (&json!(300), &json!(true)));
        let whole = json!({"columns": ["note"], "rows": [["a"], ["b"]], "truncated": false});
        assert_eq!(sent(whole.clone()), whole);
    }

    #[test]
    fn a_list_inside_a_row_is_shortened_and_the_other_rows_stay() {
        let entries = vec![json!("entry".repeat(50)); 400];
        let answer = sent(json!({"sections": [{"title": "a", "entries": entries}, {"title": "b", "entries": [1]}]}));
        assert_eq!(answer["sections"].as_array().unwrap().len(), 2);
        assert_eq!(answer["sections"][0]["entries_total"], 400);
        assert_eq!(answer["sections"][1], json!({"title": "b", "entries": [1]}));
    }

    #[test]
    fn an_answer_with_one_long_text_says_that_it_is_too_large() {
        let error = tool_result(json!({"rows": ["x".repeat(MAX_OUTPUT_BYTES)]}), false).unwrap_err();
        assert_eq!(error.message, "The answer is larger than 64.0 KB, so it wasn't sent.");
        assert!(error.hint.unwrap().starts_with("Ask for less"));
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    }
}
