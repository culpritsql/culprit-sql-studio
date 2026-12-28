//! What differs between two JSON values, for the message of a failed test.
use serde_json::Value;
use std::collections::BTreeSet;

const SHOWN_CHARACTERS: usize = 200;

/// Every place below `at` whose value differs, with both values. Two texts that hold an object or a list as JSON are
/// compared by what they hold.
pub fn json_changes(at: &str, was: &Value, is: &Value) -> Vec<String> {
    let mut found = Vec::new();
    compare(at, Some(was), Some(is), &mut found);
    found
}

fn compare(at: &str, was: Option<&Value>, is: Option<&Value>, found: &mut Vec<String>) {
    if was == is {
        return;
    }
    if let Some((was, is)) = was.and_then(held).zip(is.and_then(held))
        && was != is
    {
        return compare(at, Some(&was), Some(&is), found);
    }
    match (was, is) {
        (Some(Value::Object(was)), Some(Value::Object(is))) => {
            let keys: BTreeSet<_> = was.keys().chain(is.keys()).collect();
            keys.into_iter().for_each(|key| compare(&format!("{at}/{key}"), was.get(key), is.get(key), found));
        }
        (Some(Value::Array(was)), Some(Value::Array(is))) => (0..was.len().max(is.len()))
            .for_each(|index| compare(&format!("{at}/{index}"), was.get(index), is.get(index), found)),
        _ => found.push(format!("{at} was {} and is {}", shown(was), shown(is))),
    }
}

fn held(text: &Value) -> Option<Value> {
    serde_json::from_str::<Value>(text.as_str()?).ok().filter(|held| held.is_object() || held.is_array())
}

fn shown(value: Option<&Value>) -> String {
    let Some(value) = value else { return "missing".into() };
    let text = value.to_string();
    let cut: String = text.chars().take(SHOWN_CHARACTERS).collect();
    if cut.len() < text.len() { format!("{cut}…") } else { cut }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_the_places_that_differ_are_named() {
        let was = json!({ "same": 1, "gone": true, "list": [1, 2], "text": "{\"held\":[7]}" });
        let is = json!({ "same": 1, "list": [1, 3, 4], "text": "{\"held\":[8]}" });
        assert_eq!(
            json_changes("report", &was, &is),
            [
                "report/gone was true and is missing",
                "report/list/1 was 2 and is 3",
                "report/list/2 was missing and is 4",
                "report/text/held/0 was 7 and is 8",
            ]
        );
        assert!(json_changes("report", &was, &was).is_empty());
        let spaced = json_changes("text", &json!("[1]"), &json!("[ 1 ]"));
        assert_eq!(spaced, [r#"text was "[1]" and is "[ 1 ]""#], "both hold the same, but the texts differ");
    }

    #[test]
    fn a_value_is_cut_only_after_two_hundred_characters_including_its_quotes() {
        let fits = "é".repeat(198);
        let longer = format!("{fits}界");
        let changes = json_changes("name", &json!(fits), &json!(longer));
        assert_eq!(changes, [format!("name was \"{fits}\" and is \"{longer}…")]);
    }
}
