//! Whether a test would notice that one read does something else. Every read of a table says a part of what it makes of its
//! recording. The test of its engine plays the read by its ID and looks for that part in what came out.
use serde_json::Value;
use std::collections::BTreeMap;

/// Follows the reads of one table, each by its ID.
#[derive(Default)]
pub struct Decisions {
    reads: BTreeMap<&'static str, Played>,
}

struct Played {
    /// All of them have to be in the same capture.
    parts: Vec<Value>,
    captures: Vec<Value>,
    says_a_value: bool,
}

impl Played {
    fn gives(&self, parts: &[Value]) -> bool {
        self.captures.iter().any(|capture| parts.iter().all(|part| has(capture, part)))
    }
}

impl Decisions {
    /// `saves` is what the declaration names: some fields of an object, or a list if they are in several objects of one
    /// capture. `recorded` is everything that the recording says. `captures` are all that came out, each with its rows.
    pub fn played(&mut self, id: &'static str, saves: Value, recorded: &str, captures: Vec<Value>) {
        let parts = match saves {
            Value::Array(parts) => parts,
            part => vec![part],
        };
        let mut values = parts.iter().flat_map(values_in);
        let says_a_value = values.any(|value| is_telling(value) && says(recorded, value));
        self.reads.insert(id, Played { parts, captures, says_a_value });
    }

    /// Everything that is wrong with the reads of this table, once all of them were played.
    pub fn broken<'a>(&self, table: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        let never = table.into_iter().filter(|id| !self.reads.contains_key(id));
        let mut broken: Vec<_> = never.map(|id| format!("{id}: nothing played it")).collect();
        for (id, read) in &self.reads {
            let saves = read.parts.iter().map(Value::to_string).collect::<Vec<_>>().join(" and ");
            if !read.gives(&read.parts) {
                broken.push(format!("{id}: its recording doesn't lead to {saves}"));
            }
            let others = self.reads.iter().filter(|(other, played)| *other != id && played.gives(&read.parts));
            broken
                .extend(others.map(|(other, _)| format!("{id}: {other} saves this too, so it shows nothing: {saves}")));
            if !read.says_a_value {
                broken.push(format!("{id}: the recording has no value of {saves}, or only one like 0, 1 or true"));
            }
        }
        broken
    }
}

/// Whether some object in the value has all the fields of `part`, whatever else it has.
fn has(value: &Value, part: &Value) -> bool {
    fits(value, part)
        || match value {
            Value::Object(fields) => fields.values().any(|value| has(value, part)),
            Value::Array(values) => values.iter().any(|value| has(value, part)),
            _ => false,
        }
}

fn fits(value: &Value, part: &Value) -> bool {
    match (value, part) {
        (Value::Object(value), Value::Object(part)) => {
            !part.is_empty() && part.iter().all(|(name, part)| value.get(name).is_some_and(|value| fits(value, part)))
        }
        (Value::Array(values), Value::Array(parts)) => {
            !parts.is_empty() && parts.iter().all(|part| values.iter().any(|value| fits(value, part)))
        }
        _ => value == part,
    }
}

fn values_in(part: &Value) -> Vec<&Value> {
    match part {
        Value::Object(fields) => fields.values().flat_map(values_in).collect(),
        Value::Array(values) => values.iter().flat_map(values_in).collect(),
        value => vec![value],
    }
}

/// Whether the value is there as a word, and not only as a part of one.
fn says(recorded: &str, value: &Value) -> bool {
    let value = match value {
        Value::String(text) => text.clone(),
        // JSON writes 80.0, and a recording says 80.
        Value::Number(number) if number.is_f64() => number.as_f64().unwrap().to_string(),
        value => value.to_string(),
    };
    recorded.match_indices(&value).any(|(at, _)| {
        let (before, after) = (&recorded[..at], &recorded[at + value.len()..]);
        ![before.chars().next_back(), after.chars().next()].into_iter().flatten().any(char::is_alphanumeric)
    })
}

/// Many columns have one of the others by chance.
fn is_telling(value: &Value) -> bool {
    match value {
        Value::Number(number) => !matches!(number.as_i64(), Some(0 | 1)),
        Value::String(text) => !matches!(text.as_str(), "" | "0" | "1"),
        _ => false,
    }
}
