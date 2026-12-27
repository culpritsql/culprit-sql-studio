//! An incident with many sessions rests on hundreds of rows, and its report names most of them a second time. The
//! archive's row names each of them once, so that the largest incident has room there, too.
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use serde_json::{Map, Value, json};

const INPUTS: &str = "inputs";
/// Stands for one of the inputs. No field of a type can have this name.
const INPUT: &str = "$input";
const BATCH: &str = "batch";
/// What all rows of one batch have in common.
const SHARED: [&str; 6] =
    ["batch_id", "capture", "manifest_sha256", "representation_version", "source_scope_id", "stream"];

pub(super) fn name_once(revision: &mut Value) -> Result<()> {
    let Some(Value::Array(mut rows)) = revision.get_mut(INPUTS).map(Value::take) else {
        return Err(locate_error!(invalid(), "evidence.named_rows.inputs"));
    };
    replace(revision, &rows);
    let mut batches: Vec<Value> = Vec::new();
    for row in &mut rows {
        let fields = row.as_object_mut().ok_or_else(|| locate_error!(invalid(), "evidence.named_rows.input"))?;
        let shared = SHARED.iter().filter_map(|name| fields.remove_entry(*name)).collect::<Map<_, _>>().into();
        let at = batches.iter().position(|batch| *batch == shared).unwrap_or_else(|| {
            batches.push(shared);
            batches.len() - 1
        });
        fields.insert(BATCH.into(), json!(at));
    }
    revision[INPUTS] = json!({"batches": batches, "rows": rows});
    Ok(())
}

pub(super) fn restore(revision: &mut Value) -> Result<()> {
    let mut list = |name| match revision.get_mut(INPUTS)?.get_mut(name)?.take() {
        Value::Array(list) => Some(list),
        _ => None,
    };
    let (Some(batches), Some(mut rows)) = (list("batches"), list("rows")) else {
        return Err(locate_error!(invalid(), "evidence.named_rows.lists"));
    };
    for row in &mut rows {
        let fields = row.as_object_mut();
        let batch = fields.as_ref().and_then(|fields| at(fields.get(BATCH)?, &batches)?.as_object()).cloned();
        let (Some(fields), Some(batch)) = (fields, batch) else {
            return Err(locate_error!(invalid(), "evidence.named_rows.batch"));
        };
        fields.remove(BATCH);
        fields.extend(batch);
    }
    put_back(revision, &rows)?;
    revision[INPUTS] = Value::Array(rows);
    Ok(())
}

fn replace(value: &mut Value, rows: &[Value]) {
    match value {
        Value::Object(fields) if fields.contains_key("row_ordinal") => {
            if let Some(at) = rows.iter().position(|row| row == value) {
                *value = json!({INPUT: at});
            }
        }
        Value::Object(fields) => fields.values_mut().for_each(|value| replace(value, rows)),
        Value::Array(values) => values.iter_mut().for_each(|value| replace(value, rows)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

fn put_back(value: &mut Value, rows: &[Value]) -> Result<()> {
    match value {
        Value::Object(fields) => match fields.get(INPUT) {
            Some(position) => {
                let row = at(position, rows).filter(|_| fields.len() == 1);
                *value = row.cloned().ok_or_else(|| locate_error!(invalid(), "evidence.named_rows.position"))?;
                Ok(())
            }
            None => fields.values_mut().try_for_each(|value| put_back(value, rows)),
        },
        Value::Array(values) => values.iter_mut().try_for_each(|value| put_back(value, rows)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(()),
    }
}

fn at<'a>(position: &Value, list: &'a [Value]) -> Option<&'a Value> {
    list.get(usize::try_from(position.as_u64()?).ok()?)
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::{at, json, name_once, restore};
    use serde_json::Value;

    fn row(batch: usize, ordinal: usize) -> Value {
        json!({
            "capture": {"observation_id": format!("observation {batch}")},
            "manifest_sha256": "m".repeat(64),
            "source_scope_id": "s".repeat(64),
            "stream": "activity-observations",
            "native_key": {"kind": "activity", "data": {"session": {"id": ordinal.to_string()}}},
            "batch_id": format!("batch {batch}"),
            "record_id": "r".repeat(64),
            "payload_sha256": "p".repeat(64),
            "representation_version": 8,
            "row_ordinal": ordinal,
        })
    }

    fn revision() -> Value {
        let rows: Vec<_> = (0..200).map(|ordinal| row(ordinal / 100, ordinal)).collect();
        let elsewhere = row(7, 7);
        json!({
            "episode": {
                "first": rows[0],
                "report": {"observation": rows[199], "peers": rows[..100], "context": elsewhere},
                "result": {"capture": rows[0]["capture"]},
            },
            "inputs": rows,
        })
    }

    #[test]
    fn a_revision_names_each_row_once_and_is_the_same_after_it_was_read() {
        let original = revision();
        let mut row = original.clone();
        name_once(&mut row).unwrap();
        assert_eq!(row["episode"]["first"], json!({"$input": 0}));
        assert_eq!(row["episode"]["report"]["observation"], json!({"$input": 199}));
        assert_eq!(row["episode"]["report"]["context"], original["episode"]["report"]["context"], "it's no input");
        assert_eq!(row["inputs"]["batches"].as_array().unwrap().len(), 2);
        let text = row.to_string();
        assert_eq!(text.matches("observation 1").count(), 1);
        assert!(text.len() < original.to_string().len() / 3, "{}", text.len());
        restore(&mut row).unwrap();
        assert_eq!(row, original);
    }

    #[test]
    fn a_row_that_names_no_input_is_refused() {
        let mut named = revision();
        name_once(&mut named).unwrap();
        for (what, place, value) in [
            ("a position behind the last input", "/episode/first", json!({"$input": 200})),
            ("more than a position", "/episode/first", json!({"$input": 0, "row_ordinal": 5})),
            ("no number", "/episode/first", json!({"$input": "0"})),
            ("a batch that isn't there", "/inputs/rows/0/batch", json!(2)),
            ("an input without a batch", "/inputs/rows/0", json!({})),
            ("no inputs", "/inputs", Value::Null),
            ("inputs that nobody has named once", "/inputs", json!([row(0, 0)])),
        ] {
            let mut changed = named.clone();
            *changed.pointer_mut(place).unwrap() = value;
            assert!(restore(&mut changed).is_err(), "{what}");
        }
        assert!(at(&json!(-1), &[]).is_none());
    }
}
