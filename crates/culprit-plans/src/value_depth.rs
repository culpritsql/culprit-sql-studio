use culprit_core::{Error, Result, message};
use serde_json::{Map, Value};

// Match serde_json's default reader, which refuses the 128th nested container.
const MAX_VALUE_CONTAINERS: usize = 127;

fn children(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_object().into_iter().flat_map(Map::values).chain(value.as_array().into_iter().flatten())
}

/// An embedder's Value may have bypassed the text decoder's recursion limit. Count containers before the native
/// reader recursively inspects them, including those in properties and other non-operator data.
pub(crate) fn require_bounded_depth(value: &Value) -> Result<()> {
    let mut ancestors = vec![children(value)];
    while let Some(frame) = ancestors.last_mut() {
        match frame.next() {
            Some(child) if child.is_object() || child.is_array() => {
                if ancestors.len() == MAX_VALUE_CONTAINERS {
                    return Err(Error::invalid(message!("plans.parse.data")));
                }
                ancestors.push(children(child));
            }
            Some(_) => {}
            None => {
                ancestors.pop();
            }
        }
    }
    Ok(())
}
