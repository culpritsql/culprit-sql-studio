use culprit_core::{Error, Result, message};
use serde_json::{Map, Value};

// Match serde_json's default reader, which refuses the 128th nested container.
const MAX_VALUE_CONTAINERS: usize = 127;
// Every raw object on a path can add a join array and member object, even around a terminal scalar.
const MAX_NORMALIZED_CONTAINERS: usize = 3 * MAX_VALUE_CONTAINERS;
// Programmatic MariaDB input has no byte limit imposed by a text decoder. Count scalar visits as well.
const MAX_PROGRAMMATIC_VALUES: usize = 1 << 20;

fn children(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_object().into_iter().flat_map(Map::values).chain(value.as_array().into_iter().flatten())
}

/// Walk borrowed input with one iterator per enclosing container, independent of the width.
fn values(root: &Value) -> impl Iterator<Item = (&Value, usize)> {
    let mut ancestors = vec![children(root)];
    let mut root = Some(root);
    std::iter::from_fn(move || {
        if let Some(value) = root.take() {
            return Some((value, usize::from(value.is_object() || value.is_array())));
        }
        loop {
            match ancestors.last_mut()?.next() {
                Some(child) => {
                    if child.is_object() || child.is_array() {
                        ancestors.push(children(child));
                    }
                    return Some((child, ancestors.len()));
                }
                None => {
                    ancestors.pop();
                }
            }
        }
    })
}

pub(crate) fn objects(root: &Value) -> impl Iterator<Item = &Map<String, Value>> {
    values(root).filter_map(|(value, _)| value.as_object())
}

fn require_bounds(value: &Value, containers: usize, work: usize) -> Result<()> {
    for (index, (_, depth)) in values(value).enumerate() {
        if depth > containers || index >= work {
            return Err(Error::invalid(message!("plans.parse.data")));
        }
    }
    Ok(())
}

pub(crate) fn require_bounded_depth(value: &Value) -> Result<()> {
    require_bounds(value, MAX_VALUE_CONTAINERS, usize::MAX)
}

pub(crate) fn require_programmatic_mariadb_bounds(value: &Value) -> Result<()> {
    require_bounds(value, MAX_VALUE_CONTAINERS, MAX_PROGRAMMATIC_VALUES)
}

pub(crate) fn require_normalized_mariadb_depth(value: &Value) -> Result<()> {
    require_bounds(value, MAX_NORMALIZED_CONTAINERS, usize::MAX)
}
