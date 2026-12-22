//! Match the ascending Kusto sort at each position in a continuation key.
//! Strings use ordinal comparison. Numeric counters keep their native type.

pub(super) enum Key {
    Text(&'static str, &'static str),
    Number(&'static str, &'static str),
}

pub(super) fn after(keys: &[Key]) -> String {
    let mut prefix = String::new();
    let mut alternatives = Vec::with_capacity(keys.len());
    for key in keys {
        let (field, parameter, greater) = match *key {
            Key::Text(field, parameter) => (field, parameter, format!("strcmp({field}, {parameter}) > 0")),
            Key::Number(field, parameter) => (field, parameter, format!("{field} > {parameter}")),
        };
        alternatives.push(format!("({prefix}{greater})"));
        prefix.push_str(&format!("{field} == {parameter} and "));
    }
    format!("| where {}\n", alternatives.join(" or "))
}
