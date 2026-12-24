//! An answer that MCP puts together itself uses the names of the record it's taken from.

use std::collections::BTreeSet;

use serde_json::Value;

fn collect<'a>(value: &'a Value, names: &mut BTreeSet<&'a str>) {
    match value {
        Value::Object(fields) => fields.iter().for_each(|(name, value)| {
            names.insert(name);
            collect(value, names);
        }),
        Value::Array(rows) => rows.iter().for_each(|row| collect(row, names)),
        _ => {}
    }
}

/// Every name in `answer` is one of `record`, or listed in `own` because it's about the answer: what was cut, or a
/// note. How many rows there were and how many are left out is always such a name.
pub(crate) fn assert_from_record(answer: &Value, record: &Value, own: &[&str]) {
    let (mut used, mut known) = (BTreeSet::new(), BTreeSet::new());
    collect(answer, &mut used);
    collect(record, &mut known);
    let counts = |name: &str| ["_available", "_omitted"].iter().any(|end| name.ends_with(end));
    let others: Vec<_> =
        used.iter().filter(|name| !known.contains(*name) && !own.contains(*name) && !counts(name)).collect();
    assert!(others.is_empty(), "{others:?} are no names of the record");
    let unused: Vec<_> = own.iter().filter(|name| !used.contains(*name) || known.contains(*name)).collect();
    assert!(unused.is_empty(), "{unused:?} need no exception");
}
