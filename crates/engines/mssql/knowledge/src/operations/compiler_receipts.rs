use std::collections::BTreeSet;

pub enum CompilerInput {
    Waiter,
    Gateway,
}

/// A report needs the selected waiter and every separately recorded gateway. A gateway cannot stand in for
/// the waiter, and observing this roster does not establish membership of the waiter in a gateway.
pub fn agrees_with_report<'a, Receipt: Eq + 'a, Key: Ord>(
    waiter: &Receipt,
    gateways: &[Receipt],
    mut rows: impl ExactSizeIterator<Item = (&'a Receipt, CompilerInput)>,
    key: impl Fn(&Receipt) -> Option<Key>,
) -> bool {
    let mut keys = BTreeSet::new();
    rows.len() == gateways.len() + 1
        && rows.all(|(reference, role)| {
            key(reference).is_some_and(|key| keys.insert(key))
                && match role {
                    CompilerInput::Waiter => reference == waiter,
                    CompilerInput::Gateway => gateways.contains(reference),
                }
        })
}
