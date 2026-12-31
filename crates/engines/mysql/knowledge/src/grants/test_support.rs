use super::Grants;
use crate::{
    names::stored,
    reads::{
        Flavor,
        session::{Rec, Value},
    },
};

/// What the server answers a login with these rights on every database.
pub fn answer(rights: &str) -> Vec<Rec> {
    lines(&[&format!("GRANT {rights} ON *.* TO `monitor`@`%`")])
}

pub fn lines(lines: &[&str]) -> Vec<Rec> {
    lines.iter().map(|line| Rec::from_values(vec![("Grants for monitor@%", Value::from(*line))])).collect()
}

pub fn login(rights: &str) -> Grants {
    Grants::of_rows(&answer(rights), stored(Flavor::Mysql, "shop"))
}
