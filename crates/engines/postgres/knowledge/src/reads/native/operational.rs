//! Operational counter SQL and decoding live in Knowledge.
#[cfg(test)]
pub use crate::operational::sources;
pub use crate::operational::{CounterReadContext, Selection, decode, decode_values, selected_query, selected_sources};

#[cfg(test)]
mod tests;
