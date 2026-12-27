//! The releases of a product that an approval covers. Each engine names its own.
use culprit_model::{Result, error::SourceRefusal};
use std::fmt::Display;

/// Refuse a server of another release than the approval covers. Without an approval every supported one is read.
pub fn check_release<R: PartialEq + Display>(product: &str, approved: Option<&[R]>, found: &R) -> Result<()> {
    match approved {
        Some(approved) if !approved.contains(found) => {
            let approved: Vec<_> = approved.iter().map(|release| format!("{product} {release}")).collect();
            let approved: Vec<_> = approved.iter().map(String::as_str).collect();
            Err(SourceRefusal::unapproved_release(&format!("{product} {found}"), &approved).into_error())
        }
        _ => Ok(()),
    }
}
