//! Upper-bound literal from a catalog's range partition declaration.
pub fn range_upper_literal(bound: &str) -> Option<&str> {
    let to_pos = bound.to_ascii_uppercase().find(" TO (")?;
    let after = bound.get(to_pos + 5..)?.trim_start();
    Some(after.strip_prefix('\'')?.split('\'').next()?.trim())
}
