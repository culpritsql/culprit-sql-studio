//! Bind the native CPU profile to the host snapshot envelope.

mod native;
pub use native::cpu_profile_header_is_valid;

#[cfg(test)]
mod tests;
