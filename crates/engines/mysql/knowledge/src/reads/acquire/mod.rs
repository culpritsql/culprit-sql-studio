//! MySQL acquisition over a caller-owned session. No connection or driver crosses this boundary.
pub mod catalog;
pub mod deadlocks;
pub mod fingerprint;
pub mod native_plan;
pub mod operations;
pub mod pressure;
pub mod probe;
pub mod recorded;
pub mod slowlog;
