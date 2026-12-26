//! The checks of MySQL and MariaDB about waiting. They follow two checks of other engines in the order, so they join their
//! engine's own list together with those.

pub(crate) mod row_lock_waits;
