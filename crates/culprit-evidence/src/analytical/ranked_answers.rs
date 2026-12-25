//! Which answers a reader gets, and how far back they are looked for. The stores and every view use the same numbers, so
//! the same window has the same answers everywhere.

/// The worst ones of a window. How many there are in all is told with each of them.
pub const MOST_ANSWERS: usize = 50;

/// An incident that began before the window and still goes on belongs to it. If nothing new was saved about it for so
/// long, nobody can say that it still goes on.
pub const OPEN_WITHOUT_NEWS_DAYS: u32 = 7;
