//! The workload history window: how far back a scan reads where the engine keeps history (SQL Server Query Store,
//! the MySQL slow log). Kept in minutes, so a window can be hours (`6h`) as well as days (`7d`).

pub const MINUTES_PER_DAY: u32 = 24 * 60;
/// The shortest window a scan reads: 1 minute.
pub const MIN_WINDOW_MINUTES: u32 = 1;
/// The longest window a scan reads, in whole days: 90 days.
pub const MAX_WINDOW_DAYS: u32 = 90;
/// The longest window a scan reads: 90 days.
pub const MAX_WINDOW_MINUTES: u32 = MAX_WINDOW_DAYS * MINUTES_PER_DAY;

/// A workload window validated at construction and during wire decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(transparent)]
pub struct WindowMinutes(u32);

impl WindowMinutes {
    pub(crate) const WEEK: Self = Self(7 * MINUTES_PER_DAY);

    pub fn from_minutes(minutes: u32) -> Result<Self, String> {
        Self::bounded(i128::from(minutes), &format!("{minutes}m"))
    }

    pub fn from_days(days: u32) -> Result<Self, String> {
        Self::bounded(i128::from(days) * i128::from(MINUTES_PER_DAY), &format!("{days}d"))
    }

    /// For what a person typed, which the errors show.
    pub fn typed(text: &str) -> Result<Self, String> {
        parse_window(text).map(Self)
    }

    /// For an agent's argument, which can hold anything: its errors don't repeat the text.
    pub fn parse(text: &str) -> Result<Self, String> {
        parse_labeled(text, crate::REDACTED_PLACEHOLDER).map(Self)
    }

    pub const fn minutes(self) -> u32 {
        self.0
    }

    /// Keep the numeric label for a local option builder, including negative and oversized requests.
    pub fn checked(minutes: impl TryInto<i128> + std::fmt::Display) -> crate::Result<Self> {
        let label = format!("{minutes}m");
        let value = minutes
            .try_into()
            .map_err(|_| crate::Error::invalid(crate::t!("model.window_input.too_long", text = &label)))?;
        Self::bounded(value, &label).map_err(crate::Error::invalid)
    }

    fn bounded(value: i128, label: &str) -> Result<Self, String> {
        if value < 0 {
            return Err(crate::t!("model.window_input.invalid", text = label));
        }
        if value < i128::from(MIN_WINDOW_MINUTES) {
            return Err(crate::t!("model.window_input.empty", text = label));
        }
        if value > i128::from(MAX_WINDOW_MINUTES) {
            return Err(crate::t!("model.window_input.too_long", text = label));
        }
        Ok(Self(value as u32))
    }
}

impl<'de> serde::Deserialize<'de> for WindowMinutes {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let raw = <u32 as serde::Deserialize>::deserialize(input)?;
        Self::from_minutes(raw).map_err(serde::de::Error::custom)
    }
}

/// Reads a window written as days, hours and minutes, each at most once and in that order: `6h`, `90m`, `2d`, `1d12h`.
/// Returns the window in minutes, or a sentence that shows what was typed and says what's wrong with it.
pub fn parse_window(text: &str) -> Result<u32, String> {
    parse_labeled(text, text.trim())
}

fn parse_labeled(text: &str, label: &str) -> Result<u32, String> {
    let given = text.trim().to_ascii_lowercase();
    let invalid = || crate::t!("model.window_input.invalid", text = label);
    if given.is_empty() {
        return Err(invalid());
    }
    let mut total: u64 = 0;
    let mut digits = String::new();
    // Days, then hours, then minutes: each unit's position, so a repeated or out-of-order unit is refused.
    let mut last_unit: Option<usize> = None;
    for c in given.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let (position, minutes) = match c {
            'd' => (0, u64::from(MINUTES_PER_DAY)),
            'h' => (1, 60),
            'm' => (2, 1),
            _ => return Err(invalid()),
        };
        if digits.is_empty() || last_unit.is_some_and(|last| position <= last) {
            return Err(invalid());
        }
        // Only digits got here, so a number that doesn't parse is one too large for any window.
        let value: u64 = digits.parse().unwrap_or(u64::MAX);
        total = total.saturating_add(value.saturating_mul(minutes));
        digits.clear();
        last_unit = Some(position);
    }
    // A bare number has no unit to say whether it's hours or days.
    if !digits.is_empty() || last_unit.is_none() {
        return Err(invalid());
    }
    WindowMinutes::bounded(i128::from(total), label).map(WindowMinutes::minutes)
}

/// The shortest exact way to write a window: `7d`, `6h`, `36h`, `90m`. It names the latest-scan pointer of each window,
/// so a whole number of days keeps the name it always had (`7d`).
pub fn window_label(minutes: u32) -> String {
    if minutes > 0 && minutes.is_multiple_of(MINUTES_PER_DAY) {
        format!("{}d", minutes / MINUTES_PER_DAY)
    } else if minutes > 0 && minutes.is_multiple_of(60) {
        format!("{}h", minutes / 60)
    } else {
        format!("{minutes}m")
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_WINDOW_MINUTES, MINUTES_PER_DAY, WindowMinutes, parse_window, window_label};

    #[test]
    fn reads_days_hours_and_minutes() {
        assert_eq!(parse_window("6h"), Ok(360));
        assert_eq!(parse_window("90m"), Ok(90));
        assert_eq!(parse_window("2d"), Ok(2 * MINUTES_PER_DAY));
        assert_eq!(parse_window("1d12h"), Ok(36 * 60));
        assert_eq!(parse_window("1h30m"), Ok(90));
        assert_eq!(parse_window(" 6H "), Ok(360));
        assert_eq!(parse_window("90d"), Ok(MAX_WINDOW_MINUTES));
    }

    #[test]
    fn refuses_what_isnt_a_window() {
        for text in ["", "6", "h", "6x", "-6h", "6h1d", "6h6h", "1.5h", "6 h", "d6"] {
            let error = parse_window(text).expect_err(text);
            assert!(error.starts_with(&format!("\"{text}\" isn't a window")), "{text}: {error}");
        }
        assert!(parse_window("0h").unwrap_err().starts_with("\"0h\" is an empty window"));
        assert!(parse_window(" 91D ").unwrap_err().starts_with("\"91D\" is longer than the 90 days"));
        assert!(parse_window("99999999999999999999d").unwrap_err().contains("longer than"));
        assert!(WindowMinutes::parse("soon").unwrap_err().starts_with("\"[redacted]\" isn't a window"));
        assert!(WindowMinutes::from_days(0).unwrap_err().starts_with("\"0d\" is an empty window"));
        assert!(WindowMinutes::from_minutes(129_601).unwrap_err().starts_with("\"129601m\" is longer"));
    }

    #[test]
    fn labels_a_window_by_its_largest_exact_unit() {
        assert_eq!(window_label(7 * MINUTES_PER_DAY), "7d");
        assert_eq!(window_label(360), "6h");
        assert_eq!(window_label(60), "1h");
        assert_eq!(window_label(36 * 60), "36h");
        assert_eq!(window_label(90), "90m");
    }
}
