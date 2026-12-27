//! Whether an hour is far above the hours before it.
use culprit_model::{
    ledger::Reading,
    workload::share::{EarlierHours, HourCompared},
};

/// How much more a number has to be than in its highest earlier hour, and how many earlier hours that takes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Growth {
    pub times: f64,
    /// Hours that were read as a whole. Fewer of them don't say what is normal.
    pub earlier_hours: u16,
    /// The same for something that none of the earlier hours had. An hour that nobody read can have had it, so this says how
    /// many of them may be missing.
    pub new_hours: u16,
    /// And so many of the oldest hours have to be among them. A daily job ran in one of these, so without them it looks new.
    pub new_oldest_hours: u16,
}

impl Growth {
    /// `before` has only the hours that can say what is normal, the oldest one first. With `was_there`, it had something in
    /// one that was left out, so it isn't new. `None` if nobody read the hour itself.
    pub fn compare(
        self,
        hour: Reading,
        before: impl Iterator<Item = Reading>,
        was_there: bool,
    ) -> Option<EarlierHours> {
        let now = hour.proven()?;
        let (mut hours, mut read, mut is_new, mut highest) = (0_u16, 0, !was_there, 0.0_f64);
        let mut has_oldest = true;
        for earlier in before {
            has_oldest &= earlier.is_whole() || hours >= self.new_oldest_hours;
            hours += 1;
            read += u16::from(earlier.is_whole());
            is_new &= earlier.proven().is_none_or(|proven| proven <= 0.0);
            // A part of an hour can still have been the highest one.
            highest = highest.max(earlier.possible().unwrap_or(0.0));
        }
        let is_known = if is_new { read >= self.new_hours && has_oldest } else { read >= self.earlier_hours };
        let compared = if !is_known {
            HourCompared::TooFewHours
        } else if self.is_far_above(now, highest) {
            HourCompared::Unusual
        } else {
            HourCompared::Usual
        };
        Some(EarlierHours { compared, hours, read, in_incident: 0, so_far: None, highest, last: None })
    }

    fn is_far_above(self, now: f64, earlier: f64) -> bool {
        now > 0.0 && now >= earlier * self.times
    }

    /// Whether it was about as much before, or even more.
    pub fn is_like(self, now: f64, earlier: f64) -> bool {
        earlier > 0.0 && !self.is_far_above(now, earlier)
    }
}

#[cfg(test)]
mod tests;
