//! Whether an hour is far above the hours before it.
use culprit_model::{
    ledger::Reading,
    workload::share::{EarlierHours, HourCompared},
};

/// How much more a number has to be than in its highest earlier hour, and how many earlier hours that takes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Growth {
    pub times: f64,
    /// Hours that were read as a whole. Fewer of them don't say what is normal. Something that none of the earlier hours
    /// had takes all of them: it can't be called new because of an hour that nobody read.
    pub earlier_hours: u16,
}

impl Growth {
    /// `before` has only the hours that can say what is normal. With `was_there`, it had something in one that was left
    /// out, so it isn't new. `None` if nobody read the hour itself.
    pub fn compare(
        self,
        hour: Reading,
        before: impl Iterator<Item = Reading>,
        was_there: bool,
    ) -> Option<EarlierHours> {
        let now = hour.proven()?;
        let (mut hours, mut read, mut is_new, mut highest) = (0_u16, 0, !was_there, 0.0_f64);
        for earlier in before {
            hours += 1;
            read += u16::from(earlier.is_whole());
            is_new &= earlier.proven().is_none_or(|proven| proven <= 0.0);
            // A part of an hour can still have been the highest one.
            highest = highest.max(earlier.possible().unwrap_or(0.0));
        }
        let needed = if is_new { self.earlier_hours.max(hours) } else { self.earlier_hours };
        let compared = if read < needed {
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
