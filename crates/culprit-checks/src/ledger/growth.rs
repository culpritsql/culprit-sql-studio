//! Whether an hour is far above the hours before it.
use culprit_model::ledger::Reading;

/// How much more a number has to be than in its highest earlier hour, and how many earlier hours that takes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Growth {
    pub times: f64,
    /// Hours that were read as a whole. Fewer of them don't say what is normal. Something that none of the earlier hours
    /// had takes all of them: it can't be called new because of an hour that nobody read.
    pub earlier_hours: usize,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Grown {
    Yes {
        highest_before: f64,
    },
    /// Or it isn't proven.
    No {
        highest_before: f64,
    },
    TooFewHours {
        read: usize,
    },
    /// Nobody read the hour itself.
    Unknown,
}

impl Growth {
    pub fn compare(self, hour: Reading, before: impl Iterator<Item = Reading>) -> Grown {
        let Some(now) = hour.proven() else { return Grown::Unknown };
        let (mut hours, mut read, mut is_new, mut highest_before) = (0, 0, true, 0.0_f64);
        for earlier in before {
            hours += 1;
            read += usize::from(earlier.is_whole());
            is_new &= earlier.proven().is_none_or(|proven| proven <= 0.0);
            // A part of an hour can still have been the highest one.
            highest_before = highest_before.max(earlier.possible().unwrap_or(0.0));
        }
        let needed = if is_new { self.earlier_hours.max(hours) } else { self.earlier_hours };
        if read < needed {
            return Grown::TooFewHours { read };
        }
        if now > 0.0 && now >= highest_before * self.times {
            Grown::Yes { highest_before }
        } else {
            Grown::No { highest_before }
        }
    }
}

#[cfg(test)]
mod tests;
