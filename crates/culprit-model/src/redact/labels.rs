//! Labels for the values that a shared report hides.
use std::collections::BTreeMap;

/// The hidden values of one shared report. A value has the same label wherever the report repeats it, so its rows still
/// belong together. The labels count the values in the order in which they appear, and each report starts again at one.
/// So equal labels in two reports say nothing about their values.
#[derive(Default)]
pub struct HiddenValues(BTreeMap<(&'static str, String), usize>);

impl HiddenValues {
    /// Stands for `value`. `what` tells the reader what is hidden, such as `partition`.
    pub fn label(&mut self, what: &'static str, value: &str) -> String {
        let next = self.0.len() + 1;
        let ordinal = self.0.entry((what, value.to_owned())).or_insert(next);
        format!("[{what}]#{ordinal}")
    }

    /// Runs `share`, and takes back the labels it gave when it refuses the record. Sharing the report again doesn't
    /// see that record, and has to count the same way.
    pub fn try_share<T, E>(&mut self, share: impl FnOnce(&mut Self) -> Result<T, E>) -> Result<T, E> {
        let before = self.0.len();
        let shared = share(self);
        if shared.is_err() {
            self.0.retain(|_, ordinal| *ordinal <= before);
        }
        shared
    }
}

#[cfg(test)]
mod tests {
    use super::HiddenValues;

    #[test]
    fn a_hidden_value_keeps_its_label_and_a_refused_record_leaves_none() {
        let mut hidden = HiddenValues::default();
        assert_eq!(hidden.label("partition", "zebra-804512"), "[partition]#1");
        assert_eq!(hidden.label("partition", "apple-804512"), "[partition]#2", "the order of the values shows");
        let refused = hidden.try_share(|hidden| {
            assert_eq!(hidden.label("partition", "zebra-804512"), "[partition]#1");
            assert_eq!(hidden.label("partition", "refused"), "[partition]#3");
            Err::<(), ()>(())
        });
        assert!(refused.is_err());
        assert_eq!(hidden.label("part", "zebra-804512"), "[part]#3");
        assert_eq!(hidden.label("partition", "zebra-804512"), "[partition]#1");
    }
}
