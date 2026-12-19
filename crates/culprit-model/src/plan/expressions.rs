//! An owner can interpret the expression language of its plans independently of query SQL.

/// Native syntax hooks used only after admitting the plan owner.
pub trait PlanExpressions {
    /// Physical column references can carry a trailing alias in the plan.
    fn column_alias_suffix(&self) -> bool;

    /// A native plan can represent an index build as a data modification.
    fn is_internal_index_build(&self, statement: &str) -> bool;

    /// Implicit conversions in encounter order, with the original operand spelling.
    fn implicit_conversions<'a>(&self, expression: &'a str) -> Vec<ConversionCall<'a>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConversionCall<'a> {
    pub target: &'a str,
    pub operand: &'a str,
    pub usage: ConversionUse<'a>,
}

/// Only a native, unambiguous equality identifies the other side of a comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConversionUse<'a> {
    Standalone,
    Equality { counterpart: &'a str },
    Embedded,
}
