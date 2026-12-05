//! Evidence about what a family of captured statements differs in.

#[derive(Debug, PartialEq)]
pub enum SampleSplit {
    Values,
    Declarations(Vec<String>),
    Unknown,
}
