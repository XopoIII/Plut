//! Interprocedural return summaries.
//!
//! A summary says what a callee returns: a base value for clean arguments, and for a
//! parametric summary one dependence value per parameter. A dependence computed with
//! an untagged tainted parameter keeps its own tags only when the operation introduced
//! a type tag (`a + 1` -> number, `tostring(a)` -> string); an empty tag set means the
//! returned value preserves the argument's tags. That keeps `id(x)` typed like `x`.

use crate::lattice::{Taint, TaintValue};
use crate::tags::Tags;

/// What one callee returns for a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReturnSummary {
    /// The conservative joined value, applied when any argument is tainted.
    Fixed(TaintValue),
    /// A base value plus a dependence value per parameter.
    Parametric {
        /// The return value when every parameter is clean.
        base: TaintValue,
        /// One dependence value per parameter.
        params: Vec<TaintValue>,
    },
}

impl ReturnSummary {
    /// A conservative summary for a function that cannot be parametrised.
    #[must_use]
    pub const fn fixed(value: TaintValue) -> Self {
        Self::Fixed(value)
    }

    /// A parametric summary.
    #[must_use]
    pub const fn parametric(base: TaintValue, params: Vec<TaintValue>) -> Self {
        Self::Parametric { base, params }
    }

    /// Whether this summary is parametric.
    #[must_use]
    pub const fn is_parametric(&self) -> bool {
        matches!(self, Self::Parametric { .. })
    }

    /// A value that covers every argument combination.
    #[must_use]
    pub fn conservative(&self) -> TaintValue {
        match self {
            Self::Fixed(value) => *value,
            Self::Parametric { base, params } => {
                params.iter().fold(*base, |total, value| total.join(*value))
            }
        }
    }

    /// Apply the summary to the taint of each argument.
    #[must_use]
    pub fn apply(&self, arguments: &[TaintValue]) -> TaintValue {
        match self {
            Self::Fixed(value) => *value,
            Self::Parametric { base, params } => {
                let mut result = *base;
                for (index, dependence) in params.iter().enumerate() {
                    let argument = arguments.get(index).copied().unwrap_or(TaintValue::CLEAN);
                    if !argument.is_tainted() || !dependence.is_tainted() {
                        continue;
                    }
                    let level =
                        if argument.level == Taint::Maybe && dependence.level == Taint::Tainted {
                            Taint::Maybe
                        } else {
                            dependence.level
                        };
                    let tags = if dependence.tags.is_empty() {
                        argument.tags
                    } else {
                        dependence.tags
                    };
                    result = result.join(TaintValue { level, tags });
                }
                result
            }
        }
    }

    /// Join two declarations under the same name.
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        match (self, other) {
            (
                Self::Parametric {
                    base: left_base,
                    params: mut left,
                },
                Self::Parametric {
                    base: right_base,
                    params: right,
                },
            ) if left.len() == right.len() => {
                for (slot, value) in left.iter_mut().zip(right) {
                    *slot = slot.join(value);
                }
                Self::Parametric {
                    base: left_base.join(right_base),
                    params: left,
                }
            }
            (left, right) => Self::Fixed(left.conservative().join(right.conservative())),
        }
    }

    /// A dependence value with no tags, before the caller's argument tags are attached.
    #[must_use]
    pub const fn untagged(level: Taint) -> TaintValue {
        TaintValue {
            level,
            tags: Tags::NONE,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ReturnSummary;
    use crate::lattice::{Taint, TaintValue};
    use crate::tags::Tags;

    #[test]
    fn identity_preserves_the_argument_tags() {
        let summary = ReturnSummary::parametric(
            TaintValue::CLEAN,
            vec![ReturnSummary::untagged(Taint::Tainted)],
        );
        let argument = TaintValue::tainted(Tags::STRING);
        assert_eq!(summary.apply(&[argument]), argument);
    }

    #[test]
    fn arithmetic_uses_the_operation_tag() {
        let summary =
            ReturnSummary::parametric(TaintValue::CLEAN, vec![TaintValue::tainted(Tags::NUMBER)]);
        let value = summary.apply(&[TaintValue::tainted(Tags::STRING)]);
        assert!(value.is_tainted());
        assert!(value.tags.contains(Tags::NUMBER));
    }

    #[test]
    fn a_clean_argument_uses_only_the_base() {
        let summary = ReturnSummary::parametric(
            TaintValue::tainted(Tags::NUMBER),
            vec![TaintValue::tainted(Tags::STRING)],
        );
        let value = summary.apply(&[TaintValue::CLEAN]);
        assert!(value.tags.contains(Tags::NUMBER));
        assert!(!value.tags.contains(Tags::STRING));
    }

    #[test]
    fn maybe_arguments_stay_maybe() {
        let summary = ReturnSummary::parametric(
            TaintValue::CLEAN,
            vec![ReturnSummary::untagged(Taint::Tainted)],
        );
        let value = summary.apply(&[TaintValue::maybe(Tags::STRING)]);
        assert_eq!(value.level, Taint::Maybe);
    }
}
