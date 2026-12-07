//! The run contexts a rule applies to.

use plut_core::RunContext;

/// The set of run contexts a rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextMask(u8);

impl ContextMask {
    /// Server-only code.
    pub const SERVER: Self = Self(0b0001);
    /// Client-only code.
    pub const CLIENT: Self = Self(0b0010);
    /// Shared code.
    pub const SHARED: Self = Self(0b0100);
    /// A file whose run context is unknown.
    pub const UNKNOWN: Self = Self(0b1000);
    /// Shared or unresolved: a rule that is meaningful wherever the code might ship.
    pub const ALL: Self = Self(0b1111);

    /// Shared and nothing else. A rule that claims "this module ships to clients" must not
    /// fire when the project model could not say where the file runs.
    pub const SHARED_ONLY: Self = Self(0b0100);

    /// Combine two masks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether a rule applies in this context.
    #[must_use]
    pub const fn contains(self, context: RunContext) -> bool {
        let bit = match context {
            RunContext::Server => 0b0001,
            RunContext::Client => 0b0010,
            RunContext::Shared => 0b0100,
            RunContext::Unknown => 0b1000,
        };
        self.0 & bit != 0
    }
}
