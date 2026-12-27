//! The family a rule belongs to.
//!
//! One classification, read by `--ruleset`, `--list-rules` and the documentation
//! sidebar, so the command line and the docs cannot disagree about where a rule lives.

use std::fmt;

/// A family of rules, in documentation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    /// File discovery and analysis failures, such as `GB000`.
    Infrastructure,
    /// A client value reaching server state the server trusts.
    TrustBoundary,
    /// Dynamic code loading and environment access.
    CodeExecution,
    /// Sandboxing, secrets and runtime isolation.
    IsolationAndRuntime,
    /// Resource leaks, busy loops and unchecked results.
    Hygiene,
    /// Checks that assume the client is honest.
    ClientIntegrity,
    /// Concurrency, limits and data-shape problems around the boundary.
    DataAndConcurrency,
    /// Rules for the `LuneBlox` runtime.
    Luneblox,
    /// Rules for the `Lute` runtime.
    Lute,
    /// Roblox libraries and frameworks in the wider ecosystem.
    Ecosystem,
}

impl Category {
    /// Every category, in documentation order.
    pub const ALL: &[Self] = &[
        Self::Infrastructure,
        Self::TrustBoundary,
        Self::CodeExecution,
        Self::IsolationAndRuntime,
        Self::Hygiene,
        Self::ClientIntegrity,
        Self::DataAndConcurrency,
        Self::Luneblox,
        Self::Lute,
        Self::Ecosystem,
    ];

    /// The kebab-case name used on the command line.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Infrastructure => "infrastructure",
            Self::TrustBoundary => "trust-boundary",
            Self::CodeExecution => "code-execution",
            Self::IsolationAndRuntime => "isolation-runtime",
            Self::Hygiene => "hygiene",
            Self::ClientIntegrity => "client-integrity",
            Self::DataAndConcurrency => "data-concurrency",
            Self::Luneblox => "luneblox",
            Self::Lute => "lute",
            Self::Ecosystem => "ecosystem",
        }
    }

    /// The human label used in the docs and `--list-rules`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Infrastructure => "Infrastructure",
            Self::TrustBoundary => "Trust boundary",
            Self::CodeExecution => "Code execution",
            Self::IsolationAndRuntime => "Isolation and runtime",
            Self::Hygiene => "Hygiene",
            Self::ClientIntegrity => "Client integrity",
            Self::DataAndConcurrency => "Data and concurrency",
            Self::Luneblox => "LuneBlox",
            Self::Lute => "Lute",
            Self::Ecosystem => "Ecosystem",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

impl crate::RuleMeta {
    /// The family this rule belongs to.
    #[must_use]
    pub fn category(&self) -> Option<Category> {
        category_for(self.id)
    }
}

/// The category of a built-in rule ID, or `None` for an ID the catalog does not own.
///
/// The mapping is by ID range, so a new rule lands in a family by its number.
#[must_use]
pub fn category_for(id: &str) -> Option<Category> {
    let id = id.to_ascii_uppercase();

    if id == "GB000" {
        return Some(Category::Infrastructure);
    }
    if id.starts_with("LNB") {
        return Some(Category::Luneblox);
    }
    if id.starts_with("LT") {
        return Some(Category::Lute);
    }
    // A BlinkBlox rule numbered in the data range: the family follows its domain.
    if id == "GB116" {
        return Some(Category::Ecosystem);
    }

    let number = id.strip_prefix("GB")?.parse::<u16>().ok()?;
    Some(match number {
        101..=111 | 119..=125 | 129..=130 => Category::TrustBoundary,
        112..=118 | 126..=128 => Category::DataAndConcurrency,
        201..=210 => Category::CodeExecution,
        301..=311 | 601..=605 => Category::IsolationAndRuntime,
        401..=404 => Category::Hygiene,
        501..=504 => Category::ClientIntegrity,
        901..=921 => Category::Ecosystem,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::{Category, category_for};

    #[test]
    fn every_catalogued_rule_has_a_category() {
        for meta in crate::all_meta() {
            assert!(meta.category().is_some(), "{} has no category", meta.id);
        }
    }

    #[test]
    fn the_ranges_split_trust_boundary_from_data_and_concurrency() {
        assert_eq!(category_for("GB101"), Some(Category::TrustBoundary));
        assert_eq!(category_for("GB111"), Some(Category::TrustBoundary));
        assert_eq!(category_for("GB112"), Some(Category::DataAndConcurrency));
        assert_eq!(category_for("GB118"), Some(Category::DataAndConcurrency));
    }

    #[test]
    fn runtime_and_ecosystem_rules_have_their_own_families() {
        assert_eq!(category_for("LNB001"), Some(Category::Luneblox));
        assert_eq!(category_for("LT005"), Some(Category::Lute));
        assert_eq!(category_for("GB902"), Some(Category::Ecosystem));
        assert_eq!(category_for("GB000"), Some(Category::Infrastructure));
        // A BlinkBlox rule numbered in the data range.
        assert_eq!(category_for("GB116"), Some(Category::Ecosystem));
    }

    #[test]
    fn an_unknown_id_has_no_category() {
        assert_eq!(category_for("C001"), None);
        assert_eq!(category_for("ZZ999"), None);
        assert_eq!(category_for("GB999"), None);
    }

    #[test]
    fn slugs_and_labels_cover_every_category() {
        for category in Category::ALL {
            assert_ne!(category.slug(), "");
            assert_ne!(category.label(), "");
        }
    }
}
