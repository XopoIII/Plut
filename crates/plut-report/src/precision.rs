//! Per-rule precision from reviewed findings, with a Wilson score interval.
//!
//! A scanner can count its findings without help. Calling one right or wrong needs a
//! human, so the labels are the input and this module only does the arithmetic: group by
//! rule, then report the share that held up and how wide the sample makes that share.

use std::collections::BTreeMap;

/// One reviewed finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Review {
    /// The rule that produced the finding.
    pub rule: String,
    /// Whether a human agreed the finding was real.
    pub confirmed: bool,
}

/// The reviewed outcome of one rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Score {
    /// The rule that produced the reviewed findings.
    pub rule: String,
    /// Findings that were reviewed.
    pub checked: usize,
    /// Findings a reviewer confirmed.
    pub confirmed: usize,
}

impl Score {
    /// Confirmed findings over checked ones, or `None` when nothing was reviewed.
    #[must_use]
    pub fn precision(&self) -> Option<f64> {
        (self.checked > 0).then_some(self.confirmed as f64 / self.checked as f64)
    }

    /// The 95% Wilson score interval, which stays inside `0..=1` for small samples
    /// where the normal approximation does not.
    #[must_use]
    pub fn interval(&self) -> Option<(f64, f64)> {
        if self.checked == 0 {
            return None;
        }

        let n = self.checked as f64;
        let p = self.confirmed as f64 / n;
        let z = 1.96_f64;
        let z2 = z * z;
        let denominator = 1.0 + z2 / n;
        let centre = (p + z2 / (2.0 * n)) / denominator;
        let spread = (p * (1.0 - p) / n + z2 / (4.0 * n * n)).sqrt();
        let margin = z * spread / denominator;

        Some(((centre - margin).max(0.0), (centre + margin).min(1.0)))
    }
}

/// Group reviews by rule, sorted by rule ID for a stable table.
#[must_use]
pub fn scores(reviews: impl IntoIterator<Item = Review>) -> Vec<Score> {
    let mut grouped: BTreeMap<String, Score> = BTreeMap::new();

    for review in reviews {
        let score = grouped.entry(review.rule.clone()).or_insert_with(|| Score {
            rule: review.rule,
            checked: 0,
            confirmed: 0,
        });
        score.checked += 1;
        if review.confirmed {
            score.confirmed += 1;
        }
    }

    grouped.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::{Review, Score, scores};

    #[test]
    fn a_perfect_small_sample_has_a_wide_interval() {
        let score = Score {
            rule: "GB101".to_owned(),
            checked: 1,
            confirmed: 1,
        };
        let (low, high) = score.interval().expect("interval");
        assert!((low - 0.207).abs() < 0.001);
        assert!((high - 1.0).abs() < 0.001);
    }

    #[test]
    fn the_interval_matches_the_published_onyx_sample() {
        // 22 of 24, the sample onyx-scan publishes for ONYX-L001.
        let score = Score {
            rule: "GB101".to_owned(),
            checked: 24,
            confirmed: 22,
        };
        let (low, high) = score.interval().expect("interval");
        assert!((low - 0.742).abs() < 0.001, "low was {low}");
        assert!((high - 0.977).abs() < 0.001, "high was {high}");
    }

    #[test]
    fn nothing_reviewed_has_no_precision_and_no_interval() {
        let score = Score {
            rule: "GB101".to_owned(),
            checked: 0,
            confirmed: 0,
        };
        assert_eq!(score.precision(), None);
        assert_eq!(score.interval(), None);
    }

    #[test]
    fn reviews_are_grouped_by_rule_in_id_order() {
        let grouped = scores([
            Review {
                rule: "GB201".to_owned(),
                confirmed: false,
            },
            Review {
                rule: "GB101".to_owned(),
                confirmed: true,
            },
            Review {
                rule: "GB101".to_owned(),
                confirmed: true,
            },
            Review {
                rule: "GB101".to_owned(),
                confirmed: false,
            },
        ]);

        assert_eq!(grouped.len(), 2);
        assert_eq!(grouped[0].rule, "GB101");
        assert_eq!(grouped[0].checked, 3);
        assert_eq!(grouped[0].confirmed, 2);
        assert_eq!(grouped[1].rule, "GB201");
        assert_eq!(grouped[1].checked, 1);
        assert_eq!(grouped[1].confirmed, 0);
    }
}
