//! Rule switches from the config, the environment and the command line.

use std::collections::{BTreeMap, BTreeSet};

use clap::ValueEnum;
use plut_core::Config;
use plut_rules::Category;

/// A curated scanning profile selected with `--profile`.
///
/// Unlike `--ruleset` (which only narrows), a profile enables the rules suited to a
/// workflow—such as a deep security audit or a free-model backdoor sweep—while still
/// allowing `--tests`, `--skips` and `[rules]` overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Profile {
    /// Default precision-first CI gate.
    Ci,
    /// All security rules, including opt-in detectors (excludes pure hygiene).
    Audit,
    /// Backdoor, obfuscation, secret and place-execution sweep.
    Backdoor,
    /// Currency, purchases, trading, `DataStore` and duplication rules.
    Economy,
    /// Every built-in rule (security and hygiene).
    Strict,
}

impl Profile {
    /// Turn on the rules belonging to this profile, without overriding explicit config.
    fn apply(self, switches: &mut BTreeMap<String, String>) {
        let ids: Vec<&str> = match self {
            Self::Ci => return,
            Self::Strict => plut_rules::all_meta()
                .into_iter()
                .map(|meta| meta.id)
                .collect(),
            Self::Audit => plut_rules::all_meta()
                .into_iter()
                .filter(|meta| !matches!(meta.category(), Some(Category::Hygiene)))
                .map(|meta| meta.id)
                .collect(),
            Self::Backdoor => {
                let mut ids: Vec<&str> = plut_rules::all_meta()
                    .into_iter()
                    .filter(|meta| {
                        matches!(meta.category(), Some(Category::CodeExecution))
                            || matches!(
                                meta.id,
                                "GB301"
                                    | "GB302"
                                    | "GB306"
                                    | "GB502"
                                    | "GB601"
                                    | "GB602"
                                    | "GB603"
                                    | "GB604"
                            )
                    })
                    .map(|meta| meta.id)
                    .collect();
                ids.sort_unstable();
                ids
            }
            Self::Economy => plut_rules::all_meta()
                .into_iter()
                .filter(|meta| {
                    matches!(
                        meta.id,
                        "GB101"
                            | "GB103"
                            | "GB107"
                            | "GB110"
                            | "GB113"
                            | "GB116"
                            | "GB122"
                            | "GB124"
                            | "GB126"
                            | "GB127"
                            | "GB309"
                            | "GB310"
                            | "GB311"
                            | "GB901"
                            | "GB902"
                            | "GB903"
                            | "GB905"
                            | "GB906"
                    )
                })
                .map(|meta| meta.id)
                .collect(),
        };

        let narrow = matches!(self, Self::Backdoor | Self::Economy);
        if narrow {
            for meta in plut_rules::all_meta() {
                switches
                    .entry(meta.id.to_owned())
                    .or_insert_with(|| "off".to_owned());
            }
        }
        for id in ids {
            switches.insert(id.to_owned(), "on".to_owned());
        }
    }
}

/// A rule family selected with `--ruleset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Ruleset {
    All,
    TrustBoundary,
    CodeExecution,
    Backdoor,
    IsolationRuntime,
    Hygiene,
    ClientIntegrity,
    DataConcurrency,
    Luneblox,
    Lute,
    Ecosystem,
}

impl Ruleset {
    /// The families this ruleset selects. `All` selects every family.
    const fn categories(self) -> &'static [Category] {
        match self {
            Self::All => &[],
            Self::TrustBoundary => &[Category::TrustBoundary],
            // A backdoor is code execution the game did not mean to ship: a computed
            // `require`, `loadstring`, an environment escape. Both names select the same
            // family; "backdoor" is the question a developer actually searches for.
            Self::CodeExecution | Self::Backdoor => &[Category::CodeExecution],
            Self::IsolationRuntime => &[Category::IsolationAndRuntime],
            Self::Hygiene => &[Category::Hygiene],
            Self::ClientIntegrity => &[Category::ClientIntegrity],
            Self::DataConcurrency => &[Category::DataAndConcurrency],
            Self::Luneblox => &[Category::Luneblox],
            Self::Lute => &[Category::Lute],
            Self::Ecosystem => &[Category::Ecosystem],
        }
    }
}

/// Rule switches, with `PLUT_ALL_RULES=1` turning every rule on. Development mode
/// shows what the scanner has before a rule's default is decided.
pub(crate) fn switches(config: &Config) -> BTreeMap<String, String> {
    switches_with(config, false)
}

/// Rule switches with an explicit `--all-rules` flag in addition to the environment.
pub(crate) fn switches_with(config: &Config, force_all: bool) -> BTreeMap<String, String> {
    switches_for(config, force_all, None, &[], &[], &[])
}

/// Rule switches with an explicit `--all-rules` flag and an optional `--profile`.
pub(crate) fn switches_with_profile(
    config: &Config,
    force_all: bool,
    profile: Option<Profile>,
) -> BTreeMap<String, String> {
    switches_for(config, force_all, profile, &[], &[], &[])
}

/// The first test or skip ID that no built-in rule owns. A typo must not silently turn
/// the whole scan off, so the command line rejects it before analysis starts.
pub(crate) fn unknown_selection(tests: &[String], skips: &[String]) -> Option<String> {
    let known = plut_rules::all_on();
    tests
        .iter()
        .chain(skips)
        .find(|id| !known.keys().any(|key| key.eq_ignore_ascii_case(id)))
        .cloned()
}

/// The catalog spelling of an ID: `gb403` becomes `GB403`. A value the catalog does not
/// own is returned unchanged; `unknown_selection` has already refused it on the CLI.
fn canonical(known: &BTreeMap<String, String>, id: &str) -> String {
    known
        .keys()
        .find(|key| key.eq_ignore_ascii_case(id))
        .cloned()
        .unwrap_or_else(|| id.to_owned())
}

/// Rule switches with CLI test/skip selection and rule families.
///
/// A ruleset narrows what runs: a rule outside every selected family is off, unless it
/// was named explicitly with `--tests`. It does not turn a rule on, so a rule that is
/// off by default stays off inside its family.
#[cfg(test)]
pub(crate) fn switches_selected(
    config: &Config,
    force_all: bool,
    tests: &[String],
    skips: &[String],
    rulesets: &[Ruleset],
) -> BTreeMap<String, String> {
    switches_for(config, force_all, None, tests, skips, rulesets)
}

/// Rule switches with optional profile, test/skip selection and rule families.
pub(crate) fn switches_for(
    config: &Config,
    force_all: bool,
    profile: Option<Profile>,
    tests: &[String],
    skips: &[String],
    rulesets: &[Ruleset],
) -> BTreeMap<String, String> {
    let all = force_all
        || std::env::var("PLUT_ALL_RULES").is_ok_and(|value| value == "1" || value == "true");

    let known = plut_rules::all_on();
    let mut switches = if all || !tests.is_empty() {
        known.clone()
    } else {
        config.rules.clone()
    };

    if !all
        && tests.is_empty()
        && let Some(profile) = profile
    {
        profile.apply(&mut switches);
    }

    if !tests.is_empty() {
        for value in switches.values_mut() {
            "off".clone_into(value);
        }
        for id in tests {
            switches.insert(canonical(&known, id), "on".to_owned());
        }
    }
    for id in skips {
        switches.insert(canonical(&known, id), "off".to_owned());
    }

    let families: BTreeSet<Category> = rulesets
        .iter()
        .flat_map(|ruleset| ruleset.categories().iter().copied())
        .collect();
    let every_family = rulesets.contains(&Ruleset::All);
    if !families.is_empty() && !every_family {
        for meta in plut_rules::all_meta() {
            let selected = meta
                .category()
                .is_some_and(|category| families.contains(&category));
            let tested = tests.iter().any(|id| id.eq_ignore_ascii_case(meta.id));
            if !selected && !tested {
                switches.insert(meta.id.to_owned(), "off".to_owned());
            }
        }
    }

    switches
}

#[cfg(test)]
mod tests {
    use super::{Ruleset, switches_selected, unknown_selection};
    use plut_core::Config;

    #[test]
    fn tests_select_only_the_named_rules() {
        let config = Config::default();
        let switches = switches_selected(&config, false, &["GB201".to_owned()], &[], &[]);
        assert_eq!(switches.get("GB201").map(String::as_str), Some("on"));
        assert_eq!(switches.get("GB101").map(String::as_str), Some("off"));
    }

    #[test]
    fn skips_turn_a_rule_off() {
        let config = Config::default();
        let switches = switches_selected(&config, false, &[], &["GB204".to_owned()], &[]);
        assert_eq!(switches.get("GB204").map(String::as_str), Some("off"));
    }

    #[test]
    fn rule_ids_are_case_insensitive() {
        let config = Config::default();
        let switches = switches_selected(&config, false, &["gb403".to_owned()], &[], &[]);
        assert_eq!(switches.get("GB403").map(String::as_str), Some("on"));
        assert_eq!(switches.get("gb403"), None);
    }

    #[test]
    fn an_unknown_test_id_is_reported() {
        assert_eq!(
            unknown_selection(&["ZZ999".to_owned()], &[]),
            Some("ZZ999".to_owned())
        );
        assert_eq!(unknown_selection(&["GB403".to_owned()], &[]), None);
    }

    #[test]
    fn an_unknown_skip_id_is_reported() {
        assert_eq!(
            unknown_selection(&[], &["ZZ999".to_owned()]),
            Some("ZZ999".to_owned())
        );
        assert_eq!(unknown_selection(&[], &["LNB001".to_owned()]), None);
    }

    #[test]
    fn every_builtin_id_is_known() {
        let ids: Vec<String> = plut_rules::all_on().into_keys().collect();
        assert_eq!(unknown_selection(&ids, &ids), None);
    }

    #[test]
    fn a_ruleset_narrows_the_rules_that_run() {
        let config = Config::default();
        let switches = switches_selected(&config, true, &[], &[], &[Ruleset::Hygiene]);
        assert_eq!(switches.get("GB401").map(String::as_str), Some("on"));
        assert_eq!(switches.get("GB101").map(String::as_str), Some("off"));
        assert_eq!(switches.get("LNB001").map(String::as_str), Some("off"));
    }

    #[test]
    fn a_ruleset_does_not_turn_a_rule_on() {
        let config = Config::default();
        let switches = switches_selected(&config, false, &[], &[], &[Ruleset::Hygiene]);
        assert_eq!(switches.get("GB404").map(String::as_str), None);
    }

    #[test]
    fn an_explicit_test_survives_a_ruleset() {
        let config = Config::default();
        let switches = switches_selected(
            &config,
            false,
            &["GB201".to_owned()],
            &[],
            &[Ruleset::Hygiene],
        );
        assert_eq!(switches.get("GB201").map(String::as_str), Some("on"));
        assert_eq!(switches.get("GB101").map(String::as_str), Some("off"));
    }

    #[test]
    fn the_backdoor_ruleset_selects_code_execution() {
        let config = Config::default();
        let switches = switches_selected(&config, true, &[], &[], &[Ruleset::Backdoor]);
        assert_eq!(switches.get("GB201").map(String::as_str), Some("on"));
        assert_eq!(switches.get("GB101").map(String::as_str), Some("off"));
    }

    #[test]
    fn the_all_ruleset_does_not_narrow() {
        let config = Config::default();
        let switches = switches_selected(&config, true, &[], &[], &[Ruleset::All]);
        assert_eq!(switches.get("GB101").map(String::as_str), Some("on"));
        assert_eq!(switches.get("LNB001").map(String::as_str), Some("on"));
    }
}
