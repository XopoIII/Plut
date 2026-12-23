//! The abstract state at one program point.
//!
//! Two maps are kept separately because they answer different questions:
//!
//! - `values` is a may-analysis. A binding is tainted if any path tainted it.
//! - `sanitizers` is a must-analysis. A binding is sanitized only if every path
//!   that reaches the point applied the check. Joining two states intersects the
//!   sanitizer sets.

use std::collections::{BTreeMap, BTreeSet};

use crate::lattice::TaintValue;
use crate::sanitizer::{Sanitizer, SanitizerSet};
use crate::summary::ReturnSummary;
use crate::tags::Tags;

/// A local, a parameter, or a dotted path such as `player.leaderstats.Coins`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Binding(String);

impl Binding {
    /// Build a binding from a name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// Build a child binding, such as `player.Character`.
    #[must_use]
    pub fn field(&self, field: &str) -> Self {
        Self(format!("{}.{field}", self.0))
    }

    /// The binding as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The parent binding when this is a dotted path.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        self.0
            .rsplit_once('.')
            .map(|(parent, _)| Self(parent.to_owned()))
    }
}

impl From<&str> for Binding {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for Binding {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// The abstract state at one program point.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct State {
    values: BTreeMap<Binding, TaintValue>,
    /// Element taint for a container written through a dynamic key or constructor.
    elements: BTreeMap<Binding, TaintValue>,
    sanitizers: BTreeMap<Binding, SanitizerSet>,
    /// The handler's player parameter. Every path under it is owned by that player.
    player: Option<Binding>,
    /// Interprocedural return summaries, keyed by the callee name.
    summaries: BTreeMap<String, ReturnSummary>,
    /// True when every path to this point passed an ownership condition.
    ///
    /// This is the path-level companion to [`Sanitizer::Owner`]. The sanitizer is
    /// attached to the object that was checked; the gate says the check happened on
    /// this path at all, which is what a callee needs when the caller only passes a
    /// selection key. It is a must-fact: a join intersects it.
    owner_gate: bool,
    /// `item = container[key]`: the key that selected the object. A join keeps only
    /// the entries both paths agree on, so the relation is a must-fact.
    selected_key: BTreeMap<Binding, Binding>,
}

impl State {
    /// The value of a binding, or `Clean` when it was never seen.
    #[must_use]
    pub fn get(&self, binding: &Binding) -> TaintValue {
        self.values
            .get(binding)
            .copied()
            .unwrap_or(TaintValue::CLEAN)
    }

    /// The conservative value of an arbitrary element of a container.
    #[must_use]
    pub fn element(&self, container: &Binding) -> TaintValue {
        self.elements
            .get(container)
            .copied()
            .unwrap_or(TaintValue::CLEAN)
    }

    /// Record a write to an unknown element of `container`.
    pub fn add_element(&mut self, container: &Binding, value: TaintValue) {
        if !value.is_tainted() && value.tags.is_empty() {
            return;
        }
        let joined = self.element(container).join(value);
        self.elements.insert(container.clone(), joined);
        if value.is_tainted() {
            self.taint_container(container, value);
        }
    }

    /// Mark a container as holding a tainted element, without claiming the client
    /// chose the container itself.
    fn taint_container(&mut self, container: &Binding, value: TaintValue) {
        let inherited = TaintValue {
            level: crate::lattice::Taint::Maybe,
            tags: Tags::TABLE
                | value.tags.without(
                    Tags::INSTANCE
                        | Tags::CLIENT_OWNED
                        | Tags::CLIENT_SELECTED
                        | Tags::SERVER_CHILDREN
                        | Tags::SELF_OWNED
                        | Tags::SELF_OWNED_MUST,
                ),
        };
        let current = self.get(container);
        let next = current.join(inherited);
        self.values.insert(container.clone(), next);
        if let Some(parent) = container.parent() {
            let current = self.get(&parent);
            self.values.insert(parent, current.join(inherited));
        }
    }

    /// Mark the handler's player parameter. Every path under it belongs to the player.
    pub fn set_player(&mut self, player: Binding) {
        self.player = Some(player);
    }

    /// The handler's player parameter, if one was set.
    #[must_use]
    pub fn player(&self) -> Option<&Binding> {
        self.player.as_ref()
    }

    /// Whether every path to this point passed an ownership condition.
    #[must_use]
    pub const fn owner_gate(&self) -> bool {
        self.owner_gate
    }

    /// Record that this path passed an ownership condition.
    pub fn set_owner_gate(&mut self) {
        self.owner_gate = true;
    }

    /// Record that `object` was selected by `key`, as in `local item = items[id]`.
    pub fn set_selected_key(&mut self, object: &Binding, key: &Binding) {
        self.selected_key.insert(object.clone(), key.clone());
    }

    /// The key that selected `object`, if the relation is known.
    #[must_use]
    pub fn selected_key(&self, object: &Binding) -> Option<&Binding> {
        self.selected_key.get(object)
    }

    /// Install the interprocedural return summaries for this function.
    pub fn set_summaries(&mut self, summaries: BTreeMap<String, ReturnSummary>) {
        self.summaries = summaries;
    }

    /// The return summary of a callee, if one was computed.
    #[must_use]
    pub fn summary(&self, name: &str) -> Option<&ReturnSummary> {
        self.summaries.get(name)
    }

    /// Whether a binding is the player parameter or a field under it.
    #[must_use]
    pub fn is_player_path(&self, binding: &Binding) -> bool {
        self.player.as_ref().is_some_and(|player| {
            binding == player
                || binding
                    .as_str()
                    .strip_prefix(player.as_str())
                    .is_some_and(|rest| rest.starts_with('.'))
        })
    }

    /// Whether a binding is definitely the player's, directly or through a parent path.
    ///
    /// `local plot = Plots.get(player); plot.Items[id]` keeps the tag on `plot.Items`
    /// even though only `plot` was assigned. The check uses the must-fact, so a value
    /// that is self-owned on one branch and shared on another is not treated as owned.
    #[must_use]
    pub fn self_owned(&self, binding: &Binding) -> bool {
        if self.is_player_path(binding) {
            return true;
        }
        let mut current = binding.clone();
        loop {
            if self.get(&current).tags.contains(Tags::SELF_OWNED_MUST) {
                return true;
            }
            let Some(parent) = current.parent() else {
                return false;
            };
            current = parent;
        }
    }

    /// Assign a value to a binding. A new assignment invalidates every check that
    /// was made about the old value.
    pub fn assign(&mut self, binding: &Binding, value: TaintValue) {
        self.elements.remove(binding);
        self.assign_value(binding, value, true);
    }

    /// Set a simulated source such as `process.args` without tainting its parent
    /// `process`: the namespace itself is not the untrusted value.
    pub fn seed(&mut self, binding: &Binding, value: TaintValue) {
        self.assign_value(binding, value, false);
    }

    fn assign_value(&mut self, binding: &Binding, value: TaintValue, propagate_parent: bool) {
        if value.is_tainted() || !value.tags.is_empty() {
            self.values.insert(binding.clone(), value);
        } else {
            self.values.remove(binding);
        }
        if (value.is_tainted() || !value.tags.is_empty())
            && let Some(parent) = binding.parent()
        {
            let joined = self.element(&parent).join(value);
            self.elements.insert(parent, joined);
        }
        self.sanitizers.remove(binding);
        // Reassigning either side invalidates a selection relation: the key may now
        // denote another object, and the object may now be another value.
        self.selected_key
            .retain(|object, key| object != binding && key != binding);

        // A tainted field makes the container tainted for a sink that receives the
        // container. This is deliberately coarse: without alias analysis, the parent
        // is the only sound summary we can keep.
        if propagate_parent
            && value.is_tainted()
            && let Some(parent) = binding.parent()
        {
            // A property write says the container is tainted, not that the client chose
            // which instance it is. Keep only the value-shape tags; identity and
            // ownership belong to the value, not to the container.
            let inherited = TaintValue {
                level: crate::lattice::Taint::Maybe,
                tags: Tags::TABLE
                    | value.tags.without(
                        Tags::INSTANCE
                            | Tags::CLIENT_OWNED
                            | Tags::CLIENT_SELECTED
                            | Tags::SERVER_CHILDREN
                            | Tags::SELF_OWNED
                            | Tags::SELF_OWNED_MUST,
                    ),
            };
            let current = self.get(&parent);
            self.values.insert(parent, current.join(inherited));
        }
    }

    /// Copy the checks of one binding to another, for an assignment of the form
    /// `target = source`. The assignment itself already removed the old target checks.
    pub fn copy_sanitizers(&mut self, source: &Binding, target: &Binding) {
        if let Some(set) = self.sanitizers.get(source).copied() {
            self.sanitizers.insert(target.clone(), set);
        }
    }

    /// Copy the checks of `source` from another state onto `target` in this one. Used
    /// when a call seeds a callee parameter from a caller argument.
    pub fn copy_sanitizers_from(
        &mut self,
        source_state: &Self,
        source: &Binding,
        target: &Binding,
    ) {
        if let Some(set) = source_state.sanitizers.get(source).copied() {
            self.sanitizers.insert(target.clone(), set);
        }
    }

    /// Mark a binding as checked by a sanitizer.
    pub fn sanitize(&mut self, binding: &Binding, sanitizer: Sanitizer) {
        self.sanitizers
            .entry(binding.clone())
            .or_default()
            .insert(sanitizer);
    }

    /// Apply one sanitizer fact. An `Owner` fact also opens the path gate and marks the
    /// key that selected the object, so a later lookup by the same key is protected.
    pub fn apply_fact(&mut self, binding: &Binding, sanitizer: Sanitizer) {
        if sanitizer == Sanitizer::Owner {
            self.set_owner_gate();
            if let Some(key) = self.selected_key.get(binding).cloned() {
                self.sanitize(&key, Sanitizer::OwnerKey);
            }
        }
        self.sanitize(binding, sanitizer);
    }

    /// Whether the binding passed the check on every path that reaches this point.
    #[must_use]
    pub fn is_sanitized(&self, binding: &Binding, sanitizer: Sanitizer) -> bool {
        self.sanitizers
            .get(binding)
            .is_some_and(|set| set.contains(sanitizer))
    }

    /// Whether the binding or any of its fields passed the check.
    ///
    /// A saved profile is tainted through a field, so the check may be stored on
    /// `profile.Data.coins` while the sink receives `profile`.
    #[must_use]
    pub fn is_sanitized_any(&self, binding: &Binding, sanitizer: Sanitizer) -> bool {
        let prefix = format!("{}.", binding.as_str());
        self.sanitizers.iter().any(|(key, set)| {
            (key == binding || key.as_str().starts_with(&prefix)) && set.contains(sanitizer)
        })
    }

    /// The sanitizer set for a binding.
    #[must_use]
    pub fn sanitizers(&self, binding: &Binding) -> SanitizerSet {
        self.sanitizers
            .get(binding)
            .copied()
            .unwrap_or(SanitizerSet::EMPTY)
    }

    /// Remove every fact about a binding.
    pub fn clear(&mut self, binding: &Binding) {
        self.values.remove(binding);
        self.elements.remove(binding);
        self.sanitizers.remove(binding);
        self.selected_key
            .retain(|object, key| object != binding && key != binding);
    }

    /// Join another state into this one. Returns whether anything changed.
    ///
    /// Taint is unioned; sanitizers are intersected. A binding present in only one
    /// incoming state is tainted if that state tainted it, and is not sanitized,
    /// because the other path did not check it.
    pub fn join(&mut self, other: &Self) -> bool {
        let before = self.clone();

        let bindings: BTreeSet<Binding> = self
            .values
            .keys()
            .chain(other.values.keys())
            .cloned()
            .collect();
        for binding in bindings {
            // A binding present in only one state is joined with `Clean`. This is what
            // drops `SELF_OWNED_MUST`: the other path did not prove it.
            let value = self.get(&binding).join(other.get(&binding));
            if value.is_tainted() || !value.tags.is_empty() {
                self.values.insert(binding, value);
            } else {
                self.values.remove(&binding);
            }
        }

        let elements: BTreeSet<Binding> = self
            .elements
            .keys()
            .chain(other.elements.keys())
            .cloned()
            .collect();
        for binding in elements {
            let joined = self.element(&binding).join(other.element(&binding));
            if joined.is_tainted() {
                self.elements.insert(binding, joined);
            } else {
                self.elements.remove(&binding);
            }
        }

        let bindings: Vec<Binding> = self
            .sanitizers
            .keys()
            .chain(other.sanitizers.keys())
            .cloned()
            .collect();
        for binding in bindings {
            let intersection = self.sanitizers(&binding) & other.sanitizers(&binding);
            if intersection.is_empty() {
                self.sanitizers.remove(&binding);
            } else {
                self.sanitizers.insert(binding, intersection);
            }
        }

        if self.player.is_none() {
            self.player.clone_from(&other.player);
        }
        if self.summaries.is_empty() {
            self.summaries.clone_from(&other.summaries);
        }
        self.owner_gate &= other.owner_gate;
        self.selected_key
            .retain(|object, key| other.selected_key.get(object) == Some(key));

        *self != before
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod ownership_tests;
