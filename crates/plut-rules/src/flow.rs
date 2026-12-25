//! Follow a remote handler into the functions it calls, carrying the taint of the
//! arguments.
//!
//! `GB113` answers a reachability question: is this function called from a handler, and
//! does its body contain a race? The sink rules need one more fact: which parameters are
//! client-controlled at the call. This module builds the same call graph, seeds each
//! callee parameter from a tainted argument, and runs the rule's sink check on every
//! reachable node.
//!
//! It is a may-analysis. A parameter is tainted when any reachable call passes a tainted
//! value into it; a later call with a clean value does not clear it. That is deliberate:
//! a sink that can receive client data must be checked, even if one caller is safe.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use plut_core::{Finding, Project, SourceFile, TraceStep};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::ast::{
    Call, Expression, FunctionArgs, FunctionBody, FunctionCall, LastStmt, Suffix,
};
use plut_syntax::full_moon::node::Node as _;
use plut_syntax::full_moon::tokenizer::Position;
use plut_syntax::full_moon::visitors::{Visit, Visitor};
use plut_taint::{CallModel, Cfg, Node, State, TaintValue, transfer};

use crate::gb103::resolve;
use crate::gb113::cross;
use crate::{FileCtx, HandlerSeed};

mod coverage;
use plut_taint::ReturnSummary;
mod seed;
mod summary;
mod trace;
mod work;

pub use coverage::Coverage;
pub(crate) use coverage::coverage;
use seed::seed_handlers;
use work::run_pass;

/// The handler that seeded a reachable function. The index is stable for one run.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Origin {
    /// The handler has at least one client-controlled parameter after the player.
    pub client_argument: bool,
}

/// A function body reached during the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    file: usize,
    start: usize,
}

#[derive(Clone)]
struct Seed {
    state: State,
    guarded: bool,
    origins: BTreeSet<usize>,
    /// One witness path from the handler to this function.
    path: Vec<TraceStep>,
}

#[derive(Clone)]
struct Work {
    key: Key,
    name: Option<String>,
    body: FunctionBody,
    state: State,
    guarded: bool,
    origins: BTreeSet<usize>,
    path: Vec<TraceStep>,
}

/// A callee return summary with the name it was declared under.
struct Summary {
    name: String,
    value: ReturnSummary,
}

/// The return summaries, resolved per file.
///
/// A name declared once is global. A name declared in several files resolves to the
/// current file's declaration, and is dropped everywhere else rather than joined across
/// unrelated functions: a joined summary can hide a tainted return, or invent one.
#[derive(Debug, Default)]
struct Summaries {
    global: BTreeMap<String, ReturnSummary>,
    local: BTreeMap<usize, BTreeMap<String, ReturnSummary>>,
}

/// The declarations that returned under one name.
type Declarations<'a> = BTreeMap<&'a str, Vec<(Key, ReturnSummary)>>;

impl Summaries {
    fn new(collected: &BTreeMap<Key, Summary>) -> Self {
        let mut by_name: Declarations<'_> = BTreeMap::new();
        for (key, summary) in collected {
            by_name
                .entry(&summary.name)
                .or_default()
                .push((*key, summary.value.clone()));
        }

        let mut summaries = Self::default();
        for (name, entries) in by_name {
            if let [only] = entries.as_slice() {
                summaries.global.insert(name.to_owned(), only.1.clone());
                continue;
            }
            for (key, value) in entries {
                summaries
                    .local
                    .entry(key.file)
                    .or_default()
                    .entry(name.to_owned())
                    .and_modify(|existing| {
                        *existing = existing.clone().join(value.clone());
                    })
                    .or_insert_with(|| value.clone());
            }
        }
        summaries
    }

    /// The summaries visible from one file.
    fn for_file(&self, file: usize) -> BTreeMap<String, ReturnSummary> {
        let mut map = self.global.clone();
        if let Some(local) = self.local.get(&file) {
            map.extend(local.clone());
        }
        map
    }
}

/// The immutable context shared by the two worklist passes.
#[derive(Clone, Copy)]
struct Pass<'a> {
    data: &'a [Option<cross::FileData>],
    project: &'a Project,
    fields: &'a BTreeMap<String, usize>,
    body_ownership: Option<&'a [String]>,
    summaries: Option<&'a Summaries>,
    call_model: &'a CallModel,
}

/// Run `sink` over every node reachable from a remote handler. The sink returns the
/// findings for one node; the caller keeps its own rule metadata and message.
pub(crate) fn run_model<F>(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    sink: F,
    ownership: Option<&[String]>,
    summaries: bool,
    model: &CallModel,
    seeds: &[Vec<HandlerSeed>],
) -> Vec<Finding>
where
    F: FnMut(&FileCtx<'_>, &Node<'_>, &State, bool, &BTreeSet<usize>) -> Vec<Finding>,
{
    run_with_meta(project, sources, sink, ownership, summaries, model, seeds).0
}

/// Run the walk and also return the handlers that seeded it.
pub(crate) fn run_with_meta<F>(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    mut sink: F,
    ownership: Option<&[String]>,
    summaries: bool,
    model: &CallModel,
    handler_seeds: &[Vec<HandlerSeed>],
) -> (Vec<Finding>, Vec<Origin>)
where
    F: FnMut(&FileCtx<'_>, &Node<'_>, &State, bool, &BTreeSet<usize>) -> Vec<Finding>,
{
    let files: Vec<&SourceFile> = sources.iter().map(|(file, _)| file).collect();
    let index = resolve::Index::build(project, &files);
    let data = cross::build_data(sources, &index);
    let fields = cross::collect_fields(&data);
    let body_ownership: Option<Vec<String>> = ownership.map(without_owner);

    let mut seeds: BTreeMap<Key, Seed> = BTreeMap::new();
    let mut queue: VecDeque<Work> = VecDeque::new();
    let mut origins = Vec::new();
    seed_handlers(
        &data,
        &fields,
        &mut seeds,
        &mut queue,
        &mut origins,
        body_ownership.as_deref(),
        model,
        handler_seeds,
    );

    let pass = Pass {
        data: &data,
        project,
        fields: &fields,
        body_ownership: body_ownership.as_deref(),
        summaries: None,
        call_model: model,
    };

    if !summaries {
        let mut collected = BTreeMap::new();
        let findings = run_pass(
            &pass,
            &mut seeds,
            &mut queue,
            Some(&mut sink),
            &mut collected,
        );
        return (findings, origins);
    }

    let initial_seeds = seeds.clone();
    let initial_queue = queue.clone();
    let mut collected = BTreeMap::new();
    run_pass::<F>(&pass, &mut seeds, &mut queue, None, &mut collected);
    seeds = initial_seeds;
    queue = initial_queue;
    let summaries = Summaries::new(&collected);
    let pass = Pass {
        summaries: Some(&summaries),
        ..pass
    };
    let mut ignored = BTreeMap::new();
    let findings = run_pass(&pass, &mut seeds, &mut queue, Some(&mut sink), &mut ignored);
    (findings, origins)
}

struct CallCollect {
    calls: Vec<FunctionCall>,
}

impl Visitor for CallCollect {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        self.calls.push(call.clone());
    }
}

/// Every call in one CFG node, including calls nested in assignments and conditions.
fn calls_in_node(node: &Node<'_>) -> Vec<FunctionCall> {
    let mut collect = CallCollect { calls: Vec::new() };
    match node {
        Node::Stmt(statement) => statement.visit(&mut collect),
        Node::Condition(expression) => expression.visit(&mut collect),
        Node::Last(statement) => statement.visit(&mut collect),
        _ => {}
    }
    collect.calls
}

/// The taint of every `return` in one function, joined into one summary.
pub(super) fn return_taint(
    cfg: &Cfg<'_>,
    states: &[Option<State>],
    model: &CallModel,
) -> TaintValue {
    let mut value = TaintValue::CLEAN;
    for (id, state) in states.iter().enumerate() {
        let Some(state) = state else {
            continue;
        };
        if let Node::Last(LastStmt::Return(ret)) = cfg.node(id) {
            for expression in ret.returns() {
                value = value.join(transfer::expression_with(expression, state, model));
            }
        }
    }
    value
}

fn without_owner(sanitizers: &[String]) -> Vec<String> {
    sanitizers
        .iter()
        .filter(|name| !name.eq_ignore_ascii_case("owner"))
        .cloned()
        .collect()
}

fn is_guarded(
    already: bool,
    body: &FunctionBody,
    function: &cross::Function,
    body_ownership: Option<&[String]>,
    call: &FunctionCall,
) -> bool {
    let callee_body = body_ownership
        .is_some_and(|sanitizers| crate::guard::has_ownership_check(&function.body, sanitizers));
    let caller = body_ownership.is_some_and(|sanitizers| {
        let span = call.start_position().map_or(usize::MAX, Position::bytes);
        crate::guard::has_ownership_check_before(body, span, sanitizers)
    });
    already || callee_body || caller
}

pub(crate) fn call_arguments(call: &FunctionCall) -> Vec<&Expression> {
    let suffixes: Vec<&Suffix> = call.suffixes().collect();
    let arguments = suffixes.iter().rev().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.args()),
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments.as_ref()),
        _ => None,
    });

    let Some(FunctionArgs::Parentheses { arguments, .. }) = arguments else {
        return Vec::new();
    };

    arguments.iter().collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use plut_taint::{ReturnSummary, Tags, TaintValue};

    use super::{Key, Summaries, Summary};

    fn key(file: usize, start: usize) -> Key {
        Key { file, start }
    }

    fn summary(name: &str, value: TaintValue) -> Summary {
        Summary {
            name: name.to_owned(),
            value: ReturnSummary::fixed(value),
        }
    }

    #[test]
    fn a_unique_name_is_global() {
        let mut collected = BTreeMap::new();
        collected.insert(
            key(0, 10),
            summary("getItem", TaintValue::tainted(Tags::NUMBER)),
        );

        let summaries = Summaries::new(&collected);
        assert_eq!(
            summaries
                .for_file(0)
                .get("getItem")
                .map(ReturnSummary::conservative),
            Some(TaintValue::tainted(Tags::NUMBER))
        );
        assert_eq!(
            summaries
                .for_file(1)
                .get("getItem")
                .map(ReturnSummary::conservative),
            Some(TaintValue::tainted(Tags::NUMBER))
        );
    }

    #[test]
    fn a_duplicated_name_resolves_to_the_current_file() {
        let mut collected = BTreeMap::new();
        collected.insert(
            key(0, 10),
            summary("get", TaintValue::tainted(Tags::NUMBER)),
        );
        collected.insert(key(1, 20), summary("get", TaintValue::CLEAN));

        let summaries = Summaries::new(&collected);
        assert_eq!(
            summaries
                .for_file(0)
                .get("get")
                .map(ReturnSummary::conservative),
            Some(TaintValue::tainted(Tags::NUMBER))
        );
        assert_eq!(
            summaries
                .for_file(1)
                .get("get")
                .map(ReturnSummary::conservative),
            Some(TaintValue::CLEAN)
        );
    }

    #[test]
    fn a_duplicated_name_without_a_local_definition_is_dropped() {
        let mut collected = BTreeMap::new();
        collected.insert(key(0, 10), summary("get", TaintValue::CLEAN));
        collected.insert(key(1, 20), summary("get", TaintValue::CLEAN));

        let summaries = Summaries::new(&collected);
        assert!(!summaries.for_file(2).contains_key("get"));
    }

    #[test]
    fn definitions_in_one_file_are_joined() {
        let mut collected = BTreeMap::new();
        collected.insert(key(0, 10), summary("get", TaintValue::CLEAN));
        collected.insert(
            key(0, 40),
            summary("get", TaintValue::tainted(Tags::NUMBER)),
        );
        collected.insert(key(1, 20), summary("get", TaintValue::CLEAN));

        let summaries = Summaries::new(&collected);
        assert_eq!(
            summaries
                .for_file(0)
                .get("get")
                .map(ReturnSummary::conservative),
            Some(TaintValue::tainted(Tags::NUMBER))
        );
    }
}
