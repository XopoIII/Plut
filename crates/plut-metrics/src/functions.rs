//! Function boundaries and cyclomatic complexity.

use plut_rules::tokens::Significant;
use plut_syntax::ParsedFile;
use plut_syntax::full_moon::tokenizer::Symbol;

/// One measured function.
pub(crate) struct Function {
    pub name: String,
    pub line: usize,
    pub complexity: usize,
    pub cognitive: usize,
    pub nesting: usize,
    pub length: usize,
    pub start: usize,
    pub end: usize,
}

/// Every function in the file, including nested callbacks.
pub(crate) fn collect(parsed: &ParsedFile) -> Vec<Function> {
    let tokens = Significant::new(parsed);
    let mut out = Vec::new();

    for index in 0..tokens.len() {
        if !tokens.symbol(index, Symbol::Function) {
            continue;
        }
        let Some((_, close, end)) = body_range(&tokens, index) else {
            continue;
        };
        let (name, line) = name(&tokens, index);

        let (cognitive, nesting) = cognitive(&tokens, close + 1, end);
        let first_line = tokens.line(index).unwrap_or(0);
        let last_line = tokens.line(end).unwrap_or(first_line);
        out.push(Function {
            name,
            line,
            complexity: complexity(&tokens, close + 1, end),
            cognitive,
            nesting,
            length: last_line.saturating_sub(first_line) + 1,
            start: close + 1,
            end,
        });
    }

    out
}

/// The parameters' parentheses and the closing `end` of a function at `index`.
pub(crate) fn body_range(tokens: &Significant<'_>, index: usize) -> Option<(usize, usize, usize)> {
    let open = (index + 1..tokens.len()).find(|token| tokens.symbol(*token, Symbol::LeftParen))?;
    let close = tokens.closing_paren(open)?;
    // `Significant::block_end` scans from `open + 1`, so passing the closing parenthesis
    // makes the first body token part of the scan. An empty body (`end` right after `)`)
    // is then found too.
    let end = tokens.block_end(close)?;
    Some((open, close, end))
}

/// The name a reader would use, and the line the `function` keyword is on.
fn name(tokens: &Significant<'_>, index: usize) -> (String, usize) {
    let line = tokens.line(index).unwrap_or(0);

    if let Some(first) = tokens.identifier_at(index + 1) {
        let mut path = vec![first.to_owned()];
        let mut cursor = index + 2;

        while tokens.symbol(cursor, Symbol::Dot) || tokens.symbol(cursor, Symbol::Colon) {
            let Some(next) = tokens.identifier_at(cursor + 1) else {
                break;
            };
            path.push(next.to_owned());
            cursor += 2;
        }

        if tokens.symbol(cursor, Symbol::LeftParen) {
            return (path.join("."), line);
        }
    }

    // `local f = function(...)` and `T.f = function(...)`.
    if index > 0
        && tokens.symbol(index - 1, Symbol::Equal)
        && let Some(target) = assignment_target(tokens, index - 1)
    {
        return (target, line);
    }

    (format!("<anonymous@{line}>"), line)
}

/// The target of an assignment whose `=` is at `equal`.
fn assignment_target(tokens: &Significant<'_>, equal: usize) -> Option<String> {
    let start = tokens.statement_start(equal);

    if let Some(local) = (start..equal).find(|token| tokens.symbol(*token, Symbol::Local))
        && let Some(name) = tokens.identifier_at(local + 1)
    {
        return Some(name.to_owned());
    }

    let mut parts = vec![tokens.identifier_at(equal.checked_sub(1)?)?.to_owned()];
    let mut cursor = equal.checked_sub(1)?;

    while cursor >= 2
        && (tokens.symbol(cursor - 1, Symbol::Dot) || tokens.symbol(cursor - 1, Symbol::Colon))
    {
        let Some(name) = tokens.identifier_at(cursor - 2) else {
            break;
        };
        parts.push(name.to_owned());
        cursor -= 2;
    }

    parts.reverse();
    Some(parts.join("."))
}

/// Cyclomatic complexity of the body, excluding nested functions.
fn complexity(tokens: &Significant<'_>, start: usize, end: usize) -> usize {
    let mut complexity = 1;
    let mut index = start;

    while index < end {
        if tokens.symbol(index, Symbol::Function)
            && let Some((_, _, stop)) = body_range(tokens, index)
        {
            index = stop + 1;
            continue;
        }

        let decision = tokens.symbol(index, Symbol::If)
            || tokens.symbol(index, Symbol::ElseIf)
            || tokens.symbol(index, Symbol::While)
            || tokens.symbol(index, Symbol::For)
            || tokens.symbol(index, Symbol::Repeat)
            || tokens.symbol(index, Symbol::And)
            || tokens.symbol(index, Symbol::Or)
            || (tokens.identifier(index, "assert") && tokens.symbol(index + 1, Symbol::LeftParen));

        if decision {
            complexity += 1;
        }

        index += 1;
    }

    complexity
}

/// Cognitive complexity and maximum nesting, excluding nested functions.
///
/// Structural controls add one plus the current nesting depth; `elseif` and `else` add one
/// without nesting. A run of `and`/`or` operators adds one; a run separated by an operand
/// is a new sequence. Recursion is not modeled.
fn cognitive(tokens: &Significant<'_>, start: usize, end: usize) -> (usize, usize) {
    let mut complexity = 0usize;
    let mut maximum = 0usize;
    let mut blocks: Vec<bool> = Vec::new();
    let mut logical_run = false;
    let mut index = start;

    while index < end {
        if tokens.symbol(index, Symbol::Function)
            && let Some((_, _, stop)) = body_range(tokens, index)
        {
            index = stop + 1;
            continue;
        }

        let logical = tokens.symbol(index, Symbol::And) || tokens.symbol(index, Symbol::Or);
        if logical {
            if !logical_run {
                complexity += 1;
            }
            logical_run = true;
        } else {
            logical_run = false;
        }

        if tokens.symbol(index, Symbol::If)
            || tokens.symbol(index, Symbol::While)
            || tokens.symbol(index, Symbol::For)
        {
            complexity += 1 + blocks.len();
            blocks.push(false);
            maximum = maximum.max(blocks.len());
        } else if tokens.symbol(index, Symbol::Repeat) {
            complexity += 1 + blocks.len();
            blocks.push(true);
            maximum = maximum.max(blocks.len());
        } else if tokens.symbol(index, Symbol::ElseIf) || tokens.symbol(index, Symbol::Else) {
            complexity += 1;
        } else if tokens.symbol(index, Symbol::End)
            || (tokens.symbol(index, Symbol::Until) && blocks.last() == Some(&true))
        {
            blocks.pop();
        }

        index += 1;
    }

    (complexity, maximum)
}

#[cfg(test)]
mod tests {
    use plut_syntax::ParsedFile;

    use super::collect;

    fn measured(source: &str) -> Vec<(String, usize)> {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        collect(&parsed)
            .into_iter()
            .map(|function| (function.name, function.complexity))
            .collect()
    }

    #[test]
    fn counts_branches_loops_and_boolean_operators() {
        let found = measured(
            "local function f(a, b)\n\
             \tif a and b then\n\
             \t\treturn 1\n\
             \telseif a or b then\n\
             \t\treturn 2\n\
             \telse\n\
             \t\tfor index = 1, 10 do\n\
             \t\t\tprint(index)\n\
             \t\tend\n\
             \tend\n\
             end",
        );
        assert_eq!(found[0].0, "f");
        // 1 + if + and + elseif + or + for
        assert_eq!(found[0].1, 6);
    }

    #[test]
    fn counts_an_if_expression() {
        let found = measured(
            "local f = function(value)\n\
             \tlocal amount = if value then 1 elseif value == 2 then 2 else 3\n\
             \treturn amount\n\
             end",
        );
        assert_eq!(found[0].0, "f");
        // 1 + if + elseif
        assert_eq!(found[0].1, 3);
    }

    #[test]
    fn does_not_count_a_nested_function_in_its_parent() {
        let found = measured(
            "local function outer(value)\n\
             \tlocal inner = function()\n\
             \t\tif value then return 1 end\n\
             \tend\n\
             \treturn inner\n\
             end",
        );
        let outer = found
            .iter()
            .find(|(name, _)| name == "outer")
            .expect("outer");
        assert_eq!(outer.1, 1);
    }

    #[test]
    fn names_methods_and_callbacks() {
        let found = measured(
            "local Shop = {}\n\
             function Shop:buy(player)\n\
             end\n\
             local function helper() end\n\
             local callback = function() end",
        );
        let names: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
        assert!(names.contains(&"Shop.buy"));
        assert!(names.contains(&"helper"));
        assert!(names.contains(&"callback"));
    }
    fn scored(source: &str) -> (usize, usize, usize, usize) {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let function = collect(&parsed).remove(0);
        (
            function.complexity,
            function.cognitive,
            function.nesting,
            function.length,
        )
    }

    #[test]
    fn cognitive_counts_nesting_and_else_branches() {
        let (_, cognitive, nesting, _) = scored(
            "local function f(a, b)\n\
             \tif a then\n\
             \t\tif b then\n\
             \t\t\tprint(a)\n\
             \t\tend\n\
             \telseif b then\n\
             \t\tprint(b)\n\
             \telse\n\
             \t\tprint(0)\n\
             \tend\n\
             end",
        );
        // if at depth 0: 1; nested if at depth 1: 2; elseif: 1; else: 1.
        assert_eq!(cognitive, 5);
        assert_eq!(nesting, 2);
    }

    #[test]
    fn cognitive_counts_loops_and_logical_runs() {
        let (_, cognitive, nesting, _) = scored(
            "local function f(items)\n\
             \tfor index = 1, #items do\n\
             \t\twhile items[index] and items[index].ok do\n\
             \t\t\tprint(index)\n\
             \t\tend\n\
             \tend\n\
             end",
        );
        // for at depth 0: 1; while at depth 1: 2; one and run: 1.
        assert_eq!(cognitive, 4);
        assert_eq!(nesting, 2);
    }

    #[test]
    fn cognitive_skips_nested_functions_and_measures_length() {
        let (_, cognitive, nesting, length) = scored(
            "local function outer(value)\n\
             \tlocal inner = function()\n\
             \t\tif value then return 1 end\n\
             \tend\n\
             \treturn inner\n\
             end",
        );
        assert_eq!(cognitive, 0);
        assert_eq!(nesting, 0);
        assert_eq!(length, 6);
    }
}
