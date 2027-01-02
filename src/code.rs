//! What a grammar knows about a file: the names it defines, and where function bodies are.

use std::ops::Range;
use std::path::Path;

use countersign_core::visible::{in_word, original, visible};
use karet_core::{BytePos, LineCol, LineIndex, Symbol, SymbolKind};
use karet_syntax::OutlineExtractor;
use karet_treesitter::{ParserPool, SyntaxTree, WalkControl, language_id_from_path};

/// Nodes with a `body` that a reader of signatures can skip, in the grammars built in.
const FUNCTIONS: [&str; 6] = [
    "function_item",
    "function_definition",
    "function_declaration",
    "generator_function_declaration",
    "method_definition",
    "method_declaration",
];

/// The names in a line, by offset. A path that is one of the files is a single name.
pub fn words(line: &str, is_path: impl Fn(&str) -> bool) -> Vec<Range<usize>> {
    let in_path = |c| in_word(c) || matches!(c, '/' | '.' | '-');
    let mut found = Vec::new();
    for (start, run) in runs(line, in_path) {
        let run = run.trim_end_matches('.');
        if run.contains(['/', '.']) && is_path(run) {
            found.push(start..start + run.len());
            continue;
        }
        let words = runs(run, in_word).filter(|(_, word)| !word.starts_with(char::is_numeric));
        found.extend(words.map(|(at, word)| start + at..start + at + word.len()));
    }
    found
}

/// Each longest part of `text` with only characters that are `inside`, and its offset.
fn runs(text: &str, inside: impl Fn(char) -> bool) -> impl Iterator<Item = (usize, &str)> {
    text.split(move |c| !inside(c))
        .filter(|run| !run.is_empty())
        .map(|run| (run.as_ptr() as usize - text.as_ptr() as usize, run))
}

/// A definition, or an `impl`, which defines nothing by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    pub name: String,
    /// What it is, in a word.
    pub kind: &'static str,
    /// The name of what it is defined in.
    pub within: Option<String>,
    /// How many others it is defined in.
    pub depth: usize,
    /// The line its name is on, and all the lines it has, from 1.
    pub line: usize,
    pub first: usize,
    pub last: usize,
}

/// The outline of a file with this content. `None` when there is no grammar for it.
pub fn outline(path: &str, content: &[u8]) -> Option<Vec<Name>> {
    let (text, _) = original(&visible(content));
    let code = Code::parse(&mut ParserPool::new(), path, &text)?;
    Some(code.outline())
}

pub const IMPL: &str = "impl";
pub const VARIANT: &str = "variant";

/// A name before it is known what it is in.
struct Found {
    start: LineCol,
    end: LineCol,
    line: usize,
    name: String,
    kind: &'static str,
    /// What the names in it are in, when that is not its own name.
    holds: Option<String>,
}

/// A file read by its grammar.
pub struct Code<'a> {
    tree: SyntaxTree,
    text: &'a str,
}

impl<'a> Code<'a> {
    /// `None` when there is no grammar for the file.
    pub fn parse(pool: &mut ParserPool, path: &str, text: &'a str) -> Option<Self> {
        let language = language_id_from_path(Path::new(path))?;
        let tree = SyntaxTree::parse(pool, language, text).ok()?;
        Some(Self { tree, text })
    }

    /// Every name the file defines, in order.
    pub fn names(&self, outlines: &mut OutlineExtractor) -> Vec<Name> {
        let mut found = Vec::new();
        flatten(outlines.analyze(&self.tree, self.text), &mut found);
        self.add_missing(&mut found);
        found.sort_by_key(|found| (found.start, std::cmp::Reverse(found.end)));
        let mut around: Vec<(LineCol, String)> = Vec::new();
        found
            .into_iter()
            .map(|found| {
                around.retain(|(end, _)| found.start < *end);
                let name = Name {
                    kind: found.kind,
                    within: around.last().map(|(_, name)| name.clone()),
                    depth: around.len(),
                    line: found.line,
                    first: found.start.line as usize + 1,
                    last: found.end.line as usize + 1,
                    name: found.name.clone(),
                };
                around.push((found.end, found.holds.unwrap_or(found.name)));
                name
            })
            .collect()
    }

    /// The names to find one's way in the file with, which are all but the variants.
    pub fn outline(&self) -> Vec<Name> {
        let mut names = self.names(&mut OutlineExtractor::new());
        names.retain(|name| name.kind != VARIANT);
        names
    }

    /// What the outline of karet 0.8 leaves out of Rust: constants, variants, functions without a
    /// body, and `impl`.
    fn add_missing(&self, found: &mut Vec<Found>) {
        let starts = LineIndex::new(self.text);
        let place = |at| starts.line_col(self.text, at);
        self.tree.walk(|node| {
            let kind = match node.kind() {
                "const_item" => "const",
                "static_item" => "static",
                "enum_variant" => VARIANT,
                "function_signature_item" => "fn",
                "impl_item" => IMPL,
                _ => return WalkControl::Descend,
            };
            let field = if kind == IMPL { "type" } else { "name" };
            let (Some(text), Some(span)) =
                (node.child_text(field, self.text), node.child_span(field))
            else {
                return WalkControl::Descend;
            };
            let of = text.split('<').next().unwrap_or(text);
            let of = of.rsplit("::").next().unwrap_or(of).trim();
            let one_line = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
            let name = match node.child_text("trait", self.text) {
                Some(of) => one_line(&format!("{of} for {text}")),
                None => one_line(text),
            };
            found.push(Found {
                start: place(node.span().start),
                end: place(node.span().end),
                line: place(span.start).line as usize + 1,
                name,
                kind,
                holds: (kind == IMPL).then(|| of.to_owned()),
            });
            WalkControl::Descend
        });
    }

    /// The lines of each function body, from 1, without the line that opens it.
    ///
    /// A line with something else on it is left out, so that folding a body hides nothing more.
    pub fn bodies(&self) -> Vec<(usize, usize)> {
        let starts = LineIndex::new(self.text);
        let mut found = Vec::new();
        self.tree.walk(|node| {
            let body = node.child_span("body");
            let Some(body) = body.filter(|_| FUNCTIONS.contains(&node.kind())) else {
                return WalkControl::Descend;
            };
            // The body of Python takes no line break along, but others may.
            let text = &self.text[body.start.0..body.end.0];
            let end = body.start.0 + text.trim_end().len();
            let (first, last) = (starts.row_at(body.start), starts.row_at(BytePos(end)));
            let before = &self.text[..body.start.0];
            let before = &before[before.rfind('\n').map_or(0, |at| at + 1)..];
            let after = self.text[end..].lines().next().unwrap_or_default();
            let first = first as usize + 1 + usize::from(!before.trim().is_empty());
            let last = last as usize + usize::from(after.trim().is_empty());
            // One line would only make place for the one that says it is hidden.
            if first < last {
                found.push((first, last));
            }
            WalkControl::SkipSubtree
        });
        found
    }
}

fn flatten(symbols: Vec<Symbol>, found: &mut Vec<Found>) {
    for symbol in symbols {
        found.push(Found {
            start: symbol.range.start,
            end: symbol.range.end,
            line: symbol.selection_range.start.line as usize + 1,
            name: symbol.name,
            kind: match symbol.kind {
                SymbolKind::Function | SymbolKind::Method | SymbolKind::Constructor => "fn",
                SymbolKind::Class | SymbolKind::Struct | SymbolKind::Enum => "type",
                SymbolKind::Interface => "trait",
                SymbolKind::Module => "mod",
                SymbolKind::Constant => "const",
                SymbolKind::Namespace => "#",
                _ => "·",
            },
            holds: None,
        });
        flatten(symbol.children, found);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_has_names_and_paths() {
        let is_path = |said: &str| said == "src/a-b.rs" || said == "c.md";
        let found = |line: &str| -> Vec<String> {
            let words = words(line, is_path).into_iter();
            words.map(|at| line[at].to_owned()).collect()
        };
        assert_eq!(
            found("// See src/a-b.rs:12, c.md. Not `d.rs`."),
            ["See", "src/a-b.rs", "c.md", "Not", "d", "rs"]
        );
        assert_eq!(
            found("let naïve = x1.read(0x10)/2;"),
            ["let", "naïve", "x1", "read"]
        );
    }

    #[test]
    fn names_know_what_they_are_in() {
        let text = "\
const LONG: u8 = 1;
/// ```
/// fn example() {}
/// ```
enum Kind {
    One,
}
impl<T> From<T> for a::Kind<T>
where
    T: Copy,
{
    fn from(_: T) -> Self {}
}
trait Has {
    fn it(&self);
}
mod tests {
    fn works() {}
}
fn last() {}
";
        let code = Code::parse(&mut ParserPool::new(), "a.rs", text).unwrap();
        let names = code.names(&mut OutlineExtractor::new());
        let found: Vec<_> = names
            .iter()
            .map(|name| {
                let within = name.within.as_deref().unwrap_or("");
                (name.kind, &name.name[..], within, name.depth, name.line)
            })
            .collect();
        let all = [
            ("const", "LONG", "", 0, 1),
            ("type", "Kind", "", 0, 5),
            ("variant", "One", "Kind", 1, 6),
            ("impl", "From<T> for a::Kind<T>", "", 0, 8),
            ("fn", "from", "Kind", 1, 12),
            ("trait", "Has", "", 0, 14),
            ("fn", "it", "Has", 1, 15),
            ("mod", "tests", "", 0, 17),
            ("fn", "works", "tests", 1, 18),
            ("fn", "last", "", 0, 20),
        ];
        assert_eq!(found, all);
        assert_eq!((names[3].first, names[3].last), (8, 13));
    }

    fn bodies(path: &str, text: &str) -> Vec<(usize, usize)> {
        let code = Code::parse(&mut ParserPool::new(), path, text);
        code.map_or(Vec::new(), |code| code.bodies())
    }

    #[test]
    fn a_body_is_what_follows_the_signature() {
        for (path, text, found) in [
            (
                "a.rs",
                "fn a(\n  b: u8,\n) {\n  c();\n  d();\n}\n",
                vec![(4, 6)],
            ),
            (
                "a.rs",
                "impl A {\n  fn a() {\n    b()\n  }\n  fn c();\n}\n",
                vec![(3, 4)],
            ),
            // A function in a function is hidden along with it.
            (
                "a.rs",
                "fn a() {\n  fn b() {\n    c()\n  }\n}\n",
                vec![(2, 5)],
            ),
            ("a.rs", "fn a() { b() }\nstruct C {\n  d: u8,\n}\n", vec![]),
            ("a.py", "def a():\n  b()\n  c()\n\nd = 1\n", vec![(2, 3)]),
            ("a.c", "int a(void)\n{\n  return 1;\n}\n", vec![(2, 4)]),
            ("a.go", "package a\n\nfunc a() {\n\tb()\n}\n", vec![(4, 5)]),
            (
                "a.ts",
                "class A {\n  b() {\n    c();\n  }\n}\n",
                vec![(3, 4)],
            ),
            ("a.sh", "a() {\n  b\n  c\n}\n", vec![(2, 4)]),
            // What follows a body on its last line stays.
            (
                "a.rs",
                "fn a() {\n  b();\n  c();\n} fn d() {}\n",
                vec![(2, 3)],
            ),
            ("a.txt", "fn a() {\n  b();\n}\n", vec![]),
        ] {
            assert_eq!(bodies(path, text), found, "{path}: {text}");
        }
    }
}
