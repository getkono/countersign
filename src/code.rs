//! What a grammar knows about a file: the names it defines, and where function bodies are.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::Path;

use countersign_core::visible::{in_word, original, visible};
use karet_core::{BytePos, LineCol, LineIndex, Span, Symbol, SymbolKind};
use karet_syntax::OutlineExtractor;
use karet_treesitter::{ParserPool, SyntaxTree, WalkControl, language_id_from_path, languages};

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
pub fn runs(text: &str, inside: impl Fn(char) -> bool) -> impl Iterator<Item = (usize, &str)> {
    text.split(move |c| !inside(c))
        .filter(|run| !run.is_empty())
        .map(|run| (run.as_ptr() as usize - text.as_ptr() as usize, run))
}

/// Who can use a name outside of where it is defined, as far as its definition says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visibility {
    Public,
    /// Some others, as with `pub(crate)` or `protected`.
    Restricted,
}

/// What the code at a definition says about that.
#[derive(Clone, Copy)]
enum Said {
    This(Option<Visibility>),
    /// What it is in decides, as for the functions of a trait.
    AsAround,
}

/// A definition, or an `impl`, which defines nothing by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    pub name: String,
    /// What it is, in a word.
    pub kind: &'static str,
    /// `None` when it is private, and when its language has no such thing. Only in an outline.
    pub visibility: Option<Visibility>,
    /// The name of what it is defined in.
    pub within: Option<String>,
    /// How many others it is defined in.
    pub depth: usize,
    /// The line its name is on, and all the lines it has, from 1.
    pub line: usize,
    pub first: usize,
    pub last: usize,
}

impl Name {
    /// Whether code can use it by its name. Nothing does that with an `impl`, a heading or a key of data.
    pub fn can_be_used(&self) -> bool {
        ![IMPL, HEADING, OTHER].contains(&self.kind)
    }
}

/// The outline of a file with this content. `None` when there is no grammar for it.
pub fn outline(path: &str, content: &[u8]) -> Option<Vec<Name>> {
    let (text, _) = original(&visible(content));
    let code = Code::parse(&mut ParserPool::new(), path, &text)?;
    Some(code.outline())
}

pub const IMPL: &str = "impl";
pub const VARIANT: &str = "variant";
pub const HEADING: &str = "#";
/// What has no word for what it is.
pub const OTHER: &str = "·";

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

    /// Every name the file defines, in order, without who can use it.
    pub fn names(&self, outlines: &mut OutlineExtractor) -> Vec<Name> {
        self.names_seen(outlines, &BTreeMap::new())
    }

    /// The same, with what is `said` about who can use what is at each place.
    fn names_seen(
        &self,
        outlines: &mut OutlineExtractor,
        said: &BTreeMap<(LineCol, LineCol), Said>,
    ) -> Vec<Name> {
        let mut found = Vec::new();
        flatten(outlines.analyze(&self.tree, self.text), &mut found);
        self.add_missing(&mut found);
        found.sort_by_key(|found| (found.start, std::cmp::Reverse(found.end)));
        let mut around: Vec<(LineCol, String, Option<Visibility>)> = Vec::new();
        found
            .into_iter()
            .map(|found| {
                around.retain(|(end, ..)| found.start < *end);
                let visibility = match said.get(&(found.start, found.end)) {
                    Some(Said::This(visibility)) => *visibility,
                    Some(Said::AsAround) => around.last().and_then(|(.., around)| *around),
                    None => None,
                };
                let name = Name {
                    kind: found.kind,
                    visibility,
                    within: around.last().map(|(_, name, _)| name.clone()),
                    depth: around.len(),
                    line: found.line,
                    first: found.start.line as usize + 1,
                    last: found.end.line as usize + 1,
                    name: found.name.clone(),
                };
                let holds = found.holds.unwrap_or(found.name);
                around.push((found.end, holds, visibility));
                name
            })
            .collect()
    }

    /// The names to find one's way in the file with, which are all but the variants.
    pub fn outline(&self) -> Vec<Name> {
        let mut names = self.names_seen(&mut OutlineExtractor::new(), &self.visibilities());
        names.retain(|name| name.kind != VARIANT);
        names
    }

    /// What the code says about who can use each definition, by where that is.
    fn visibilities(&self) -> BTreeMap<(LineCol, LineCol), Said> {
        let language = Some(self.tree.language());
        let mut found = Vec::new();
        if language == languages::RUST {
            self.said_in_rust(&mut found);
        } else if language == languages::GO {
            self.said_in_go(&mut found);
        } else if [languages::JAVASCRIPT, languages::TYPESCRIPT, languages::TSX].contains(&language)
        {
            self.said_in_script(&mut found);
        }
        let starts = LineIndex::new(self.text);
        let place = |at| starts.line_col(self.text, at);
        let found = found.into_iter();
        found
            .map(|(span, said)| ((place(span.start), place(span.end)), said))
            .collect()
    }

    fn said_in_rust(&self, found: &mut Vec<(Span, Said)>) {
        // The depth of what is directly in a trait, and where that trait ends.
        let mut of_trait = (0, BytePos(0));
        let mut is_exported = false;
        self.tree.walk(|node| {
            let span = node.span();
            match node.kind() {
                "trait_item" => of_trait = (node.depth() + 2, span.end),
                "attribute_item" => {
                    let text = node.text(self.text).unwrap_or_default();
                    is_exported |= text.contains("macro_export");
                }
                "macro_definition" if std::mem::take(&mut is_exported) => {
                    found.push((span, Said::This(Some(Visibility::Public))));
                }
                "function_item" | "function_signature_item" | "const_item"
                    if node.depth() == of_trait.0 && span.start < of_trait.1 =>
                {
                    found.push((span, Said::AsAround));
                }
                _ => {}
            }
            let said = node.children().find(|c| c.kind() == "visibility_modifier");
            if let Some(said) = said {
                let visibility = if said.text(self.text) == Some("pub") {
                    Some(Visibility::Public)
                } else if said.has_child_kind("self") {
                    None
                } else {
                    Some(Visibility::Restricted)
                };
                found.push((span, Said::This(visibility)));
            }
            WalkControl::Descend
        });
    }

    fn said_in_go(&self, found: &mut Vec<(Span, Said)>) {
        self.tree.walk(|node| {
            let name = node.child_text("name", self.text);
            if name.is_some_and(|name| name.starts_with(char::is_uppercase)) {
                found.push((node.span(), Said::This(Some(Visibility::Public))));
            }
            WalkControl::Descend
        });
    }

    /// In JavaScript and TypeScript a file says what it exports, also apart from where that is defined.
    fn said_in_script(&self, found: &mut Vec<(Span, Said)>) {
        let public = Said::This(Some(Visibility::Public));
        let mut exported = BTreeSet::new();
        self.tree.walk(|node| {
            // What comes from another file is not defined here.
            if node.kind() == "export_statement" && node.child_span("source").is_none() {
                for child in node.children() {
                    found.push((child.span(), public));
                    if child.kind() == "identifier" {
                        exported.extend(child.text(self.text));
                    }
                    // In `const f = …` or `declare function f`, and in `{ f }`.
                    for inner in child.children() {
                        found.push((inner.span(), public));
                        if inner.kind() == "export_specifier" {
                            exported.extend(inner.child_text("name", self.text));
                        }
                    }
                }
            }
            WalkControl::Descend
        });
        self.tree.walk(|node| {
            if matches!(node.kind(), "class_body" | "interface_body") {
                for member in node.children() {
                    let said = member
                        .children()
                        .find(|c| c.kind() == "accessibility_modifier");
                    let said = match said.and_then(|said| said.text(self.text)) {
                        Some("private") => Said::This(None),
                        Some("protected") => Said::This(Some(Visibility::Restricted)),
                        _ => Said::AsAround,
                    };
                    found.push((member.span(), said));
                }
            }
            // `{ f }` names what the file itself defines, which a `const` is one deeper for.
            let is_top =
                node.depth() == 1 || node.depth() == 2 && node.kind() == "variable_declarator";
            let name = node.child_text("name", self.text);
            if is_top && name.is_some_and(|name| exported.contains(name)) {
                found.push((node.span(), public));
            }
            WalkControl::Descend
        });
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
                SymbolKind::Namespace => HEADING,
                _ => OTHER,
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

    #[test]
    fn an_outline_knows_who_can_use_what() {
        let rust = "\
pub struct All;
pub(crate) fn some() {}
pub(self) fn own() {}
fn hidden() { pub fn inner() {} }
pub trait Has {
    const N: u8;
    fn it(&self) { fn deep() {} }
}
trait Mine {
    fn mine(&self);
}
impl All {
    pub const fn new() {}
    pub(in a::b) fn near() {}
    fn by_itself() {}
}
impl Has for All {
    fn it(&self) {}
}
#[macro_export]
macro_rules! given { () => {} }
macro_rules! kept { () => {} }
";
        let script = "\
export class A {
  one() {}
  protected two() {}
  private three() {}
}
class B {
  four() {}
}
export const five = () => {};
const six = () => {};
function seven() {}
function eight() { function seven() {} }
export { seven, six as other };
export { eight } from './b';
export interface C { nine(): void }
export default function ten() { return { inner() {} }; }
export declare function eleven(): void;
";
        for (path, text, marked) in [
            (
                "a.rs",
                rust,
                "All+ some~ own hidden inner+ Has+ N+ it+ deep Mine mine All new+ near~ by_itself \
                 Has for All it given+ kept",
            ),
            (
                "a.ts",
                script,
                "A+ one+ two~ three B four five+ six+ seven+ eight seven C+ nine+ ten+ inner eleven+",
            ),
            (
                "a.js",
                "class A { b() {} }\nfunction c() {}\nexport default A;\n",
                "A+ b+ c",
            ),
            (
                "a.go",
                "package a\n\nfunc One() {}\nfunc two() {}\nfunc (t T) Three() {}\ntype Four struct{}\n",
                "One+ two Three+ Four+",
            ),
            ("a.py", "def a():\n  pass\n", "a"),
        ] {
            let names = outline(path, text.as_bytes()).unwrap();
            let names = names.iter().map(|name| {
                let mark = match name.visibility {
                    Some(Visibility::Public) => "+",
                    Some(Visibility::Restricted) => "~",
                    None => "",
                };
                format!("{}{mark}", name.name)
            });
            assert_eq!(names.collect::<Vec<_>>().join(" "), marked, "{path}");
        }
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
