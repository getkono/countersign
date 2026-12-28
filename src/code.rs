//! What a grammar knows about a file: where function bodies are.

use std::path::Path;

use karet_core::BytePos;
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

    /// The lines of each function body, from 1, without the line that opens it.
    ///
    /// A line with something else on it is left out, so that folding a body hides nothing more.
    pub fn bodies(&self) -> Vec<(usize, usize)> {
        let starts = karet_core::LineIndex::new(self.text);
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

#[cfg(test)]
mod tests {
    use super::*;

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
