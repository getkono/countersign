//! Every name the code under review defines, and where each is. Built from the text alone, so it finds
//! names, not meanings: two functions called the same are two answers.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use anyhow::Result;
use karet_syntax::OutlineExtractor;
use karet_treesitter::ParserPool;

use crate::code::{Code, IMPL, Name};
use crate::git::{Entry, Repo, SUBMODULE};
use crate::preview::in_word;

/// Larger files are data. They are left out, and `Index::skipped` says how many.
const LARGEST: u64 = 1 << 20;

struct Source {
    path: String,
    text: String,
}

/// Where a name is defined.
struct Site {
    /// Index into the sources.
    file: usize,
    line: usize,
    kind: &'static str,
    within: Option<String>,
}

/// A line of a file, to go to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub path: String,
    pub line: usize,
    /// What is defined there, or nothing.
    pub kind: &'static str,
    pub within: Option<String>,
    pub text: String,
}

pub struct Index {
    sources: Vec<Source>,
    names: HashMap<String, Vec<Site>>,
    /// How many files are too large to be in here.
    pub skipped: usize,
}

impl Index {
    /// Read `entries`, those in `uncommitted` from the working tree.
    pub fn read(repo: &Repo, entries: &[Entry], uncommitted: &BTreeSet<String>) -> Result<Self> {
        let mut skipped = 0;
        let mut contents: Vec<(String, Vec<u8>)> = Vec::new();
        let mut blobs: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for Entry {
            path, mode, blob, ..
        } in entries
        {
            if uncommitted.contains(path) || path.starts_with(".countersign/") {
                match repo.on_disk(path)? {
                    Some(content) if content.len() as u64 > LARGEST => skipped += 1,
                    Some(content) => contents.push((path.clone(), content)),
                    None => {}
                }
            } else if mode != SUBMODULE {
                blobs.entry(blob.clone()).or_default().push(path);
            }
        }
        repo.blobs(blobs.keys().cloned().collect(), |blob, size, content| {
            let paths = &blobs[blob];
            if size > LARGEST {
                skipped += paths.len();
                std::io::copy(content, &mut std::io::sink())?;
                return Ok(());
            }
            let mut bytes = Vec::new();
            content.read_to_end(&mut bytes)?;
            contents.extend(paths.iter().map(|path| ((*path).to_owned(), bytes.clone())));
            Ok(())
        })?;
        contents.retain(|(_, content)| !content.contains(&0));
        contents.sort();
        let sources: Vec<Source> = contents
            .into_iter()
            .map(|(path, content)| Source {
                path,
                text: String::from_utf8_lossy(&content).into_owned(),
            })
            .collect();
        let mut names: HashMap<String, Vec<Site>> = HashMap::new();
        for (file, found) in definitions(&sources).into_iter().enumerate() {
            for name in found {
                names.entry(name.name).or_default().push(Site {
                    file,
                    line: name.line,
                    kind: name.kind,
                    within: name.within,
                });
            }
        }
        Ok(Self {
            sources,
            names,
            skipped,
        })
    }

    /// Every line that has `name` in it as a whole word, by path.
    pub fn used(&self, name: &str) -> Vec<Place> {
        let mut found = Vec::new();
        let sites = self.names.get(name).map_or(&[][..], Vec::as_slice);
        for (file, Source { path, text }) in self.sources.iter().enumerate() {
            let (mut line, mut start) = (1, 0);
            let mut seen = 0;
            for (at, _) in text.match_indices(name) {
                let before = text[..at].chars().next_back();
                let after = text[at + name.len()..].chars().next();
                if before.is_some_and(in_word) || after.is_some_and(in_word) {
                    continue;
                }
                let breaks = text[start..at].matches('\n').count();
                line += breaks;
                if breaks > 0 {
                    start = text[..at].rfind('\n').map_or(0, |at| at + 1);
                }
                // Once for a line, however often it has the name.
                if seen == line {
                    continue;
                }
                seen = line;
                let site = sites
                    .iter()
                    .find(|site| (site.file, site.line) == (file, line));
                found.push(Place {
                    path: path.clone(),
                    line,
                    kind: site.map_or("", |site| site.kind),
                    within: site.and_then(|site| site.within.clone()),
                    text: text[start..].lines().next().unwrap_or("").to_owned(),
                });
            }
        }
        found
    }

    /// Whether `name` is defined anywhere.
    pub fn has(&self, name: &str) -> bool {
        self.names.contains_key(name)
    }

    /// Where `name` is defined, the nearest to `from` first.
    ///
    /// With `of`, what the code says it belongs to, only the ones in that, if there are any.
    pub fn defined(&self, name: &str, of: Option<&str>, from: &str) -> Vec<Place> {
        let sites = self.names.get(name).map_or(&[][..], Vec::as_slice);
        let belongs = |site: &&Site| {
            of.is_some_and(|of| {
                site.within.as_deref() == Some(of) || is_module(&self.sources[site.file].path, of)
            })
        };
        let mut found: Vec<&Site> = sites.iter().filter(belongs).collect();
        if found.is_empty() {
            found = sites.iter().collect();
        }
        found.sort_by_key(|site| {
            let path = &self.sources[site.file].path;
            let shared = path.split('/').zip(from.split('/'));
            let shared = shared.take_while(|(a, b)| a == b).count();
            (
                path != from,
                std::cmp::Reverse(shared),
                site.file,
                site.line,
            )
        });
        let place = |site: &Site| {
            let Source { path, text } = &self.sources[site.file];
            Place {
                path: path.clone(),
                line: site.line,
                kind: site.kind,
                within: site.within.clone(),
                text: text.lines().nth(site.line - 1).unwrap_or("").to_owned(),
            }
        };
        found.into_iter().map(place).collect()
    }
}

/// Whether the file at `path` is what code calls the module `name`.
fn is_module(path: &str, name: &str) -> bool {
    let path = Path::new(path);
    let stem = path.file_stem();
    let folder = path.parent().and_then(Path::file_name);
    let index = ["mod", "lib", "index", "__init__"];
    stem.is_some_and(|stem| {
        stem == name
            || folder.is_some_and(|f| f == name) && index.iter().any(|index| stem == *index)
    })
}

/// What each of `sources` defines. Headings and keys of data are not names that code uses.
fn definitions(sources: &[Source]) -> Vec<Vec<Name>> {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let read = || {
        let (mut pool, mut outlines) = (ParserPool::new(), OutlineExtractor::new());
        let mut found = Vec::new();
        loop {
            let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(Source { path, text }) = sources.get(index) else {
                return found;
            };
            let code = Code::parse(&mut pool, path, text);
            let mut names = code.map_or(Vec::new(), |code| code.names(&mut outlines));
            names.retain(|name| ![IMPL, "#", "·"].contains(&name.kind));
            found.push((index, names));
        }
    };
    let mut found: Vec<(usize, Vec<Name>)> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..threads).map(|_| scope.spawn(read)).collect();
        let join = |thread: std::thread::ScopedJoinHandle<'_, _>| match thread.join() {
            Ok(found) => found,
            Err(panic) => std::panic::resume_unwind(panic),
        };
        threads.into_iter().flat_map(join).collect()
    });
    found.sort_by_key(|(index, _)| *index);
    found.into_iter().map(|(_, names)| names).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_use_is_a_whole_word_and_counts_once_a_line() {
        let source = |path: &str, text: &str| Source {
            path: path.to_owned(),
            text: text.to_owned(),
        };
        let site = Site {
            file: 0,
            line: 1,
            kind: "fn",
            within: None,
        };
        let index = Index {
            sources: vec![
                source(
                    "a.rs",
                    "fn on() {}\n\non(on);\ncannot(one, on_, _on)\n  // on",
                ),
                source("b.md", "\r\nnone\r\non\r\n"),
            ],
            names: HashMap::from([("on".to_owned(), vec![site])]),
            skipped: 0,
        };
        let found = index.used("on");
        let found: Vec<_> = found
            .iter()
            .map(|place| (&place.path[..], place.line, place.kind, &place.text[..]))
            .collect();
        let all = [
            ("a.rs", 1, "fn", "fn on() {}"),
            ("a.rs", 3, "", "on(on);"),
            ("a.rs", 5, "", "  // on"),
            ("b.md", 3, "", "on"),
        ];
        assert_eq!(found, all);
    }
}
