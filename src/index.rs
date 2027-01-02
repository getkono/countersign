//! Every name the code under review defines, and where each is. Built from the text alone, so it finds
//! names, not meanings: two functions called the same are two answers.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use anyhow::Result;
use countersign_core::git::{Entry, Repo, SUBMODULE};
use countersign_core::parallel;
use countersign_core::visible::{in_word, visible_line};
use karet_syntax::OutlineExtractor;
use karet_treesitter::ParserPool;

use crate::code::{Code, Name, Signature, runs};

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

impl Place {
    /// What is defined there and what in, with a gap after it, or nothing.
    pub fn what(&self) -> String {
        match &self.within {
            _ if self.kind.is_empty() => String::new(),
            Some(within) => format!("{} in {}  ", self.kind, visible_line(within)),
            None => format!("{}  ", self.kind),
        }
    }
}

/// A place where a name is defined, and what that says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Definition {
    pub place: Place,
    pub signature: Signature,
}

/// What a name here is.
pub struct Explained {
    /// Where it is defined, the nearest first.
    pub found: Vec<Definition>,
    /// How many more there are.
    pub more: usize,
}

/// What to look for, when a name is given as `Owner::name`: the name, and the last owner before it.
pub fn named(said: &str) -> (&str, Option<&str>) {
    match said.rsplit_once("::") {
        Some((owner, name)) => (name, owner.rsplit("::").next()),
        None => (said, None),
    }
}

pub struct Index {
    sources: Vec<Source>,
    names: HashMap<String, Vec<Site>>,
    /// How many lines have each of the names.
    uses: HashMap<String, usize>,
    /// How many files are too large to be in here.
    pub skipped: usize,
}

impl Index {
    /// The same of every file as it is on disk, without those that git ignores.
    ///
    /// A file at `asked` is in it also when git ignores it or it is large.
    pub fn on_disk(repo: &Repo, asked: Option<&str>) -> Result<Self> {
        let real = |path: &str| without_links(repo, path).unwrap_or_else(|| path.to_owned());
        let asked = asked.map(real);
        let mut paths: BTreeSet<String> = repo.files()?.into_iter().collect();
        paths.extend(asked.clone());
        let entry = |path: &String| Entry {
            path: path.clone(),
            mode: String::new(),
            blob: String::new(),
            sha256: None,
        };
        let entries: Vec<Entry> = paths.iter().map(entry).collect();
        Self::build(repo, &entries, &paths, asked.as_deref())
    }

    /// Read `entries`, those in `uncommitted` from the working tree.
    pub fn read(repo: &Repo, entries: &[Entry], uncommitted: &BTreeSet<String>) -> Result<Self> {
        Self::build(repo, entries, uncommitted, None)
    }

    /// The same, with the uncommitted file at `asked` however large it is.
    fn build(
        repo: &Repo,
        entries: &[Entry],
        uncommitted: &BTreeSet<String>,
        asked: Option<&str>,
    ) -> Result<Self> {
        let mut skipped = 0;
        let mut contents: Vec<(String, Vec<u8>)> = Vec::new();
        let mut blobs: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for Entry {
            path, mode, blob, ..
        } in entries
        {
            if uncommitted.contains(path) || path.starts_with(".countersign/") {
                match repo.on_disk(path)? {
                    Some(content)
                        if content.len() as u64 > LARGEST && asked != Some(path.as_str()) =>
                    {
                        skipped += 1;
                    }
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
        for (file, found) in definitions(&sources)?.into_iter().enumerate() {
            for name in found {
                names.entry(name.name).or_default().push(Site {
                    file,
                    line: name.line,
                    kind: name.kind,
                    within: name.within,
                });
            }
        }
        let uses = count(&sources, &names)?;
        Ok(Self {
            sources,
            names,
            uses,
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

    /// How many lines `used` finds for `name`, when that is defined anywhere.
    pub fn uses(&self, name: &str) -> Option<usize> {
        self.uses.get(name).copied()
    }

    /// Whether `name` is defined anywhere.
    pub fn has(&self, name: &str) -> bool {
        self.names.contains_key(name)
    }

    /// Where `name` is defined, the nearest to `from` first.
    ///
    /// With `of`, what the code says it belongs to, only the ones in that, if there are any.
    pub fn defined(&self, name: &str, of: Option<&str>, from: &str) -> Vec<Place> {
        let sites = self.sites(name, of, from).into_iter();
        sites.map(|site| self.place(site)).collect()
    }

    fn sites(&self, name: &str, of: Option<&str>, from: &str) -> Vec<&Site> {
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
        found
    }

    fn place(&self, site: &Site) -> Place {
        let Source { path, text } = &self.sources[site.file];
        Place {
            path: path.clone(),
            line: site.line,
            kind: site.kind,
            within: site.within.clone(),
            text: text.lines().nth(site.line - 1).unwrap_or("").to_owned(),
        }
    }

    /// The same, at most `most` of them, with what each definition says. Or else why there is nothing to
    /// say, as for a name from the standard library or a dependency.
    pub fn explained(
        &self,
        name: &str,
        of: Option<&str>,
        from: &str,
        most: usize,
    ) -> Result<Explained, String> {
        let shown = visible_line(name);
        if !self.has(name) {
            return Err(format!("No definition of {shown} in this repository."));
        }
        // Those of the same name here are about something else then, as far as one can tell.
        if let Some(of) = of.filter(|of| !self.knows(of)) {
            let of = visible_line(of);
            return Err(format!(
                "{shown} is defined here, but no definition, file or folder is called {of}, \
                 so {of}::{shown} may be from elsewhere."
            ));
        }
        let mut sites = self.sites(name, of, from);
        let more = sites.len().saturating_sub(most);
        sites.truncate(most);
        let places = sites.into_iter().map(|site| self.place(site)).collect();
        let found = self.signed(name, places);
        Ok(Explained { found, more })
    }

    /// Whether code here may mean something of its own by `owner::`.
    pub fn knows(&self, owner: &str) -> bool {
        let is_named = |path: &str| {
            let mut parts = path.split('/');
            let file = parts.next_back().unwrap_or_default();
            let stem = file.split('.').next().unwrap_or_default();
            parts
                .chain([stem])
                .any(|part| part.replace('-', "_") == owner)
        };
        let mut sites = self.names.values().flatten();
        ["crate", "self", "Self", "super"].contains(&owner)
            || self.has(owner)
            || sites.any(|site| site.within.as_deref() == Some(owner))
            || self.sources.iter().any(|source| is_named(&source.path))
    }

    /// `places`, where `name` is defined, with what each says.
    fn signed(&self, name: &str, places: Vec<Place>) -> Vec<Definition> {
        // Each file is read once, however many there are in it.
        let mut by_file: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (at, place) in places.iter().enumerate() {
            by_file.entry(&place.path).or_default().push(at);
        }
        let (mut pool, mut outlines) = (ParserPool::new(), OutlineExtractor::new());
        let mut found: Vec<Option<Signature>> = vec![None; places.len()];
        for (path, wanted) in by_file {
            let source = self.sources.iter().find(|source| source.path == path);
            let code = source.and_then(|source| Code::parse(&mut pool, path, &source.text));
            let lines: Vec<usize> = wanted.iter().map(|at| places[*at].line).collect();
            let said = code.map_or(Vec::new(), |code| {
                code.signatures(&mut outlines, name, &lines)
            });
            for (at, said) in wanted.into_iter().zip(said) {
                found[at] = said;
            }
        }
        let with = |(place, signature): (Place, Option<Signature>)| {
            // One line is better than none.
            let signature = signature.unwrap_or_else(|| Signature {
                doc: Vec::new(),
                lines: vec![place.text.trim().to_owned()],
            });
            Definition { place, signature }
        };
        places.into_iter().zip(found).map(with).collect()
    }
}

/// `path` as git has it when a folder in it is a link to another one here, so that no file is read twice.
fn without_links(repo: &Repo, path: &str) -> Option<String> {
    let full = repo.root.join(path);
    let folder = full.parent()?.canonicalize().ok()?;
    let real = folder.join(full.file_name()?);
    let inside = real.strip_prefix(repo.root.canonicalize().ok()?).ok()?;
    inside.to_str().map(str::to_owned)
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
fn definitions(sources: &[Source]) -> Result<Vec<Vec<Name>>> {
    parallel::map(
        sources,
        || (ParserPool::new(), OutlineExtractor::new()),
        |(pool, outlines), Source { path, text }| {
            let code = Code::parse(pool, path, text);
            let mut names = code.map_or(Vec::new(), |code| code.names(outlines));
            names.retain(Name::can_be_used);
            Ok(names)
        },
    )
}

/// How many lines of `sources` have each of `names` as a whole word, in one pass over the text.
fn count(sources: &[Source], names: &HashMap<String, Vec<Site>>) -> Result<HashMap<String, usize>> {
    // A name like `a-b` is more than one word. Each is looked for where its first word is.
    let mut by_word: HashMap<&str, Vec<(usize, &str)>> = HashMap::new();
    for name in names.keys() {
        if let Some((at, word)) = runs(name, in_word).next() {
            by_word.entry(word).or_default().push((at, name));
        }
    }
    let found = parallel::map(
        sources,
        || (),
        |(), Source { text, .. }| {
            // The last line that has the name, and how many do.
            let mut found: HashMap<&str, (usize, usize)> = HashMap::new();
            let (mut line, mut counted) = (1, 0);
            for (at, word) in runs(text, in_word) {
                let Some(names) = by_word.get(word) else {
                    continue;
                };
                for (before, name) in names {
                    let Some(start) = at.checked_sub(*before) else {
                        continue;
                    };
                    let end = start + name.len();
                    if text.get(start..end) != Some(name)
                        || *before > 0 && text[..start].ends_with(in_word)
                        || text[end..].starts_with(in_word)
                    {
                        continue;
                    }
                    if counted < start {
                        line += text[counted..start].matches('\n').count();
                        counted = start;
                    }
                    // Where one name starts before another, that may be a line above.
                    let here = line - text[start..counted].matches('\n').count();
                    let (last, lines) = found.entry(name).or_default();
                    if *last != here {
                        (*last, *lines) = (here, *lines + 1);
                    }
                }
            }
            let found = found.into_iter();
            Ok(found
                .map(|(name, (_, lines))| (name, lines))
                .collect::<Vec<_>>())
        },
    )?;
    let mut all = HashMap::new();
    for (name, lines) in found.into_iter().flatten() {
        *all.entry(name.to_owned()).or_default() += lines;
    }
    Ok(all)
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
            uses: HashMap::new(),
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

    #[test]
    fn as_many_uses_are_counted_as_are_listed() {
        let text = "on on\non-off on\n\n.on-off { é_on }\nx.on-off\noff on-\noff .\non\u{301} é";
        let sources = ["a", "b"].map(|path| Source {
            path: path.to_owned(),
            text: text.to_owned(),
        });
        let listed = [
            ("on", 6),
            ("off", 5),
            ("on-off", 3),
            (".on-off", 1),
            ("on-\noff", 1),
            ("é_on", 1),
            ("é", 1),
        ];
        let names: HashMap<_, _> = listed.map(|(name, _)| (name.to_owned(), Vec::new())).into();
        let mut index = Index {
            uses: count(&sources, &names).unwrap(),
            sources: sources.into(),
            names,
            skipped: 0,
        };
        for (name, lines) in listed {
            assert_eq!(index.used(name).len(), 2 * lines, "{name}");
            assert_eq!(index.uses(name), Some(2 * lines), "{name}");
        }
        index.sources.clear();
        assert_eq!(index.uses("gone"), None);
    }
}
