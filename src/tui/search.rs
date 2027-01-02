//! Looking for text in the open file, or for a path in the tree.

use super::*;
use crate::text::matches;

/// A search while it is typed.
pub(super) struct Search {
    pub(super) typed: String,
    pub(super) is_found: bool,
    /// The open file, or nothing for a search in the tree.
    pub(super) about: Option<About>,
    /// Where it started, to look from there and to go back to.
    path: String,
    spot: (usize, Option<usize>),
    place: Option<(usize, usize)>,
    /// The folders, and whether each was open.
    open: BTreeMap<String, bool>,
}

impl App {
    pub(super) fn open_search(&mut self) {
        let path = self.nodes[self.selected].path.clone();
        let about = self.reading.then(|| self.about(&path)).flatten();
        let folders = self.nodes.iter().filter(|node| node.file.is_none());
        let open = folders.map(|node| (node.path.clone(), node.open)).collect();
        let spot = self.text().map_or((0, None), |text| (text.spot().0, None));
        self.mode = Mode::Search(Search {
            typed: String::new(),
            is_found: true,
            about,
            path,
            spot,
            place: self.place(),
            open,
        });
    }

    /// What `action` does while a search is typed.
    pub(super) fn in_search(&mut self, mut search: Search, action: Action) -> Flow {
        match action {
            Action::Close => {
                self.leave_search(&search);
                return Flow::Stay;
            }
            Action::Accept => {
                if !search.typed.is_empty() {
                    self.searched = search.typed;
                }
                return Flow::Stay;
            }
            Action::Seek { forward } => {
                if search.typed.is_empty() {
                    search.typed.clone_from(&self.searched);
                }
                let from = self.text().map_or((0, None), |text| text.spot());
                search.is_found = self.search(&search.typed, self.selected, from, forward, true);
            }
            Action::Erase => {
                search.typed.pop();
                self.search_again(&mut search);
            }
            Action::Type(c) => {
                search.typed.push(c);
                self.search_again(&mut search);
            }
            _ => {}
        }
        self.mode = Mode::Search(search);
        Flow::Stay
    }

    /// The row where a search started, or the selected one when that is gone.
    fn start_of(&self, search: &Search) -> usize {
        let start = self.nodes.iter().position(|node| node.path == search.path);
        start.unwrap_or(self.selected)
    }

    /// Look from where the search started, as what is looked for is another thing now.
    fn search_again(&mut self, search: &mut Search) {
        let start = self.start_of(search);
        search.is_found =
            search.typed.is_empty() || self.search(&search.typed, start, search.spot, true, false);
    }

    /// Go to the next `query`, or the one before. Says whether there is any.
    fn search(
        &mut self,
        query: &str,
        node: usize,
        spot: (usize, Option<usize>),
        forward: bool,
        is_next: bool,
    ) -> bool {
        if self.reading {
            let text = self.text();
            return text.is_some_and(|text| text.search(query, spot, forward));
        }
        let len = self.nodes.len();
        let found = (usize::from(is_next)..=len)
            .map(|by| (node + if forward { by } else { len - by }) % len)
            .find(|at| !matches(&self.nodes[*at].path, query).is_empty());
        if let Some(found) = found {
            self.reveal(found);
        }
        found.is_some()
    }

    fn leave_search(&mut self, search: &Search) {
        if self.reading {
            if let Some((number, above)) = search.place {
                self.go_to(number, Some(above));
            }
            return;
        }
        for node in &mut self.nodes {
            if let Some(open) = search.open.get(&node.path) {
                node.open = *open;
            }
        }
        self.select(self.start_of(search));
    }
}
