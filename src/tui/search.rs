//! Looking for text in the open file, or for a path in the tree.

use super::*;
use crate::text::matches;

/// A search while it is typed.
pub(super) struct Search {
    pub(super) typed: String,
    pub(super) is_found: bool,
    /// Where it started, to look from there and to go back to.
    node: usize,
    spot: (usize, Option<usize>),
    place: Option<(usize, usize)>,
    open: Vec<bool>,
}

impl App {
    pub(super) fn open_search(&mut self) {
        let spot = self.text().map_or((0, None), |text| (text.spot().0, None));
        self.mode = Mode::Search(Search {
            typed: String::new(),
            is_found: true,
            node: self.selected,
            spot,
            place: self.place(),
            open: self.nodes.iter().map(|node| node.open).collect(),
        });
    }

    pub(super) fn search_key(&mut self, mut search: Search, key: KeyCode, ctrl: bool) {
        match key {
            KeyCode::Esc => return self.leave_search(&search),
            KeyCode::Enter => {
                if !search.typed.is_empty() {
                    self.searched = search.typed;
                }
                return;
            }
            KeyCode::Down | KeyCode::Up => {
                if search.typed.is_empty() {
                    search.typed.clone_from(&self.searched);
                }
                let from = self.text().map_or((0, None), |text| text.spot());
                let forward = key == KeyCode::Down;
                search.is_found = self.search(&search.typed, self.selected, from, forward, true);
            }
            KeyCode::Backspace => {
                search.typed.pop();
                self.search_again(&mut search);
            }
            KeyCode::Char(c) if !ctrl => {
                search.typed.push(c);
                self.search_again(&mut search);
            }
            _ => {}
        }
        self.mode = Mode::Search(search);
    }

    /// Look from where the search started, as what is looked for is another thing now.
    fn search_again(&mut self, search: &mut Search) {
        search.is_found = search.typed.is_empty()
            || self.search(&search.typed, search.node, search.spot, true, false);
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
        for (node, open) in self.nodes.iter_mut().zip(&search.open) {
            node.open = *open;
        }
        self.select(search.node);
    }
}
