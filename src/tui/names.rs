//! Following a name from where it is written to where it is defined, and back.

use std::rc::Rc;
use std::sync::mpsc::{Receiver, TryRecvError, channel};

use super::*;
use crate::index::{Index, Place};
use crate::text::Picked;

/// The index of names, which is read in the background.
#[derive(Default)]
pub(super) enum Names {
    #[default]
    Unread,
    Reading(Receiver<Result<Index>>),
    Read(Rc<Index>),
    Failed(String),
}

/// Where the reader was before a jump.
pub(super) struct Left {
    path: String,
    line: usize,
    above: usize,
}

/// Places to choose from.
pub(super) struct Pick {
    title: String,
    places: Vec<Place>,
    /// The name they are about, to be marked in the place that is chosen.
    name: String,
    /// The notes they are, when they are notes.
    pub(super) notes: Vec<Note>,
    /// The file where they were asked for, and those they are in.
    pub(super) about: Vec<About>,
    list: List,
    area: Rect,
}

impl Pick {
    pub(super) fn on_key(&self, key: KeyCode) -> Option<Action> {
        match key {
            KeyCode::Enter | KeyCode::Char('l') | KeyCode::Right => Some(Action::Accept),
            KeyCode::Esc | KeyCode::Char('h' | 'q') | KeyCode::Left => Some(Action::Close),
            KeyCode::Char('d') => Some(Action::Delete),
            key => self.list.by(key).map(Action::Move),
        }
    }

    /// The place drawn at a cell of the screen.
    pub(super) fn row_at(&self, at: Position) -> Option<usize> {
        let row = self.area.contains(at).then(|| at.y - self.area.y)?;
        let row = self.list.top + usize::from(row);
        (row < self.places.len()).then_some(row)
    }
}

impl App {
    /// Start to read the names in the code under review. The review can be used meanwhile.
    pub fn read_names(&mut self) {
        let (done, names) = channel();
        let repo = Repo {
            root: self.repo.root.clone(),
        };
        let files = self.report.files.iter().filter(|file| !file.gone);
        let entries: Vec<_> = files.map(|file| file.entry.clone()).collect();
        let uncommitted = self.uncommitted.clone();
        std::thread::spawn(move || {
            // Nobody waits for it any more when the review was read again or closed.
            let _ = done.send(Index::read(&repo, &entries, &uncommitted));
        });
        self.names = Names::Reading(names);
    }

    /// Take over the names of `old` when they are still what the files say.
    pub(super) fn keep_names(&mut self, old: &mut Self) {
        let same = self.uncommitted.is_empty()
            && old.uncommitted.is_empty()
            && self.report.files.len() == old.report.files.len()
            && (self.report.files.iter().zip(&old.report.files))
                .all(|(is, was)| is.entry == was.entry && is.gone == was.gone);
        match std::mem::take(&mut old.names) {
            Names::Unread => {}
            names @ (Names::Reading(_) | Names::Read(_)) if same => self.names = names,
            _ => self.read_names(),
        }
    }

    /// Take the names over when they are read by now. Says whether they came, or failed to.
    pub(super) fn take_names(&mut self) -> bool {
        if let Names::Reading(names) = &self.names {
            match names.try_recv() {
                Ok(Ok(index)) => self.names = Names::Read(Rc::new(index)),
                Ok(Err(err)) => self.names = Names::Failed(format!("{err:#}")),
                Err(TryRecvError::Empty) => return false,
                Err(TryRecvError::Disconnected) => {
                    self.names = Names::Failed("it stopped early".to_owned());
                }
            }
            return true;
        }
        false
    }

    fn receive_names(&mut self) {
        if matches!(self.names, Names::Unread) {
            self.read_names();
        }
        self.take_names();
    }

    /// The names, or a message saying why they are not there.
    pub(super) fn index(&mut self) -> Option<Rc<Index>> {
        self.receive_names();
        let problem = match &self.names {
            Names::Read(index) => return Some(Rc::clone(index)),
            Names::Failed(why) => (RED, format!("Could not read the names in the code: {why}")),
            _ => (AMBER, "Still reading the names in the code.".to_owned()),
        };
        self.message = Some(problem);
        None
    }

    /// The file that `said`, a path in the open file, names. It may start at any folder above.
    pub(super) fn file_at(&self, said: &str) -> Option<usize> {
        let from = &self.nodes[self.selected].path;
        find_file(&self.files, from, said)
    }

    /// Choose the next name in the open file, or the one before.
    pub(super) fn next_name(&mut self, forward: bool) {
        let files = Rc::clone(&self.files);
        let from = self.nodes[self.selected].path.clone();
        let is_path = |said: &str| find_file(&files, &from, said).is_some();
        self.receive_names();
        let index = match &self.names {
            Names::Read(index) => Some(Rc::clone(index)),
            _ => None,
        };
        // Most words of a comment are no names. Before the names are read, all of them may be.
        let known =
            |name: &str| index.as_ref().is_none_or(|index| index.has(name)) || is_path(name);
        if let Some(text) = self.text() {
            text.next_name(forward, is_path, known);
        }
    }

    /// Choose the name at a cell of the open file. Says whether it was chosen already.
    pub(super) fn point_at_name(&mut self, row: usize, column: usize) -> bool {
        let files = Rc::clone(&self.files);
        let from = self.nodes[self.selected].path.clone();
        let is_path = |said: &str| find_file(&files, &from, said).is_some();
        let text = self.text();
        text.is_some_and(|text| text.point(row, column, is_path))
    }

    pub(super) fn picked(&mut self) -> Option<Picked> {
        let picked = self.text().and_then(|text| text.picked());
        if picked.is_none() {
            let text = "Choose a name first, with tab or a click.".to_owned();
            self.message = Some((AMBER, text));
        }
        picked
    }

    /// Go to where the chosen name is defined, or to the file it names.
    pub(super) fn go_to_definition(&mut self) {
        let Some(picked) = self.picked() else {
            return;
        };
        let name = picked.name().to_owned();
        if let Some(node) = self.file_at(&name) {
            let line = picked.line_after().unwrap_or(1);
            self.jump(node, line, "");
            return;
        }
        let Some(index) = self.index() else {
            return;
        };
        let owner = self.owner_of(&picked);
        let from = self.nodes[self.selected].path.clone();
        let mut places = index.defined(&name, owner.as_deref(), &from);
        let shown = visible_line(&name);
        match places.len() {
            0 => {
                let text = format!("No definition of {shown} in this repository.");
                self.message = Some((AMBER, text));
            }
            1 => {
                let place = places.swap_remove(0);
                let here = self.text().and_then(|text| text.number());
                if place.path == from && Some(place.line) == here {
                    let text = format!("This is where {shown} is defined.");
                    self.message = Some((MUTED, text));
                } else {
                    self.jump_to(&place, &name);
                }
            }
            many => self.pick(format!(" {shown}: {many} definitions "), name, places, 0),
        }
    }

    /// List where the chosen name appears, which is that of the outline while it has the keys.
    pub(super) fn list_uses(&mut self) {
        if self.outlining {
            self.list_outlined_uses();
            return;
        }
        let Some(picked) = self.picked() else {
            return;
        };
        let line = self.previews.get(&self.selected);
        let line = line.and_then(|preview| preview.text_ref()?.number());
        self.list_uses_of(picked.name().to_owned(), line);
    }

    /// List where `name` appears, and choose the use on this `line` of the open file.
    pub(super) fn list_uses_of(&mut self, name: String, line: Option<usize>) {
        let Some(index) = self.index() else {
            return;
        };
        let places = index.used(&name);
        let files: BTreeSet<&str> = places.iter().map(|place| &place.path[..]).collect();
        let mut title = format!(
            " {}: on {} of {} ",
            visible_line(&name),
            count(places.len(), "line"),
            count(files.len(), "file")
        );
        if index.skipped > 0 {
            title += &format!(
                "({} over 1 MiB not searched) ",
                count(index.skipped, "file")
            );
        }
        let here = &self.nodes[self.selected].path;
        let here = |place: &Place| place.path == *here && Some(place.line) == line;
        let at = places.iter().position(here);
        self.pick(title, name, places, at.unwrap_or(0));
    }

    /// What the code says the chosen name belongs to.
    pub(super) fn owner_of(&mut self, picked: &Picked) -> Option<String> {
        match picked.owner() {
            Some("self" | "Self") => self.owner_here(),
            owner => owner.map(str::to_owned),
        }
    }

    /// What `self` is where the reader is.
    fn owner_here(&mut self) -> Option<String> {
        let line = self.text()?.number()?;
        let outline = &self.previews.get(&self.selected)?.outline;
        let around = |name: &&Name| name.first <= line && line <= name.last;
        let mut around = outline.iter().filter(around).rev();
        around.find_map(|name| name.within.clone())
    }

    pub(super) fn pick(&mut self, title: String, name: String, places: Vec<Place>, at: usize) {
        let here = self.current().map(|(_, file)| &file.entry.path);
        let here = here.filter(|_| self.reading && !name.is_empty());
        let paths: BTreeSet<&String> = places.iter().map(|place| &place.path).chain(here).collect();
        let about = paths.into_iter().filter_map(|path| self.about(path));
        let about = about.collect();
        self.mode = Mode::Pick(Pick {
            about,
            title,
            places,
            name,
            notes: Vec::new(),
            list: List::at(at),
            area: Rect::default(),
        });
    }

    /// What `action` does while there are places to choose from.
    pub(super) fn in_pick(&mut self, mut pick: Pick, action: Action) -> Flow {
        let chosen = match action {
            Action::Close => return Flow::Stay,
            Action::Accept => pick.list.at,
            Action::Choose(row) => row,
            Action::Delete if pick.list.at < pick.notes.len() => {
                let gone = pick.notes.swap_remove(pick.list.at);
                self.change_notes(|notes| notes.retain(|note| *note != gone));
                if self.message.is_none() && !self.notes.is_empty() {
                    self.list_notes();
                    if let Mode::Pick(now) = &mut self.mode {
                        now.list.at = pick.list.at;
                    }
                }
                return Flow::Stay;
            }
            Action::Move(by) => {
                pick.list.step(by, pick.places.len());
                usize::MAX
            }
            _ => usize::MAX,
        };
        match pick.places.get(chosen) {
            Some(place) => self.jump_to(place, &pick.name),
            None => self.mode = Mode::Pick(pick),
        }
        Flow::Stay
    }

    pub(super) fn jump_to(&mut self, place: &Place, name: &str) {
        if let Some(node) = self.files.get(&place.path).copied() {
            self.jump(node, place.line, name);
        } else {
            let text = format!("{} is not in this commit.", visible_path(&place.path));
            self.message = Some((AMBER, text));
        }
    }

    /// Open a file at a line, and remember where the reader was.
    fn jump(&mut self, node: usize, line: usize, name: &str) {
        // What is read stays where it is, when there is another pane.
        if self.reading && self.aside.is_some() {
            self.swap();
        }
        self.remember();
        self.reveal(node);
        self.reading = true;
        self.go_to(line, None);
        if let Some(text) = self.text() {
            text.pick(name);
        }
        self.message = Some((MUTED, "ctrl-o goes back to where you were.".to_owned()));
    }

    /// Keep where the reader is, for `back`.
    pub(super) fn remember(&mut self) {
        if let Some((line, above)) = self.place() {
            let path = self.nodes[self.selected].path.clone();
            self.left.push(Left { path, line, above });
        }
    }

    /// Go back to where the last jump was made.
    pub(super) fn back(&mut self) {
        while let Some(Left { path, line, above }) = self.left.pop() {
            if let Some(node) = self.files.get(&path).copied() {
                self.reveal(node);
                self.reading = true;
                self.go_to(line, Some(above));
                return;
            }
        }
        self.message = Some((AMBER, "There is nowhere to go back to.".to_owned()));
    }

    pub(super) fn draw_pick(&mut self, frame: &mut Frame) {
        let Mode::Pick(pick) = &mut self.mode else {
            return;
        };
        let screen = frame.area();
        let width = screen.width.saturating_sub(8).min(120);
        let rows = (pick.places.len() + 2).min(usize::from(screen.height * 3 / 4).max(3));
        let area = screen.centered(Constraint::Length(width), Constraint::Length(rows as u16));
        frame.render_widget(Clear, area);
        let block = pane(pick.title.clone(), ACCENT);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        pick.area = inner;
        pick.list.fit(inner.height, pick.places.len());
        let shown = pick.places.iter().enumerate().skip(pick.list.top);
        for (row, (index, place)) in inner.rows().zip(shown) {
            let line = Line::from(vec![
                format!(" {}:{}  ", visible_path(&place.path), place.line).fg(ACCENT),
                place.what().fg(MUTED),
                visible_line(place.text.trim()).into(),
            ]);
            frame.render_widget(cut_to(line, row.width), row);
            if index == pick.list.at {
                let style = Style::new().bg(SELECTED).add_modifier(Modifier::BOLD);
                frame.buffer_mut().set_style(row, style);
            }
        }
    }
}

/// The file that `said` names in the file at `from`: from the same folder, or any above it.
fn find_file(files: &BTreeMap<String, usize>, from: &str, said: &str) -> Option<usize> {
    let mut folder: Vec<&str> = from.split('/').collect();
    while folder.pop().is_some() {
        let mut path = folder.clone();
        for part in said.split('/') {
            match part {
                "." => {}
                ".." => {
                    path.pop()?;
                }
                part => path.push(part),
            }
        }
        if let Some(node) = files.get(&path.join("/")) {
            return Some(*node);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_found_from_any_folder_above() {
        let files = ["src/lib.rs", "a/src/lib.rs", "a/src/b/c.rs", "a/d.md"];
        let files: BTreeMap<String, usize> =
            files.map(str::to_owned).into_iter().zip(0..).collect();
        for (said, found) in [
            ("c.rs", Some(2)),
            ("lib.rs", Some(1)),
            ("src/lib.rs", Some(1)),
            ("a/src/lib.rs", Some(1)),
            ("../lib.rs", Some(1)),
            ("./c.rs", Some(2)),
            ("d.md", Some(3)),
            ("e.rs", None),
            ("", None),
        ] {
            assert_eq!(find_file(&files, "a/src/b/c.rs", said), found, "{said}");
        }
    }
}
