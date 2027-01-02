//! Writing notes on lines, and going through them.

use countersign_core::notes::{self, Note};

use super::*;
use crate::index::Place;

const ABOUT: &str = "\
A note on this line for whoever fixes it. It stays in this clone and is
never signed. `countersign notes` prints all of them.

Leave it empty to delete it.";

/// A note while it is written.
pub(super) struct Draft {
    /// What it replaces.
    old: Option<Note>,
    new: Note,
    /// The file it is in.
    pub(super) about: Option<About>,
}

impl App {
    /// Ask for a note on the line the reader is at, or change the one that is there.
    pub(super) fn write_note(&mut self) {
        let path = self.nodes[self.selected].path.clone();
        let here = self.text().and_then(|text| text.here());
        let Some((line, code)) = here else {
            let text = "Notes go on lines that are there: not on a fold or a line taken out.";
            self.message = Some((AMBER, text.to_owned()));
            return;
        };
        let old = self.text().and_then(|text| text.note_here()).cloned();
        let text = old.as_ref().map_or(String::new(), |old| old.text.clone());
        let new = Note {
            path,
            line,
            code,
            text,
        };
        let about = self.about(&new.path);
        self.mode = Mode::Note(Draft { old, new, about });
    }

    /// What `action` does while a note is written.
    pub(super) fn in_note(&mut self, mut draft: Draft, action: Action) -> Flow {
        match action {
            Action::Close => return Flow::Stay,
            Action::Accept => {
                draft.new.text = draft.new.text.trim().to_owned();
                self.change_notes(|notes| {
                    notes.retain(|note| Some(note) != draft.old.as_ref());
                    if !draft.new.text.is_empty() {
                        notes.push(draft.new);
                    }
                });
                return Flow::Stay;
            }
            Action::Erase => {
                draft.new.text.pop();
            }
            Action::Type(c) => draft.new.text.push(c),
            _ => {}
        }
        self.mode = Mode::Note(draft);
        Flow::Stay
    }

    pub(super) fn draw_note(frame: &mut Frame, draft: &Draft) {
        let title = format!(" Note on line {} ", draft.new.line);
        draw_question(frame, title, PEACH, ABOUT, "Note: ", &draft.new.text);
    }

    /// Change the notes, as a step that can be taken back.
    pub(super) fn change_notes(&mut self, change: impl FnOnce(&mut Vec<Note>)) {
        let (mut gone, mut new) = (Vec::new(), Vec::new());
        let changed = notes::change(&self.repo, |notes| {
            let before = notes.clone();
            change(notes);
            new.clone_from(notes);
            for note in before {
                match new.iter().position(|one| *one == note) {
                    Some(at) => drop(new.remove(at)),
                    None => gone.push(note),
                }
            }
        });
        match changed {
            Ok(notes) => {
                self.take_notes(notes);
                self.noted(gone, new);
            }
            Err(err) => self.message = Some((RED, format!("{err:#}"))),
        }
    }

    /// Show these notes, which are all there are now.
    pub(super) fn take_notes(&mut self, notes: Vec<Note>) {
        self.notes = notes;
        let nodes: Vec<usize> = self.previews.keys().copied().collect();
        nodes.into_iter().for_each(|node| self.show_notes(node));
    }

    /// Put the notes of a file on its lines.
    pub(super) fn show_notes(&mut self, node: usize) {
        let path = &self.nodes[node].path;
        let notes = self.notes.iter().filter(|note| note.path == *path);
        let notes: Vec<Note> = notes.cloned().collect();
        if let Some(text) = self.previews.get_mut(&node).and_then(Preview::text) {
            text.set_notes(notes.clone());
        }
        let aside = self.aside.as_mut().filter(|aside| aside.node == node);
        if let Some(text) = aside.and_then(|aside| aside.preview.text()) {
            text.set_notes(notes);
        }
    }

    /// List all notes.
    pub(super) fn list_notes(&mut self) {
        let placed = match notes::placed(&self.repo, &self.notes) {
            Ok(placed) => placed,
            Err(err) => {
                self.message = Some((RED, format!("{err:#}")));
                return;
            }
        };
        if placed.is_empty() {
            let text = "There are no notes. m writes one on a line of an open file.";
            self.message = Some((MUTED, text.to_owned()));
            return;
        }
        let title = format!(
            " {}: enter to go there, d to delete ",
            count(placed.len(), "note")
        );
        let places = placed.iter().map(|(note, now)| Place {
            path: note.path.clone(),
            line: now.unwrap_or(note.line),
            kind: "",
            within: None,
            text: note.text.clone(),
        });
        let places = places.collect();
        self.pick(title, String::new(), places, 0);
        if let Mode::Pick(pick) = &mut self.mode {
            pick.notes = placed.into_iter().map(|(note, _)| note).collect();
        }
    }
}
