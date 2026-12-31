//! A second open file beside the first.
//!
//! All keys are for the selected file. The other one only waits, with a preview of its own, so one file can
//! be open twice.

use super::*;

/// The least width to have two files next to each other and not one below the other.
const ROOM: u16 = 140;

pub(super) struct Aside {
    pub(super) node: usize,
    pub(super) preview: Preview,
}

impl App {
    /// Keep the open file beside itself, or close what is beside it.
    pub(super) fn toggle_aside(&mut self) {
        if self.aside.take().is_some() {
            self.aside_first = false;
            return;
        }
        let mut preview = self.read_node(self.selected);
        if let (Some((number, above)), Some(text)) = (self.place(), preview.text()) {
            text.go_to(number, Some(above));
        }
        self.aside = Some(Aside {
            node: self.selected,
            preview,
        });
        let text =
            "This file is open twice. A jump opens in the other pane, and ctrl-w goes there.";
        self.message = Some((MUTED, text.to_owned()));
    }

    /// Give the keys to the other file. Says whether there is one.
    pub(super) fn swap(&mut self) -> bool {
        self.load();
        let mine = self.previews.remove(&self.selected);
        let (Some(preview), Some(other)) = (mine, self.aside.take()) else {
            return false;
        };
        let node = self.selected;
        self.reveal(other.node);
        self.previews.insert(other.node, other.preview);
        self.aside = Some(Aside { node, preview });
        self.aside_first = !self.aside_first;
        self.show_notes(self.selected);
        true
    }

    /// Draw the other file, and return what is left for the one with the keys.
    pub(super) fn draw_aside(&mut self, frame: &mut Frame, area: Rect) -> Rect {
        let split = self.split;
        let Some(aside) = &mut self.aside else {
            return area;
        };
        let halves = [Constraint::Fill(1), Constraint::Fill(1)];
        let [first, second] = if area.width >= ROOM {
            Layout::horizontal(halves).areas(area)
        } else {
            Layout::vertical(halves).areas(area)
        };
        let (other, mine) = if self.aside_first {
            (first, second)
        } else {
            (second, first)
        };
        self.aside_area = draw_open(frame, other, &mut aside.preview, false, split);
        mine
    }

    /// What a turn of the wheel or, with 0, a click does there. Says whether it was there.
    pub(super) fn aside_mouse(&mut self, at: Position, by: isize) -> bool {
        if !self.aside_area.contains(at) {
            return false;
        }
        if by == 0 {
            self.swap();
        } else if let Some(text) = self.aside.as_mut().and_then(|aside| aside.preview.text()) {
            text.scroll(by);
        }
        true
    }
}
