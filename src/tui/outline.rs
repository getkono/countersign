//! The outline beside a file, in the tree view as well.
//!
//! Going through it scrolls the file along. That is only a look until a name is chosen: leaving
//! the outline without that goes back to where the reader was.

use super::names::Names;
use super::*;
use crate::preview::outlined;

/// How wide the outline is at least and at most. In between it takes a third.
const LEAST: u16 = 16;
const MOST: u16 = 34;
/// What is left of the text beside it, without the frame.
const TEXT: u16 = 40;
/// What a row keeps for what it names, or else the outline has no numbers.
const NAME: u16 = 10;

/// Where the reader was before the outline scrolled the file.
pub(super) struct Before {
    /// A line of the file, and the rows above it.
    place: Option<(usize, usize)>,
    /// A line that has no number of its own, by index in what has this title.
    unnumbered: Option<(String, usize)>,
}

/// How wide the outline is beside a text in `width`, or 0 when it has to go. It stays as long as it
/// `has_keys`.
fn width(width: u16, has_keys: bool) -> u16 {
    let room = width.saturating_sub(TEXT + 2);
    if room >= LEAST {
        (width / 3).clamp(LEAST, MOST).min(room)
    } else if has_keys {
        MOST.min(width / 2)
    } else {
        0
    }
}

impl App {
    /// Give the keys to the outline.
    pub(super) fn open_outline(&mut self) {
        self.load();
        self.find_in_outline();
        if self.outline().is_empty() {
            let text = "This file has no outline.".to_owned();
            self.message = Some((AMBER, text));
        } else {
            self.outlining = true;
        }
    }

    fn outline(&self) -> &[Name] {
        let preview = self.previews.get(&self.selected);
        preview.map_or(&[], |preview| &preview.outline)
    }

    /// Choose the name around the reader, or else the last one above.
    fn find_in_outline(&mut self) {
        let number = self.text().and_then(|text| text.number()).unwrap_or(1);
        let inside = |name: &Name| name.first <= number && number <= name.last;
        let above = |name: &Name| name.line <= number;
        let names = self.outline();
        let at = names.iter().rposition(inside);
        let at = at.or_else(|| names.iter().rposition(above));
        self.outline_list.at = at.unwrap_or(0);
    }

    /// Choose the name this many further down, show it, and give the keys to the outline.
    pub(super) fn move_outline(&mut self, by: isize) {
        let len = self.outline().len();
        if len > 0 {
            self.outlining = true;
            self.outline_list.step(by, len);
            if self.before.is_none() {
                self.before = Some(self.here());
                self.remember();
            }
            self.go_to_outlined(self.outline_list.at);
        }
    }

    fn go_to_outlined(&mut self, index: usize) {
        if let Some(line) = self.outline().get(index).map(|name| name.line) {
            self.go_to(line, None);
        }
    }

    /// Stay where the outline scrolled the file, or go to the chosen name when it did not.
    pub(super) fn accept_outline(&mut self) {
        if self.before.take().is_some() {
            self.outlining = false;
        } else {
            self.choose_outline(self.outline_list.at);
        }
    }

    /// Go to a name.
    pub(super) fn choose_outline(&mut self, index: usize) {
        self.outlining = false;
        // A click below the last name chooses none.
        if index >= self.outline().len() {
            return;
        }
        // The way back was kept when the outline first scrolled the file.
        if self.before.take().is_none() {
            self.remember();
        }
        self.go_to_outlined(index);
    }

    fn here(&mut self) -> Before {
        let place = self.place();
        let title = self.previews.get(&self.selected).map(|p| p.title.clone());
        let (is_split, text) = (self.split, self.text());
        let text = text.filter(|text| !is_split && text.here().is_none());
        Before {
            place,
            unnumbered: title.zip(text.map(|text| text.spot().0)),
        }
    }

    /// Go back to where the reader was when the outline lost the keys and nothing in it was chosen.
    pub(super) fn leave_outline(&mut self) {
        if self.outlining {
            return;
        }
        let Some(before) = self.before.take() else {
            return;
        };
        // That was for a jump, and there is none.
        self.left.pop();
        if let Some((number, above)) = before.place {
            self.go_to(number, Some(above));
        }
        // The rows above such a line are not kept.
        let is_split = self.split;
        let title = self.previews.get(&self.selected).map(|p| p.title.clone());
        if let Some((was, line)) = before.unnumbered.filter(|_| !is_split)
            && title == Some(was)
            && let Some(text) = self.text()
        {
            text.show(line);
        }
    }

    /// The chosen name, when code can use it by that.
    pub(super) fn outlined_name(&mut self) -> Option<Name> {
        let name = self.outline().get(self.outline_list.at).cloned()?;
        if name.can_be_used() {
            return Some(name);
        }
        let text = format!(
            "Code does not use {} by its name.",
            visible_line(&name.name)
        );
        self.message = Some((AMBER, text));
        None
    }

    /// List where the chosen name is used.
    pub(super) fn list_outlined_uses(&mut self) {
        let Some(name) = self.outlined_name() else {
            return;
        };
        self.list_uses_of(name.name, Some(name.line));
    }

    /// Draw the outline of the selected file, if there is one, and return what is left of `area`.
    pub(super) fn draw_outline(&mut self, frame: &mut Frame, area: Rect) -> Rect {
        self.outline_area = Rect::default();
        self.load();
        if !self.outlining {
            self.find_in_outline();
        }
        let names = self.previews.get(&self.selected);
        let names = names.map_or(&[][..], |preview| &preview.outline);
        let width = width(area.width, self.outlining);
        if names.is_empty() || width == 0 {
            return area;
        }
        let [left, right] =
            Layout::horizontal([Constraint::Fill(1), Constraint::Length(width)]).areas(area);
        let color = if self.outlining { ACCENT } else { MUTED };
        let block = pane(" outline ".to_owned(), color);
        let inner = block.inner(right);
        frame.render_widget(block, right);
        self.outline_area = inner;
        self.outline_list.fit(inner.height, names.len());
        // There are none before the names in the code are read.
        let index = match &self.names {
            Names::Read(index) => Some(index),
            _ => None,
        };
        let uses = |name: &Name| index?.uses(&name.name).filter(|_| name.can_be_used());
        let most = names.iter().filter_map(uses).max();
        let digits = most.map_or(0, |most| most.to_string().len() as u16 + 1);
        let digits = if inner.width < NAME + digits {
            0
        } else {
            digits
        };
        let shown = names.iter().enumerate().skip(self.outline_list.top);
        for (place, (index, name)) in inner.rows().zip(shown) {
            let [left, right] =
                Layout::horizontal([Constraint::Fill(1), Constraint::Length(digits)]).areas(place);
            frame.render_widget(cut_to(outlined(name), left.width), left);
            if let Some(uses) = uses(name) {
                let uses = Line::from(uses.to_string().fg(MUTED));
                frame.render_widget(uses.right_aligned(), right);
            }
            if index == self.outline_list.at {
                let style = Style::new().bg(SELECTED).add_modifier(Modifier::BOLD);
                frame.buffer_mut().set_style(place, style);
            }
        }
        left
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_narrows_before_the_text_does_and_goes_last() {
        for (all, expected) in [
            (200, 34),
            (102, 34),
            (90, 30),
            (60, 18),
            (58, 16),
            (57, 0),
            (0, 0),
        ] {
            assert_eq!(width(all, false), expected, "{all}");
            assert!(expected == 0 || all - expected >= TEXT + 2, "{all}");
        }
        assert_eq!([width(57, true), width(20, true)], [28, 10]);
    }
}
