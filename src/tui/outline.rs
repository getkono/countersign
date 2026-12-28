//! The outline beside an open file.

use super::*;

/// How wide the outline is at most, and how wide the screen must be to have it there all the time.
const WIDTH: u16 = 34;
const ROOM: u16 = 100;

impl App {
    /// Give the keys to the outline.
    pub(super) fn open_outline(&mut self) {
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

    /// The keys of the outline while it has them. Says whether `key` was one.
    pub(super) fn outline_key(&mut self, key: KeyCode) -> bool {
        let len = self.outline().len();
        match key {
            KeyCode::Enter | KeyCode::Char('l') | KeyCode::Right => {
                self.choose_outline(self.outline_list.at);
            }
            KeyCode::Esc | KeyCode::Char('o' | 'h' | 'q') | KeyCode::Left => {
                self.outlining = false;
            }
            _ => return self.outline_list.key(key, len),
        }
        true
    }

    fn choose_outline(&mut self, index: usize) {
        self.outlining = false;
        if let Some(line) = self.outline().get(index).map(|name| name.line) {
            self.remember();
            self.go_to(line, None);
        }
    }

    /// What a turn of the wheel or, with 0, a click at `at` does there. Says whether it was there.
    pub(super) fn outline_mouse(&mut self, at: Position, by: isize) -> bool {
        if !self.outline_area.contains(at) {
            return false;
        }
        let len = self.outline().len();
        if by == 0 {
            let row = usize::from(at.y - self.outline_area.y);
            self.choose_outline(self.outline_list.top + row);
        } else {
            self.outlining = true;
            self.outline_list.step(by, len);
        }
        true
    }

    /// Draw the outline of the open file, if there is one, and return what is left of `area`.
    pub(super) fn draw_outline(&mut self, frame: &mut Frame, area: Rect) -> Rect {
        self.outline_area = Rect::default();
        self.load();
        let number = self.text().and_then(|text| text.number());
        let names = self.previews.get(&self.selected);
        let names = names.map_or(&[][..], |preview| &preview.outline);
        if names.is_empty() || (area.width < ROOM && !self.outlining) {
            return area;
        }
        if !self.outlining {
            let number = number.unwrap_or(1);
            let inside = |name: &Name| name.first <= number && number <= name.last;
            let before = |name: &Name| name.line <= number;
            let at = names.iter().rposition(inside);
            let at = at.or_else(|| names.iter().rposition(before));
            self.outline_list.at = at.unwrap_or(0);
        }
        let [left, right] = Layout::horizontal([
            Constraint::Fill(1),
            Constraint::Length(WIDTH.min(area.width / 2)),
        ])
        .areas(area);
        let color = if self.outlining { ACCENT } else { MUTED };
        let block = pane(" outline ".to_owned(), color);
        let inner = block.inner(right);
        frame.render_widget(block, right);
        self.outline_area = inner;
        self.outline_list.fit(inner.height, names.len());
        let shown = names.iter().enumerate().skip(self.outline_list.top);
        for (place, (index, name)) in inner.rows().zip(shown) {
            let row = Line::from(vec![
                Span::raw("  ".repeat(name.depth)),
                format!(" {} ", name.kind).fg(MUTED),
                Span::raw(visible_line(&name.name)),
            ]);
            frame.render_widget(cut_to(row, place.width), place);
            if index == self.outline_list.at {
                let style = Style::new().bg(SELECTED).add_modifier(Modifier::BOLD);
                frame.buffer_mut().set_style(place, style);
            }
        }
        left
    }
}
