//! Choosing which version the selected file is compared with.

use countersign_core::audit::versions;

use super::*;

/// The versions of a file while one is chosen, the last one first.
pub(super) struct Versions {
    path: String,
    found: Vec<Version>,
    pub(super) about: Option<About>,
    list: List,
    area: Rect,
}

impl Versions {
    pub(super) fn on_key(&self, key: KeyCode) -> Option<Action> {
        match key {
            KeyCode::Esc | KeyCode::Char('h' | 'q' | 'b') | KeyCode::Left => Some(Action::Close),
            KeyCode::Enter | KeyCode::Char('l') | KeyCode::Right => Some(Action::Accept),
            key => self.list.by(key).map(Action::Move),
        }
    }

    /// The row drawn at a place on the screen.
    pub(super) fn row_at(&self, at: Position) -> Option<usize> {
        let row = self.area.contains(at).then(|| at.y - self.area.y)?;
        let row = self.list.top + usize::from(row);
        (row <= self.found.len()).then_some(row)
    }
}

impl App {
    /// List what was ever signed about the selected file.
    pub(super) fn choose_version(&mut self) {
        let path = match self.current() {
            Some((_, file)) if !file.gone => file.entry.path.clone(),
            _ => {
                let text = "Select a file that is there, to compare it with another version.";
                self.message = Some((AMBER, text.to_owned()));
                return;
            }
        };
        let mut found = match versions(&self.repo, &path) {
            Ok(found) => found,
            Err(err) => {
                self.message = Some((RED, format!("{err:#}")));
                return;
            }
        };
        found.retain(|version| version.pin.is_some());
        found.reverse();
        if found.is_empty() {
            let text = "Nobody signed anything about this file, so there is no other version.";
            self.message = Some((AMBER, text.to_owned()));
            return;
        }
        let now = self.against.get(&self.selected);
        let at = now.and_then(|now| found.iter().position(|version| version.id == now.id));
        self.mode = Mode::Versions(Versions {
            about: self.about(&path),
            path,
            found,
            // The first row is what it is compared with otherwise.
            list: List::at(at.map_or(0, |at| at + 1)),
            area: Rect::default(),
        });
    }

    /// What `action` does while a version is chosen.
    pub(super) fn in_versions(&mut self, mut open: Versions, action: Action) -> Flow {
        match action {
            Action::Close => {}
            Action::Accept => self.compare_with(open),
            Action::Choose(row) if row <= open.found.len() => {
                open.list.at = row;
                self.compare_with(open);
            }
            _ => {
                if let Action::Move(by) = action {
                    open.list.step(by, open.found.len() + 1);
                }
                self.mode = Mode::Versions(open);
            }
        }
        Flow::Stay
    }

    fn compare_with(&mut self, mut open: Versions) {
        let place = self.place();
        match open.list.at.checked_sub(1) {
            Some(at) => {
                self.against
                    .insert(self.selected, open.found.swap_remove(at));
                // That is a comparison, so the whole file would show nothing of it.
                self.whole.remove(&self.selected);
            }
            None => {
                self.against.remove(&self.selected);
            }
        }
        self.previews.remove(&self.selected);
        if let Some((number, above)) = place {
            self.go_to(number, Some(above));
        }
    }

    pub(super) fn draw_versions(&mut self, frame: &mut Frame) {
        let Mode::Versions(open) = &mut self.mode else {
            return;
        };
        let screen = frame.area();
        let rows = open.found.len() + 3;
        let height = rows.min(usize::from(screen.height.saturating_sub(2))) as u16;
        let width = screen.width.saturating_sub(4).min(100);
        let area = screen.centered(Constraint::Length(width), Constraint::Length(height));
        frame.render_widget(Clear, area);
        let title = format!(" compare {} with ", visible_path(&open.path));
        let block = pane(String::new(), ACCENT).title(cut_to(title.into(), width - width.min(2)));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        open.area = inner;
        open.list.fit(inner.height, open.found.len() + 1);
        let usual = Line::from(" the last audit that counts");
        let found = open.found.iter().map(|version| {
            let color = if version.counts { Color::Reset } else { MUTED };
            Line::from(format!(" {}", version.label()).fg(color))
        });
        let shown = std::iter::once(usual).chain(found).enumerate();
        for (place, (index, line)) in inner.rows().zip(shown.skip(open.list.top)) {
            frame.render_widget(cut_to(line, place.width), place);
            if index == open.list.at {
                let style = Style::new().bg(SELECTED).add_modifier(Modifier::BOLD);
                frame.buffer_mut().set_style(place, style);
            }
        }
    }
}
