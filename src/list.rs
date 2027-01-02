//! A list to choose from: which row is chosen, and which is the first on the screen.

use ratatui::crossterm::event::KeyCode;

#[derive(Default)]
pub struct List {
    pub at: usize,
    pub top: usize,
    height: usize,
}

impl List {
    /// A list with the row `at` chosen.
    pub fn at(at: usize) -> Self {
        Self {
            at,
            ..Self::default()
        }
    }

    /// Keep the chosen row in view, and both inside a list of `len` rows.
    pub fn fit(&mut self, height: u16, len: usize) {
        // Without a row to draw in, the list still scrolls as if it had one.
        self.height = usize::from(height).max(1);
        self.at = self.at.min(len.saturating_sub(1));
        let low = (self.at + 1).saturating_sub(self.height);
        self.top = self.top.clamp(low, self.at);
        self.top = self.top.min(len.saturating_sub(self.height));
    }

    /// How far a key that moves through the list goes, if it is one.
    pub fn by(&self, key: KeyCode) -> Option<isize> {
        let page = self.height as isize;
        match key {
            KeyCode::Char('j') | KeyCode::Down => Some(1),
            KeyCode::Char('k') | KeyCode::Up => Some(-1),
            KeyCode::PageDown | KeyCode::Char(' ') => Some(page),
            KeyCode::PageUp => Some(-page),
            KeyCode::Char('g') | KeyCode::Home => Some(isize::MIN),
            KeyCode::Char('G') | KeyCode::End => Some(isize::MAX),
            _ => None,
        }
    }

    pub fn step(&mut self, by: isize, len: usize) {
        let to = self.at.saturating_add_signed(by);
        self.at = to.min(len.saturating_sub(1));
    }
}
