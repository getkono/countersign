//! Taking back what was done in the review, and doing it again.
//!
//! Signing is no step, because a signature is a record. Nor is moving around, which changes nothing.

use countersign_core::config::Change;
use countersign_core::kept;
use countersign_core::notes::{self, Note};

use super::*;

/// What will be signed about a file.
#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct Said {
    pub(super) mark: Option<Mark>,
    /// Why its last audit is withdrawn.
    pub(super) withdrawal: Option<String>,
}

/// One thing that was done.
enum Step {
    Said {
        about: Box<About>,
        state: audit::State,
        audited: Option<Pin>,
        before: Said,
        after: Said,
    },
    /// Notes on lines of one file.
    Notes {
        path: String,
        about: Option<About>,
        before: Vec<Note>,
        after: Vec<Note>,
    },
    /// A control file was written.
    Edit(Change),
    /// The records of a retired key that still count were chosen.
    Keep {
        key: String,
        /// Whose it is.
        name: String,
        /// `None` when nobody had chosen.
        before: Option<Vec<String>>,
        after: Vec<String>,
    },
}

/// What a step is about: which kind of thing, and the file. All steps about the same belong together, as each
/// starts from what the one before it left.
type Subject = (u8, String);

/// The kind of a step that was dropped, for the message about it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Did {
    Mark,
    Withdrawal,
    Note,
    Edit,
    Keep,
}

/// The steps that were dropped: of which kind, and about which file.
type Lost = BTreeSet<(Did, String)>;

impl Step {
    fn did(&self) -> Did {
        match self {
            Self::Said { before, after, .. } if before.mark != after.mark => Did::Mark,
            Self::Said { .. } => Did::Withdrawal,
            Self::Notes { .. } => Did::Note,
            Self::Edit(_) => Did::Edit,
            Self::Keep { .. } => Did::Keep,
        }
    }

    fn subject(&self) -> Subject {
        match self {
            Self::Said { about, .. } => (0, about.version.path.clone()),
            Self::Notes { path, .. } => (1, path.clone()),
            Self::Edit(change) => (2, change.file().to_owned()),
            Self::Keep { key, .. } => (3, key.clone()),
        }
    }

    /// What was done, for the status line.
    fn what(&self) -> String {
        match self {
            Self::Said {
                about,
                before,
                after,
                ..
            } => {
                let path = visible_path(&about.version.path);
                match (&after.mark, &after.withdrawal) {
                    (mark, _) if *mark != before.mark => match mark {
                        Some(Mark::Audit) => format!("mark {path} as audited"),
                        Some(Mark::Waive(_)) => format!("mark {path} as waived"),
                        None => format!("unmark {path}"),
                    },
                    (_, Some(_)) => format!("withdraw the last audit of {path}"),
                    (_, None) => format!("do not withdraw the last audit of {path}"),
                }
            }
            Self::Notes {
                path,
                before,
                after,
                ..
            } => {
                let does = match (before.is_empty(), after.is_empty()) {
                    (true, _) => "write",
                    (_, true) => "delete",
                    _ => "change",
                };
                let line = after.first().or(before.first()).map_or(0, |note| note.line);
                format!("{does} the note on {}:{line}", visible_path(path))
            }
            Self::Edit(change) => change.about().trim_end_matches('.').to_owned(),
            Self::Keep { name, .. } => {
                let name = visible_line(name);
                format!("choose which records of {name} still count")
            }
        }
    }
}

/// The steps that can be taken back, and those that can be taken again. The next one is the last.
#[derive(Default)]
pub(super) struct Undo {
    done: Vec<Step>,
    undone: Vec<Step>,
    /// What was dropped when the repository was read last.
    dropped: Lost,
}

impl Undo {
    fn add(&mut self, step: Step) {
        self.done.push(step);
        self.undone.clear();
    }

    pub(super) fn can_undo(&self) -> bool {
        !self.done.is_empty()
    }

    pub(super) fn can_redo(&self) -> bool {
        !self.undone.is_empty()
    }

    /// The files that a mark was given or taken from.
    pub(super) fn marked(&self) -> impl Iterator<Item = &str> {
        let steps = self.done.iter().chain(&self.undone);
        steps.filter_map(|step| match step {
            Step::Said {
                about,
                before,
                after,
                ..
            } if before.mark != after.mark => Some(&*about.version.path),
            _ => None,
        })
    }

    /// Drop all steps about `subjects`, and return which those were.
    fn forget(&mut self, subjects: &BTreeSet<Subject>) -> Lost {
        let mut lost = Lost::new();
        for steps in [&mut self.done, &mut self.undone] {
            steps.retain(|step| {
                let subject = step.subject();
                let stays = !subjects.contains(&subject);
                if !stays {
                    lost.insert((step.did(), subject.1));
                }
                stays
            });
        }
        lost
    }

    /// Say which steps were dropped.
    pub(super) fn said_dropped(&self) -> Option<String> {
        (!self.dropped.is_empty()).then(|| lost_steps(&self.dropped))
    }
}

/// Whether both chose the same records, in whatever order.
fn same(one: Option<&Vec<String>>, other: Option<&Vec<String>>) -> bool {
    let set = |records: Option<&Vec<String>>| {
        records.map(|records| records.iter().cloned().collect::<BTreeSet<_>>())
    };
    set(one) == set(other)
}

/// Which steps were dropped, in a sentence.
fn lost_steps(lost: &Lost) -> String {
    let kinds = [
        (Did::Mark, "marks of"),
        (Did::Withdrawal, "withdrawals of"),
        (Did::Note, "notes on"),
        (Did::Edit, "edits of"),
        (Did::Keep, "the choice of records by"),
    ];
    let parts = kinds.into_iter().filter_map(|(kind, name)| {
        let of_kind = lost.iter().filter(|(did, _)| *did == kind);
        let paths: Vec<String> = of_kind.map(|(_, path)| path.clone()).collect();
        (!paths.is_empty()).then(|| format!("{name} {}", named(&paths)))
    });
    let parts = parts.collect::<Vec<_>>().join("; ");
    format!("These steps cannot be undone or redone any more: {parts}.")
}

impl App {
    fn said(&self, file: usize) -> Said {
        Said {
            mark: self.marks.get(&file).cloned(),
            withdrawal: self.withdrawals.get(&file).cloned(),
        }
    }

    fn put(&mut self, file: usize, said: Said) {
        match said.mark {
            Some(mark) => self.marks.insert(file, mark),
            None => self.marks.remove(&file),
        };
        match said.withdrawal {
            Some(reason) => self.withdrawals.insert(file, reason),
            None => self.withdrawals.remove(&file),
        };
    }

    /// Change what will be signed about a file.
    pub(super) fn say(&mut self, file: usize, change: impl FnOnce(&mut Said)) {
        let before = self.said(file);
        let mut after = before.clone();
        change(&mut after);
        let is = &self.report.files[file];
        if before != after
            && let Some(about) = self.about(&is.entry.path)
        {
            self.undo.add(Step::Said {
                about: Box::new(about),
                state: is.state.clone(),
                audited: is.audited.clone(),
                before,
                after: after.clone(),
            });
        }
        self.put(file, after);
    }

    /// Keep that the notes `before` were replaced by `after`.
    pub(super) fn noted(&mut self, before: Vec<Note>, after: Vec<Note>) {
        if let Some(note) = before.first().or(after.first()) {
            let path = note.path.clone();
            self.undo.add(Step::Notes {
                about: self.about(&path),
                path,
                before,
                after,
            });
        }
    }

    /// Keep that a control file was written.
    pub(super) fn edited(&mut self, change: Change) {
        self.undo.add(Step::Edit(change));
    }

    /// Keep that the records of a retired key were chosen.
    pub(super) fn chose(
        &mut self,
        key: &str,
        name: &str,
        before: Option<Vec<String>>,
        after: Vec<String>,
    ) {
        self.undo.add(Step::Keep {
            key: key.to_owned(),
            name: name.to_owned(),
            before,
            after,
        });
    }

    /// Take over the steps of a review that was read before, but for those about files that changed since.
    pub(super) fn keep_steps(&mut self, mut undo: Undo) {
        let done = undo.done.iter().rev().map(|step| (step, true));
        let undone = undo.undone.iter().rev().map(|step| (step, false));
        let (mut seen, mut lost) = (BTreeSet::new(), BTreeSet::new());
        for (step, is_done) in done.chain(undone) {
            let subject = step.subject();
            // Only the next step starts from what is there now.
            let is_next = seen.insert((subject.clone(), is_done));
            if !self.is_same_file(step) || is_next && !self.is_at(step, is_done) {
                lost.insert(subject);
            }
        }
        undo.dropped = undo.forget(&lost);
        self.undo = undo;
    }

    /// Show this, which was read after `old` signed `count` files, and say so.
    ///
    /// That a mark or a choice is no step once it is signed needs no message. All other steps that were dropped do, also those
    /// that were dropped when everything was read before signing.
    pub fn after_signing(&mut self, old: Self, count: usize) {
        let signed = old.marks.keys().chain(old.withdrawals.keys());
        let signed = signed.map(|file| old.report.files[*file].entry.path.clone());
        let signed: BTreeSet<String> = signed.collect();
        let before = old.undo.dropped.clone();
        self.resume(old);
        let dropped = &mut self.undo.dropped;
        dropped.extend(before);
        dropped.retain(|(did, path)| {
            let is_signed = match did {
                Did::Mark | Did::Withdrawal => signed.contains(path),
                Did::Keep => signed.contains(SIGNERS),
                Did::Note | Did::Edit => false,
            };
            !is_signed
        });
        let files = if count == 1 { "file" } else { "files" };
        let text = format!("Signed {count} {files}. Commit .countersign/ to share it.");
        self.message = Some(match self.undo.said_dropped() {
            Some(steps) => (AMBER, format!("{text} {steps}")),
            None => (GREEN, text),
        });
    }

    /// Whether the file that a step is about has the same content. Edits only look at what they wrote.
    fn is_same_file(&self, step: &Step) -> bool {
        let content = |about: &About| {
            let Exact {
                mode, blob, gone, ..
            } = &about.version;
            (mode.clone(), blob.clone(), *gone, about.edited.clone())
        };
        let (path, was) = match step {
            Step::Said { about, .. } => (&about.version.path, Some(&**about)),
            Step::Notes { path, about, .. } => (path, about.as_ref()),
            Step::Edit(_) | Step::Keep { .. } => return true,
        };
        self.about(path).as_ref().map(content) == was.map(content)
    }

    /// Whether everything is as the step left it or, when it is not `done`, found it.
    fn is_at(&self, step: &Step, done: bool) -> bool {
        match step {
            Step::Said {
                about,
                before,
                after,
                ..
            } => {
                let file = self.file(&about.version.path);
                file.is_some_and(|file| self.said(file) == *if done { after } else { before })
            }
            // Others may write notes too, so that is looked at in the moment of writing.
            Step::Notes { .. } => true,
            Step::Edit(change) => {
                let text = if done {
                    change.new_text()
                } else {
                    change.old()
                };
                let now = std::fs::read_to_string(self.repo.root.join(change.file()));
                now.is_ok_and(|now| now == text)
            }
            Step::Keep {
                key, before, after, ..
            } => {
                let mut retiring = self.report.retiring.iter();
                // The step before it may be the edit that retires the key, so it can be redone after that.
                let fits = !done || retiring.any(|one| one.key == *key);
                let was = if done { Some(after) } else { before.as_ref() };
                fits && kept::chosen(&self.repo, key).is_ok_and(|now| same(now.as_ref(), was))
            }
        }
    }

    /// Take the last step back or, with `again`, take the one that was taken back last once more.
    pub(super) fn undo(&mut self, again: bool) -> Flow {
        let (steps, name) = if again {
            (&mut self.undo.undone, "redo")
        } else {
            (&mut self.undo.done, "undo")
        };
        let Some(step) = steps.pop() else {
            self.message = Some((AMBER, format!("There is nothing to {name}.")));
            return Flow::Stay;
        };
        let did = self.take(&step, again);
        // It goes to the other list, unless nothing was done.
        let steps = if again == did.is_ok() {
            &mut self.undo.done
        } else {
            &mut self.undo.undone
        };
        let (subject, what) = (step.subject(), step.what());
        steps.push(step);
        match did {
            Ok(true) => {
                let did = if again { "Redid" } else { "Undid" };
                self.message = Some((GREEN, format!("{did}: {what}.")));
                if matches!(subject.0, 2 | 3) {
                    return Flow::Undone;
                }
            }
            Ok(false) => {
                let lost = self.undo.forget(&BTreeSet::from([subject]));
                let text = format!("Nothing was changed. {}", lost_steps(&lost));
                self.message = Some((AMBER, text));
            }
            Err(err) => self.message = Some((RED, format!("{err:#}"))),
        }
        Flow::Stay
    }

    /// Put what a step is about as it was before it or, with `again`, after it. Says whether that still fits.
    fn take(&mut self, step: &Step, again: bool) -> Result<bool> {
        if !self.is_at(step, !again) {
            return Ok(false);
        }
        match step {
            Step::Said {
                about,
                before,
                after,
                ..
            } => {
                let to = if again { after } else { before };
                let file = self.file(&about.version.path);
                let Some(file) = file.filter(|_| self.may_say(step, to)) else {
                    return Ok(false);
                };
                self.put(file, to.clone());
            }
            Step::Notes { before, after, .. } => {
                let (from, to) = if again {
                    (before, after)
                } else {
                    (after, before)
                };
                let mut fits = false;
                let notes = notes::change(&self.repo, |notes| {
                    let mut left = notes.clone();
                    for note in from {
                        let Some(at) = left.iter().position(|one| one == note) else {
                            return;
                        };
                        left.remove(at);
                    }
                    left.extend_from_slice(to);
                    (*notes, fits) = (left, true);
                })?;
                self.take_notes(notes);
                return Ok(fits);
            }
            Step::Keep {
                key, before, after, ..
            } => {
                let mut retiring = self.report.retiring.iter();
                if !retiring.any(|one| one.key == *key) {
                    return Ok(false);
                }
                let to = if again { Some(after) } else { before.as_ref() };
                kept::choose(&self.repo, key, to.map(Vec::as_slice))?;
            }
            Step::Edit(change) if again => change.write(&self.repo)?,
            Step::Edit(change) => change.take_back(&self.repo)?,
        }
        Ok(true)
    }

    /// Whether `said` can be signed about the file of `step`, as it could when the step was taken.
    fn may_say(&self, step: &Step, said: &Said) -> bool {
        let Step::Said {
            about,
            state,
            audited,
            ..
        } = step
        else {
            return false;
        };
        let path = &about.version.path;
        let Some(file) = self.file(path).map(|file| &self.report.files[file]) else {
            return false;
        };
        let may = |kind| self.refusal(kind, file).is_none();
        let may_mark = said.mark.as_ref().is_none_or(|mark| {
            let kind = match mark {
                Mark::Audit => Kind::Audit,
                Mark::Waive(_) => Kind::Waive,
            };
            may(kind) && file.state == *state && self.about(path).as_ref() == Some(&**about)
        });
        let may_withdraw = || may(Kind::Withdraw) && file.audited == *audited;
        may_mark && (said.withdrawal.is_none() || may_withdraw())
    }
}
