//! Noticing that a repository changed, and reading it again on a thread of its own.
//!
//! It looks every so often instead of asking the system for events. Those miss network folders, run out on
//! large trees and need a full look anyway whenever some were dropped.

use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::Result;

use crate::git::{Repo, sha256};
use crate::kept;

/// The least time between two looks.
pub const PAUSE: Duration = Duration::from_secs(1);

/// An older lock was left by a git that crashed.
const LOCKED: Duration = Duration::from_secs(60);

/// What was read last and nobody took yet, with how often the owner had read by then.
type Slot<T> = Arc<Mutex<Option<(u64, T)>>>;

/// A thread that looks for changes. It ends when this is dropped.
pub struct Watch<T> {
    found: Slot<T>,
    /// How often the owner has read everything on its own.
    reads: Arc<AtomicU64>,
    thread: JoinHandle<()>,
    _stop: Sender<()>,
}

impl<T: Send + 'static> Watch<T> {
    /// Call `read` whenever `look` says something else than at the last `read`, and says so twice in a row.
    /// `look` gives `None` while something is being written.
    pub fn start(
        pause: Duration,
        mut look: impl FnMut() -> Option<String> + Send + 'static,
        mut read: impl FnMut() -> T + Send + 'static,
    ) -> Result<Self> {
        let found: Slot<T> = Arc::default();
        let reads = Arc::new(AtomicU64::new(0));
        let (stop, stopped) = channel();
        let (slot, count) = (found.clone(), reads.clone());
        let thread = std::thread::Builder::new().name("watch".to_owned());
        let thread = thread.spawn(move || {
            let (mut last, mut done) = (None, None);
            loop {
                let start = Instant::now();
                // Both are taken before `read`. What changes during it makes the next look differ.
                let at = count.load(Ordering::SeqCst);
                let seen = look().map(|seen| (at, seen));
                // Never keep the computer busy, however long one look takes.
                let pause = pause.max(start.elapsed() * 10);
                if seen.is_some() && seen == last && seen != done {
                    let new = read();
                    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some((at, new));
                    done.clone_from(&seen);
                }
                last = seen;
                match stopped.recv_timeout(pause) {
                    Err(RecvTimeoutError::Timeout) => {}
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        })?;
        Ok(Self {
            found,
            reads,
            thread,
            _stop: stop,
        })
    }

    /// The last thing that was read, unless it was taken before or is older than what the owner has.
    pub fn take(&self) -> Option<T> {
        let mut found = self.found.lock().unwrap_or_else(PoisonError::into_inner);
        let (at, new) = found.take()?;
        (at == self.reads.load(Ordering::SeqCst)).then_some(new)
    }

    /// The owner has read everything on its own. What the thread read before is out of date, and it reads once
    /// more, since something may have changed while the owner did.
    pub fn was_read(&self) {
        self.reads.fetch_add(1, Ordering::SeqCst);
    }

    /// Whether the thread ended by itself, which only a bug can cause.
    pub fn has_ended(&self) -> bool {
        self.thread.is_finished()
    }
}

/// Something that differs whenever a review of `rev` could. `None` while git is writing.
pub fn look(repo: &Repo, rev: &str) -> Option<String> {
    let seen = match is_locked(repo) {
        Ok(true) => return None,
        Ok(false) => fingerprint(repo, rev),
        Err(err) => Err(err),
    };
    // An error is something to see as well. Reading the repository says more about it.
    Some(seen.unwrap_or_else(|err| format!("{err:#}")))
}

fn is_locked(repo: &Repo) -> Result<bool> {
    let folder = PathBuf::from(repo.line(&["rev-parse", "--absolute-git-dir"])?);
    let lock = std::fs::symlink_metadata(folder.join("index.lock"));
    let Ok(since) = lock.and_then(|lock| lock.modified()) else {
        return Ok(false);
    };
    Ok(since.elapsed().is_ok_and(|age| age < LOCKED))
}

fn fingerprint(repo: &Repo, rev: &str) -> Result<String> {
    let mut seen = repo.commit(rev)?;
    if let Some(base) = repo.base() {
        let commit = repo.commit(&base).unwrap_or_default();
        write!(seen, "\n{base} {commit}")?;
    }
    let status = repo.status()?;
    write!(seen, "\n{}", sha256(&status))?;
    // The status is the same for every edit of a file, so look at the files too.
    for path in crate::git::uncommitted(&status) {
        describe(&mut seen, &repo.root.join(path))?;
    }
    describe(&mut seen, &kept::file(repo)?)?;
    let mut folders = vec![repo.root.join(".countersign")];
    while let Some(folder) = folders.pop() {
        let Ok(files) = std::fs::read_dir(folder) else {
            continue;
        };
        let mut files: Vec<PathBuf> = files.flatten().map(|file| file.path()).collect();
        files.sort();
        for file in files {
            describe(&mut seen, &file)?;
            if file.is_dir() && !file.is_symlink() {
                folders.push(file);
            }
        }
    }
    Ok(seen)
}

/// What changes whenever a file is written or replaced.
fn describe(seen: &mut String, file: &Path) -> std::fmt::Result {
    write!(seen, "\n{} ", file.display())?;
    let Ok(found) = std::fs::symlink_metadata(file) else {
        return write!(seen, "gone");
    };
    write!(seen, "{} {:?}", found.len(), found.modified().ok())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (inode, mode) = (found.ino(), found.mode());
        let changed = (found.ctime(), found.ctime_nsec());
        write!(seen, " {inode} {mode} {changed:?}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

    use super::*;

    /// A watch whose looks and reads happen when the test says so.
    struct Script {
        watch: Watch<String>,
        looks: SyncSender<Option<&'static str>>,
        /// Gets a word when a read starts, and gives what it finds.
        reading: Receiver<()>,
        finds: SyncSender<&'static str>,
    }

    fn script() -> Script {
        let (looks, look) = sync_channel::<Option<&str>>(0);
        let (starts, reading) = sync_channel(0);
        let (finds, find) = sync_channel::<&str>(0);
        let look = move || look.recv().ok().flatten().map(str::to_owned);
        let read = move || {
            let _ = starts.send(());
            find.recv().unwrap_or_default().to_owned()
        };
        Script {
            watch: Watch::start(Duration::ZERO, look, read).unwrap(),
            looks,
            reading,
            finds,
        }
    }

    impl Script {
        /// Every look is taken once the one before is done with, a read included.
        fn sees(&self, looks: &[Option<&'static str>]) {
            looks
                .iter()
                .for_each(|look| self.looks.send(*look).unwrap());
        }

        fn reads(&self, found: &'static str) {
            self.reading.recv().unwrap();
            self.finds.send(found).unwrap();
        }

        /// Whatever the last look led to has happened after this.
        fn settle(&self) {
            self.sees(&[None]);
            assert!(self.reading.try_recv().is_err(), "nothing was to be read");
        }
    }

    #[test]
    fn it_reads_once_things_are_still() {
        let script = script();
        script.sees(&[Some("a"), Some("b"), None, Some("b"), Some("c")]);
        script.settle();
        assert_eq!(script.watch.take(), None);
        script.sees(&[Some("c"), Some("c")]);
        script.reads("C");
        script.sees(&[Some("c"), Some("c"), None, Some("c"), Some("c")]);
        script.settle();
        assert_eq!(script.watch.take().as_deref(), Some("C"));
        assert_eq!(script.watch.take(), None);
    }

    #[test]
    fn what_changes_during_a_read_is_read_again() {
        let script = script();
        script.sees(&[Some("a"), Some("a")]);
        script.reads("half of b");
        script.sees(&[Some("b"), Some("b")]);
        script.reads("B");
        script.settle();
        // Only the last one is kept while nobody takes them.
        assert_eq!(script.watch.take().as_deref(), Some("B"));
    }

    #[test]
    fn what_the_owner_read_is_never_replaced_by_something_older() {
        let script = script();
        script.sees(&[Some("a"), Some("a")]);
        script.reading.recv().unwrap();
        script.watch.was_read();
        script.finds.send("older").unwrap();
        script.settle();
        assert_eq!(script.watch.take(), None);
        // The owner may have missed something too, so it is read again although nothing looks new.
        script.sees(&[Some("a"), Some("a")]);
        script.reads("A");
        script.settle();
        assert_eq!(script.watch.take().as_deref(), Some("A"));
    }

    #[test]
    fn it_ends_with_its_owner() {
        let (ended, end) = channel::<()>();
        let look = move || {
            let _keep = &ended;
            None
        };
        let watch = Watch::start(Duration::from_secs(3600), look, || ()).unwrap();
        assert!(!watch.has_ended());
        drop(watch);
        // The thread has dropped `look`, so it is over.
        let wait = Duration::from_secs(20);
        assert_eq!(end.recv_timeout(wait), Err(RecvTimeoutError::Disconnected));
    }
}
