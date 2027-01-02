//! The same work on many things, on a few threads, with results as if done one after another.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use anyhow::Result;

/// However many cores there are, so that other programs keep some.
const MOST_THREADS: usize = 4;

/// What `work` makes of each of `items`, in their order, or the error of the first item that has one.
///
/// Each thread gets its own `state` to work with.
pub fn map<T: Sync, S, R: Send>(
    items: &[T],
    state: impl Fn() -> S + Sync,
    work: impl Fn(&mut S, &T) -> Result<R> + Sync,
) -> Result<Vec<R>> {
    let threads = thread::available_parallelism().map_or(1, |n| n.get().min(MOST_THREADS));
    let next = AtomicUsize::new(0);
    let run = || {
        let mut state = state();
        let mut done = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                return done;
            };
            let result = work(&mut state, item);
            if result.is_err() {
                // Start nothing more. Every earlier item is already taken, so the first error is found.
                next.store(items.len(), Ordering::Relaxed);
            }
            done.push((index, result));
        }
    };
    let mut done: Vec<(usize, Result<R>)> = thread::scope(|scope| {
        let threads: Vec<_> = (0..threads.min(items.len()))
            .map(|_| scope.spawn(run))
            .collect();
        let join = |thread: thread::ScopedJoinHandle<'_, _>| match thread.join() {
            Ok(done) => done,
            Err(panic) => std::panic::resume_unwind(panic),
        };
        threads.into_iter().flat_map(join).collect()
    });
    done.sort_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, result)| result).collect()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anyhow::bail;

    use super::*;

    /// Later items finish first, when there is more than one thread.
    fn slower_first(item: usize) {
        thread::sleep(Duration::from_millis(
            20_u64.saturating_sub(item as u64 * 5),
        ));
    }

    #[test]
    fn results_keep_the_order_of_the_items() {
        let items: Vec<usize> = (0..50).collect();
        let found = map(
            &items,
            || (),
            |(), item| {
                slower_first(*item);
                Ok(*item)
            },
        );
        assert_eq!(found.unwrap(), items);
        assert_eq!(map(&[], || (), |(), item: &usize| Ok(*item)).unwrap(), []);
    }

    #[test]
    fn the_first_error_wins_and_ends_the_work() {
        let items: Vec<usize> = (0..1000).collect();
        let started = AtomicUsize::new(0);
        let found = map(
            &items,
            || (),
            |(), item| -> Result<()> {
                started.fetch_add(1, Ordering::Relaxed);
                slower_first(*item);
                bail!("item {item}")
            },
        );
        assert_eq!(found.unwrap_err().to_string(), "item 0");
        assert!(started.into_inner() <= MOST_THREADS);
    }
}
