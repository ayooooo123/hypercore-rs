//! Port of `hypercore/lib/wants.js`: which block ranges we asked a peer to
//! describe (`want`/`unwant`), and which ranges a peer asked us to describe.
//! Defaults to the compat batch size (2^21 blocks) unless `enable_small_wants(true)`
//! is set, which switches outbound wants to `SMALL_WANT_BATCH` (4096 blocks) and
//! unrounded `any: true` ranges.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::atomic::{AtomicBool, Ordering};

use compact_encoding::hypercore::Want;

pub const WANT_BATCH: u64 = 65536 * 4 * 8;
pub const SMALL_WANT_BATCH: u64 = 128 * 4 * 8;
const MAX_REMOTE_BATCHES: usize = 4;
const MAX_RANGE: u64 = 8 * 256 * 1024;
const MIN_RANGE: u64 = 32;
const MAX: usize = 512;
const MAX_ANY: usize = 16;

static SMALL_WANTS: AtomicBool = AtomicBool::new(false);

/// Enables or disables outbound `SMALL_WANTS` (`4096`-block batches and unrounded `any: true` ranges).
/// Defaults to `false` (compat `WANT_BATCH = 2_097_152`, `any: false`).
pub fn enable_small_wants(enabled: bool) {
    SMALL_WANTS.store(enabled, Ordering::Release);
}

/// Returns whether outbound `SMALL_WANTS` is currently enabled.
pub fn small_wants_enabled() -> bool {
    SMALL_WANTS.load(Ordering::Acquire)
}

#[inline]
pub(crate) fn current_want_batch() -> u64 {
    if small_wants_enabled() {
        SMALL_WANT_BATCH
    } else {
        WANT_BATCH
    }
}

struct AnyWant<H> {
    start: u64,
    length: u64,
    any: bool,
    handles: HashSet<H>,
}

/// Messages to send after a local want change.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WantUpdate {
    pub want: Option<Want>,
    pub unwant: Option<Want>,
}

pub struct LocalWants<H> {
    small_wants: bool,
    destroyed: bool,
    wants: HashMap<u64, HashSet<H>>,
    free: Vec<u64>,
    any: Vec<AnyWant<H>>,
}

impl<H: Eq + Hash + Copy> Default for LocalWants<H> {
    fn default() -> Self {
        Self::with_small_wants(small_wants_enabled())
    }
}

impl<H: Eq + Hash + Copy> LocalWants<H> {
    pub(crate) fn with_small_wants(small_wants: bool) -> Self {
        Self {
            small_wants,
            destroyed: false,
            wants: HashMap::new(),
            free: vec![],
            any: vec![],
        }
    }

    #[inline]
    fn batch_size(&self) -> u64 {
        if self.small_wants {
            SMALL_WANT_BATCH
        } else {
            WANT_BATCH
        }
    }

    pub fn add(&mut self, index: u64, handle: H) -> Option<WantUpdate> {
        self.add_batch(index / self.batch_size(), handle)
    }

    pub fn add_any_range(&mut self, start: u64, length: u64, handle: H) -> Option<Want> {
        if self.destroyed {
            return None;
        }
        let (start, length, any) = if self.small_wants {
            (start, length, true)
        } else {
            let r = start & (WANT_BATCH - 1);
            let start = start - r;
            let mut length = length + r;
            let r = length & (WANT_BATCH - 1);
            if r != 0 {
                length = length - r + WANT_BATCH;
            }
            (start, length, false)
        };
        if let Some(w) = self
            .any
            .iter_mut()
            .find(|w| w.start == start && w.length == length && w.any == any)
        {
            w.handles.insert(handle);
            return None;
        }
        self.any.push(AnyWant {
            start,
            length,
            any,
            handles: HashSet::from([handle]),
        });
        Some(Want { start, length, any })
    }

    pub fn remove_any_range(&mut self, start: u64, length: u64, handle: H) -> Option<Want> {
        let i = self
            .any
            .iter()
            .position(|w| w.start == start && w.length == length)?;
        self.any[i].handles.remove(&handle);
        if !self.any[i].handles.is_empty() {
            return None;
        }
        let removed = self.any.swap_remove(i);
        Some(Want {
            start: removed.start,
            length: removed.length,
            any: removed.any,
        })
    }

    /// Any-range wants held by `handle`, as `(start, length)`.
    pub fn any_ranges_of(&self, handle: H) -> Vec<(u64, u64)> {
        self.any
            .iter()
            .filter(|w| w.handles.contains(&handle))
            .map(|w| (w.start, w.length))
            .collect()
    }

    fn add_batch(&mut self, batch: u64, handle: H) -> Option<WantUpdate> {
        if self.destroyed {
            return None;
        }
        if let Some(w) = self.wants.get_mut(&batch) {
            w.insert(handle);
            return None;
        }
        if let Some(i) = self.free.iter().position(|&f| f == batch) {
            self.free.swap_remove(i);
            self.wants.insert(batch, HashSet::from([handle]));
            return None;
        }
        let batch_size = self.batch_size();
        let mut unwant = None;
        if self.wants.len() + self.free.len() == MAX {
            let f = self.free.pop()?;
            unwant = Some(Want {
                start: f * batch_size,
                length: batch_size,
                any: false,
            });
        }
        self.wants.insert(batch, HashSet::from([handle]));
        Some(WantUpdate {
            want: Some(Want {
                start: batch * batch_size,
                length: batch_size,
                any: false,
            }),
            unwant,
        })
    }

    /// Drops `handle` from every batch want. True if the peer has room for
    /// more wants again (JS `removeBatch` signalling).
    pub fn remove_handle(&mut self, handle: H) -> bool {
        if self.destroyed {
            return false;
        }
        let mut freed = false;
        let batches: Vec<u64> = self
            .wants
            .iter()
            .filter(|(_, h)| h.contains(&handle))
            .map(|(b, _)| *b)
            .collect();
        for b in batches {
            let w = self.wants.get_mut(&b).expect("present");
            w.remove(&handle);
            if w.is_empty() {
                self.wants.remove(&b);
                self.free.push(b);
                freed |= self.free.len() == 1 && self.wants.len() == MAX - 1;
            }
        }
        freed
    }

    pub fn destroy(&mut self) {
        self.destroyed = true;
        self.wants.clear();
    }
}

struct RemoteBatch {
    length: u64,
    ranges: HashSet<u64>,
}

#[derive(Default)]
pub struct RemoteWants {
    any: Option<Vec<Want>>,
    all: bool,
    size: usize,
    batches: Vec<RemoteBatch>,
}

fn valid_batch_range(r: &Want) -> bool {
    (MIN_RANGE..=MAX_RANGE).contains(&r.length)
        && r.length.is_power_of_two()
        && r.start & (r.length - 1) == 0
}

impl RemoteWants {
    fn has_any(&self, start: u64, length: u64) -> bool {
        // `any` ranges come from the wire unrounded: their ends may pass u64::MAX.
        let e = start.saturating_add(length);
        for a in self.any.iter().flatten() {
            let end = a.start.saturating_add(a.length);
            if a.start <= start && start < end {
                return true;
            }
            if a.start < e && e <= end {
                return true;
            }
        }
        self.all
    }

    pub fn has_range(&self, start: u64, length: u64) -> bool {
        if self.any.is_some() && self.has_any(start, length) {
            return true;
        }
        if length == 1 {
            return self.has(start);
        }
        let Some(smallest) = self.batches.iter().map(|b| b.length).min() else {
            return self.all;
        };
        let r = start & (smallest - 1);
        let end = start + length;
        let mut max = 3;
        let mut i = start - r;
        while i < end {
            if max == 0 {
                return true;
            }
            max -= 1;
            if self.has(i) {
                return true;
            }
            i += smallest;
        }
        self.all
    }

    pub fn has(&self, index: u64) -> bool {
        self.batches
            .iter()
            .any(|b| b.ranges.contains(&(index / b.length)))
            || self.all
    }

    /// False if the range is too large to accept (JS ignores it then).
    pub fn add(&mut self, range: Want) -> bool {
        if range.any {
            let any = self.any.get_or_insert_with(Vec::new);
            if any.len() < MAX_ANY {
                any.push(range);
            } else {
                self.all = true;
            }
            return true;
        }
        if range.length > MAX_RANGE {
            return false;
        }
        if !valid_batch_range(&range) || self.size >= MAX {
            self.all = true;
            return true;
        }
        if let Some(b) = self.batches.iter_mut().find(|b| b.length == range.length) {
            b.ranges.insert(range.start / range.length);
            self.size += 1;
            return true;
        }
        if self.batches.len() >= MAX_REMOTE_BATCHES {
            self.all = true;
            return true;
        }
        self.batches.push(RemoteBatch {
            length: range.length,
            ranges: HashSet::from([range.start / range.length]),
        });
        self.size += 1;
        true
    }

    pub fn remove(&mut self, range: Want) -> bool {
        if range.any {
            let Some(any) = self.any.as_mut() else {
                return false;
            };
            let Some(i) = any
                .iter()
                .position(|a| a.start == range.start && a.length == range.length)
            else {
                return false;
            };
            any.swap_remove(i);
            return true;
        }
        if !valid_batch_range(&range) {
            return false;
        }
        let Some(i) = self.batches.iter().position(|b| b.length == range.length) else {
            return false;
        };
        if self.batches[i].ranges.remove(&(range.start / range.length)) {
            self.size -= 1;
        }
        if self.batches[i].ranges.is_empty() {
            self.batches.swap_remove(i);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    static SMALL_WANTS_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct SmallWantsResetGuard;
    impl Drop for SmallWantsResetGuard {
        fn drop(&mut self) {
            enable_small_wants(false);
        }
    }

    #[test]
    fn local_batches_dedupe_and_free() {
        let _guard = SMALL_WANTS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut w = LocalWants::<u32>::default();
        let u = w.add(5, 1).unwrap();
        assert_eq!(
            u.want,
            Some(Want {
                start: 0,
                length: WANT_BATCH,
                any: false
            })
        );
        assert!(w.add(10, 2).is_none(), "same batch, second handle");
        w.remove_handle(1);
        w.remove_handle(2);
        assert!(w.add(WANT_BATCH + 1, 3).is_some());
        assert!(
            w.add(7, 4).is_none(),
            "freed batch is reused without a new want"
        );
    }

    #[test]
    fn any_ranges_round_to_batches() {
        let _guard = SMALL_WANTS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut w = LocalWants::<u32>::default();
        let want = w.add_any_range(10, 5, 1).unwrap();
        assert_eq!((want.start, want.length, want.any), (0, WANT_BATCH, false));
        assert!(w.add_any_range(0, 100, 2).is_none());
        assert!(w.remove_any_range(0, WANT_BATCH, 1).is_none());
        let unwant = w.remove_any_range(0, WANT_BATCH, 2).unwrap();
        assert_eq!(
            (unwant.start, unwant.length, unwant.any),
            (0, WANT_BATCH, false)
        );
    }

    #[test]
    fn small_wants_uses_4096_batch_and_unrounded_any_ranges() {
        assert_eq!(SMALL_WANT_BATCH, 4096);
        assert_eq!(WANT_BATCH, 2_097_152);

        let mut w = LocalWants::<u32>::with_small_wants(true);
        let u0 = w.add(5, 1).unwrap();
        assert_eq!(
            u0.want,
            Some(Want {
                start: 0,
                length: SMALL_WANT_BATCH,
                any: false,
            })
        );
        assert!(w.add(4095, 2).is_none(), "same 4096 batch");
        let u1 = w.add(4096, 3).unwrap();
        assert_eq!(
            u1.want,
            Some(Want {
                start: 4096,
                length: SMALL_WANT_BATCH,
                any: false,
            })
        );

        let any_want = w.add_any_range(10, 5, 1).unwrap();
        assert_eq!(
            any_want,
            Want {
                start: 10,
                length: 5,
                any: true,
            }
        );
        assert!(
            w.add_any_range(10, 5, 2).is_none(),
            "duplicate unrounded any range dedupes"
        );
        assert!(w.remove_any_range(10, 5, 1).is_none());
        let any_unwant = w.remove_any_range(10, 5, 2).unwrap();
        assert_eq!(
            any_unwant,
            Want {
                start: 10,
                length: 5,
                any: true,
            }
        );
    }

    #[test]
    fn enable_small_wants_toggle_switches_default_local_wants() {
        let _guard = SMALL_WANTS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _reset = SmallWantsResetGuard;

        assert!(!small_wants_enabled());
        let mut compat = LocalWants::<u32>::default();
        assert_eq!(compat.add(0, 1).unwrap().want.unwrap().length, 2_097_152);
        assert!(!compat.add_any_range(10, 5, 1).unwrap().any);

        enable_small_wants(true);
        assert!(small_wants_enabled());
        let mut small = LocalWants::<u32>::default();
        assert_eq!(small.add(0, 1).unwrap().want.unwrap().length, 4096);
        let small_any = small.add_any_range(10, 5, 1).unwrap();
        assert_eq!(
            (small_any.start, small_any.length, small_any.any),
            (10, 5, true)
        );

        enable_small_wants(false);
        assert!(!small_wants_enabled());
    }

    #[test]
    fn remote_ranges() {
        let mut r = RemoteWants::default();
        assert!(!r.has(3));
        assert!(r.add(Want {
            start: 64,
            length: 32,
            any: false
        }));
        assert!(r.has(70) && !r.has(10));
        assert!(r.has_range(0, 100));
        assert!(!r.add(Want {
            start: 0,
            length: MAX_RANGE * 2,
            any: false
        }));
        assert!(
            r.add(Want {
                start: 3,
                length: 33,
                any: false
            }),
            "invalid ranges flip to all"
        );
        assert!(r.has(1_000_000));
    }

    #[test]
    fn remote_any_range_at_u64_max_does_not_overflow() {
        let mut r = RemoteWants::default();
        assert!(r.add(Want {
            start: u64::MAX,
            length: 2,
            any: true
        }));
        assert!(!r.has_range(5, 10));
    }
}
