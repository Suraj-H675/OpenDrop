//! Linux CLOCK_BOOTTIME advances during system suspend; CLOCK_MONOTONIC
//! does not. Their offset anchors a one-time owner to one awake epoch,
//! even when a worker resumes before Qt can process foreground events.
use rustix::time::{clock_gettime, ClockId, Timespec};
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

const MAX_SAMPLE_WIDTH_NS: i128 = 1_000_000;

#[derive(Clone, Copy)]
struct Offset {
    low: i128,
    high: i128,
}

impl Offset {
    fn new(before: i128, boot: i128, after: i128) -> Option<Self> {
        if !(0 <= before && before <= boot && before <= after)
            || after - before > MAX_SAMPLE_WIDTH_NS
        {
            return None;
        }
        // Bracket the clock reads rather than assuming they took no time.
        Some(Self {
            low: boot - after,
            high: boot - before,
        })
    }

    fn overlaps(self, other: Self) -> bool {
        self.low <= other.high && other.low <= self.high
    }
}

fn ns(ts: Timespec) -> i128 {
    i128::from(ts.tv_sec) * 1_000_000_000 + i128::from(ts.tv_nsec)
}

fn kernel_sample() -> Option<Offset> {
    let before = ns(clock_gettime(ClockId::Monotonic));
    let boot = ns(clock_gettime(ClockId::Boottime));
    let after = ns(clock_gettime(ClockId::Monotonic));
    Offset::new(before, boot, after)
}

struct Epoch {
    read: Box<dyn Fn() -> Option<Offset> + Send + Sync>,
    start: Offset,
    active: AtomicBool,
}

/// One monotonic, fail-closed observation shared by the original UI and I/O.
/// A copy observes the same epoch; it cannot reset the original grant.
#[derive(Clone)]
pub struct AwakeEpoch(Arc<Epoch>);

impl AwakeEpoch {
    pub fn start() -> io::Result<Self> {
        Self::begin(kernel_sample)
    }

    fn begin(read: impl Fn() -> Option<Offset> + Send + Sync + 'static) -> io::Result<Self> {
        let start = read().ok_or_else(|| io::Error::other("could not establish awake epoch"))?;
        Ok(Self(Arc::new(Epoch {
            read: Box::new(read),
            start,
            active: AtomicBool::new(true),
        })))
    }

    pub fn is_current(&self) -> bool {
        if !self.0.active.load(Ordering::Acquire) {
            return false;
        }
        if !(self.0.read)().is_some_and(|sample| sample.overlaps(self.0.start)) {
            self.0.active.store(false, Ordering::Release);
        }
        self.0.active.load(Ordering::Acquire)
    }
}

#[cfg(test)]
pub(super) fn test_epoch(offset: Arc<std::sync::atomic::AtomicI64>) -> AwakeEpoch {
    AwakeEpoch::begin(move || Offset::new(10, 10 + i128::from(offset.load(Ordering::Acquire)), 11))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicI64;

    #[test]
    fn awake_epoch_latches_sleep_and_uncertain_samples_for_all_copies() {
        let offset = Arc::new(AtomicI64::new(0));
        let a = test_epoch(offset.clone());
        let copy = a.clone();
        assert!(a.is_current());
        offset.store(10_000_000_000, Ordering::Release);
        assert!(!copy.is_current());
        offset.store(0, Ordering::Release);
        assert!(!a.is_current());

        let delay = Arc::new(AtomicI64::new(0));
        let cycle = AwakeEpoch::begin({
            let delay = delay.clone();
            move || Offset::new(10, 10, 11 + i128::from(delay.load(Ordering::Acquire)))
        })
        .unwrap();
        assert!(cycle.is_current());
        delay.store(2_000_000, Ordering::Release);
        assert!(!cycle.is_current());
        delay.store(0, Ordering::Release);
        assert!(!cycle.is_current());
    }
}
