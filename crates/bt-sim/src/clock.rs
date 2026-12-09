//! Virtual and system monotonic clock contracts (`Clock`, `SimClock`, `SystemClock`).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

/// Object-safe boxed future alias used across async workspace trait contracts.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Monotonic millisecond/microsecond clock contract for sans-I/O engines and `bt-sim`.
pub trait Clock: Send + Sync {
    /// Current monotonic timestamp in milliseconds.
    fn now_ms(&self) -> u64;

    /// Current monotonic timestamp in microseconds.
    fn now_us(&self) -> u64 {
        self.now_ms().saturating_mul(1_000)
    }

    /// Sleep for at least `duration_ms` milliseconds.
    fn sleep_ms(&self, duration_ms: u64) -> BoxFuture<'_, ()>;

    /// Sleep until the monotonic clock reaches `deadline_ms` milliseconds.
    fn sleep_until_ms(&self, deadline_ms: u64) -> BoxFuture<'_, ()>;

    /// Sleep until the monotonic clock reaches `deadline_us` microseconds.
    fn sleep_until_us(&self, deadline_us: u64) -> BoxFuture<'_, ()> {
        self.sleep_until_ms(deadline_us.div_ceil(1_000))
    }
}

#[derive(Debug)]
struct SimClockInner {
    now_us: u64,
    next_timer_id: u64,
    timers: BTreeMap<(u64, u64), Waker>,
}

/// Deterministic virtual monotonic microsecond clock for `bt-sim`.
///
/// Advances only on explicit `advance_*` calls, waking pending async timers
/// without calling `std::thread::sleep` or OS wall clocks.
#[derive(Clone, Debug)]
pub struct SimClock {
    inner: Arc<Mutex<SimClockInner>>,
}

impl Default for SimClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SimClock {
    /// Creates a new `SimClock` starting at `0` microseconds.
    #[must_use]
    pub fn new() -> Self {
        Self::with_start_us(0)
    }

    /// Creates a new `SimClock` starting at `start_us` microseconds.
    #[must_use]
    pub fn with_start_us(start_us: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SimClockInner {
                now_us: start_us,
                next_timer_id: 1,
                timers: BTreeMap::new(),
            })),
        }
    }

    /// Advances the virtual clock by `delta_us` microseconds and wakes expired timers.
    pub fn advance_us(&self, delta_us: u64) -> usize {
        let target = {
            let guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.now_us.saturating_add(delta_us)
        };
        self.advance_to_us(target)
    }

    /// Advances the virtual clock by `delta_ms` milliseconds and wakes expired timers.
    pub fn advance_ms(&self, delta_ms: u64) -> usize {
        self.advance_us(delta_ms.saturating_mul(1_000))
    }

    /// Advances the virtual clock monotonically to `target_us` (clamped to current time).
    pub fn advance_to_us(&self, target_us: u64) -> usize {
        let mut to_wake = Vec::new();
        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if target_us > guard.now_us {
                guard.now_us = target_us;
            }
            let now = guard.now_us;
            let expired_keys: Vec<(u64, u64)> = guard
                .timers
                .keys()
                .take_while(|(deadline, _)| *deadline <= now)
                .copied()
                .collect();
            for key in expired_keys {
                if let Some(waker) = guard.timers.remove(&key) {
                    to_wake.push(waker);
                }
            }
        }
        let count = to_wake.len();
        for waker in to_wake {
            waker.wake();
        }
        count
    }

    /// Advances the virtual clock monotonically to `target_ms` milliseconds.
    pub fn advance_to_ms(&self, target_ms: u64) -> usize {
        self.advance_to_us(target_ms.saturating_mul(1_000))
    }

    /// Returns the earliest pending timer deadline in microseconds, if any.
    #[must_use]
    pub fn next_deadline_us(&self) -> Option<u64> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.timers.keys().next().map(|(deadline, _)| *deadline)
    }

    /// Returns the number of currently registered pending timers.
    #[must_use]
    pub fn pending_timers(&self) -> usize {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.timers.len()
    }
}

impl Clock for SimClock {
    fn now_ms(&self) -> u64 {
        self.now_us() / 1_000
    }

    fn now_us(&self) -> u64 {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.now_us
    }

    fn sleep_ms(&self, duration_ms: u64) -> BoxFuture<'_, ()> {
        let deadline_us = self
            .now_us()
            .saturating_add(duration_ms.saturating_mul(1_000));
        self.sleep_until_us(deadline_us)
    }

    fn sleep_until_ms(&self, deadline_ms: u64) -> BoxFuture<'_, ()> {
        self.sleep_until_us(deadline_ms.saturating_mul(1_000))
    }

    fn sleep_until_us(&self, deadline_us: u64) -> BoxFuture<'_, ()> {
        Box::pin(SimSleep {
            clock: self.clone(),
            deadline_us,
            timer_id: None,
        })
    }
}

struct SimSleep {
    clock: SimClock,
    deadline_us: u64,
    timer_id: Option<u64>,
}

impl Future for SimSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        let deadline = this.deadline_us;
        let mut guard = this
            .clock
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.now_us >= deadline {
            if let Some(id) = this.timer_id.take() {
                guard.timers.remove(&(deadline, id));
            }
            return Poll::Ready(());
        }
        let id = match this.timer_id {
            Some(existing) => existing,
            None => {
                let assigned = guard.next_timer_id;
                guard.next_timer_id = guard.next_timer_id.wrapping_add(1);
                assigned
            }
        };
        guard.timers.insert((deadline, id), cx.waker().clone());
        drop(guard);
        this.timer_id = Some(id);
        Poll::Pending
    }
}

impl Drop for SimSleep {
    fn drop(&mut self) {
        if let Some(id) = self.timer_id.take() {
            let mut guard = self
                .clock
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.timers.remove(&(self.deadline_us, id));
        }
    }
}

/// Real monotonic system clock backed by `std::time::Instant` and `tokio::time`.
#[derive(Clone, Debug)]
pub struct SystemClock {
    origin: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClock {
    /// Creates a new `SystemClock` anchored at the current `Instant`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        let millis = self.origin.elapsed().as_millis();
        u64::try_from(millis).unwrap_or(u64::MAX)
    }

    fn now_us(&self) -> u64 {
        let micros = self.origin.elapsed().as_micros();
        u64::try_from(micros).unwrap_or(u64::MAX)
    }

    fn sleep_ms(&self, duration_ms: u64) -> BoxFuture<'_, ()> {
        Box::pin(tokio::time::sleep(Duration::from_millis(duration_ms)))
    }

    fn sleep_until_ms(&self, deadline_ms: u64) -> BoxFuture<'_, ()> {
        let remaining = deadline_ms.saturating_sub(self.now_ms());
        self.sleep_ms(remaining)
    }

    fn sleep_until_us(&self, deadline_us: u64) -> BoxFuture<'_, ()> {
        let remaining = deadline_us.saturating_sub(self.now_us());
        Box::pin(tokio::time::sleep(Duration::from_micros(remaining)))
    }
}
