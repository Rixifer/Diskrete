//! Indexed deadline scheduler for single-actor `UtpMux` connection scheduling.
//!
//! Avoids per-connection Tokio timer tasks, tombstones, and $O(N)$ scans via a single
//! `(deadline_us, conn_id)` `BTreeSet` paired with a `conn_id -> deadline_us` index.

use std::collections::{BTreeSet, HashMap};

/// Legacy constant retained for API compatibility.
pub const WHEEL_SLOTS: usize = 512;
/// Tick granularity in microseconds (`10 ms`).
pub const WHEEL_TICK_US: u64 = 10_000;

/// $O(\log N)$ schedule/cancel/next-deadline timer scheduler with zero tombstones.
#[derive(Debug)]
pub struct HashedTimerWheel {
    deadlines: BTreeSet<(u64, u32)>,
    by_conn: HashMap<u32, u64>,
}

impl Default for HashedTimerWheel {
    fn default() -> Self {
        Self::new(0)
    }
}

impl HashedTimerWheel {
    /// Creates a timer scheduler anchored at `now_us`.
    #[must_use]
    pub fn new(_now_us: u64) -> Self {
        Self {
            deadlines: BTreeSet::new(),
            by_conn: HashMap::new(),
        }
    }

    /// Schedules (or reschedules) `conn_id` to wake at `deadline_us`.
    pub fn schedule(&mut self, conn_id: u32, deadline_us: u64) {
        if let Some(&old_deadline) = self.by_conn.get(&conn_id) {
            if old_deadline == deadline_us {
                return;
            }
            self.deadlines.remove(&(old_deadline, conn_id));
        }
        self.by_conn.insert(conn_id, deadline_us);
        self.deadlines.insert((deadline_us, conn_id));
    }

    /// Cancels any pending timer for `conn_id`.
    pub fn cancel(&mut self, conn_id: u32) {
        if let Some(old_deadline) = self.by_conn.remove(&conn_id) {
            self.deadlines.remove(&(old_deadline, conn_id));
        }
    }

    /// Returns the earliest scheduled deadline across all active timers in $O(1)$.
    #[must_use]
    pub fn next_deadline_us(&self) -> Option<u64> {
        self.deadlines.first().map(|(d, _)| *d)
    }

    /// Returns the number of active scheduled connections.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_conn.len()
    }

    /// Returns `true` if no timers are currently armed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_conn.is_empty()
    }

    /// Collects all connection IDs whose deadline is `<= now_us` in ascending deadline order.
    pub fn advance(&mut self, now_us: u64, out_due: &mut Vec<u32>) {
        out_due.clear();
        while let Some(&(deadline, conn_id)) = self.deadlines.first() {
            if deadline > now_us {
                break;
            }
            let _ = self.deadlines.pop_first();
            self.by_conn.remove(&conn_id);
            out_due.push(conn_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_reschedule_cancel_and_advance_ordered_without_duplicates() {
        let mut wheel = HashedTimerWheel::new(1_000);
        assert!(wheel.is_empty());
        assert_eq!(wheel.next_deadline_us(), None);

        wheel.schedule(10, 5_000);
        wheel.schedule(20, 3_000);
        wheel.schedule(30, 7_000);
        // Reschedule 10 earlier, and 30 unchanged (no-op).
        wheel.schedule(10, 2_000);
        wheel.schedule(30, 7_000);
        wheel.cancel(20);

        assert_eq!(wheel.len(), 2);
        assert_eq!(wheel.next_deadline_us(), Some(2_000));

        let mut due = Vec::new();
        wheel.advance(2_000, &mut due);
        assert_eq!(due, vec![10]);
        assert_eq!(wheel.len(), 1);
        assert_eq!(wheel.next_deadline_us(), Some(7_000));

        wheel.advance(10_000, &mut due);
        assert_eq!(due, vec![30]);
        assert!(wheel.is_empty());
        assert_eq!(wheel.next_deadline_us(), None);
    }
}
