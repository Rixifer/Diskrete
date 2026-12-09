//! Bounded buffer pool reducing steady-state heap allocations for datagram serialization.

/// Default per-buffer preallocated capacity (`1,600` bytes).
pub const DEFAULT_POOL_BUF_CAP: usize = 1_600;
/// Default maximum number of pooled buffers retained by a `StandardUtpMux`.
pub const DEFAULT_MAX_POOLED_BUFS: usize = 256;

/// Simple LIFO pool of reusable `Vec<u8>` datagram scratch buffers.
#[derive(Debug)]
pub struct BufferPool {
    free: Vec<Vec<u8>>,
    max_pooled: usize,
    default_cap: usize,
}

impl Default for BufferPool {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_POOLED_BUFS, DEFAULT_POOL_BUF_CAP)
    }
}

impl BufferPool {
    /// Creates a pool holding up to `max_pooled` buffers of initial capacity `default_cap`.
    #[must_use]
    pub fn new(max_pooled: usize, default_cap: usize) -> Self {
        Self {
            free: Vec::with_capacity(max_pooled.min(64)),
            max_pooled,
            default_cap,
        }
    }

    /// Acquires a cleared `Vec<u8>` buffer from the pool or allocates one if empty.
    pub fn acquire(&mut self) -> Vec<u8> {
        if let Some(mut buf) = self.free.pop() {
            buf.clear();
            buf
        } else {
            Vec::with_capacity(self.default_cap)
        }
    }

    /// Returns a buffer to the pool if under `max_pooled` and capacity is reasonable.
    pub fn release(&mut self, mut buf: Vec<u8>) {
        if self.free.len() < self.max_pooled && buf.capacity() <= 8 * 1024 {
            buf.clear();
            self.free.push(buf);
        }
    }

    /// Number of buffers currently retained in the pool.
    #[must_use]
    pub fn pooled_count(&self) -> usize {
        self.free.len()
    }
}
