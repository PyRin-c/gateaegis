//! Temporary Brotli storage shared only by overlapping dynamic jobs.
//! Byte arrays (including the input ring) always use the normal allocator.

use brotli::enc::{Allocator, BrotliAlloc, SliceWrapper, SliceWrapperMut, StandardAlloc};
use std::any::{Any, TypeId};
use std::sync::{Arc, Mutex, Weak};

// Cache only large arrays, with a single process-wide bound on idle capacity.
// Acquired buffers are owned by an encoder and covered by its CPU slot.
const MIN_BYTES: usize = 256 * 1024;
const MAX_BYTES: usize = 3 * 1024 * 1024;
const ONE_SET: usize = MAX_BYTES / 2;
static CURRENT: Mutex<Weak<Mutex<Buffers>>> = Mutex::new(Weak::new());

#[cfg(feature = "idle-trim")]
static RELEASED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Process-wide generation for idle maintenance. Counts retired shared
/// Brotli batches that held at least 1 MiB of spare typed arrays.
#[cfg(feature = "idle-trim")]
pub fn released_brotli_batches() -> usize {
    RELEASED.load(std::sync::atomic::Ordering::Relaxed)
}

#[derive(Default)]
struct Buffers {
    bytes: usize,
    spare: Vec<(TypeId, usize, Box<dyn Any + Send>)>,
    #[cfg(feature = "idle-trim")]
    large: bool,
}

#[cfg(feature = "idle-trim")]
impl Drop for Buffers {
    fn drop(&mut self) {
        if self.large {
            self.spare.clear();
            RELEASED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

fn spare_limit(owners: usize, slots: usize) -> usize {
    match owners {
        0 | 1 => 0,
        2 => ONE_SET,
        _ if slots == 1 => ONE_SET,
        _ => MAX_BYTES,
    }
}

impl Buffers {
    fn make_room(&mut self, limit: usize, bytes: usize) -> bool {
        while self.bytes > limit {
            if let Some((_, size, _)) = self.spare.pop() {
                self.bytes -= size;
            } else {
                return false;
            }
        }
        bytes <= limit - self.bytes
    }
}

pub(super) struct Scratch(Arc<Mutex<Buffers>>);

impl Scratch {
    fn limit(&self) -> usize {
        spare_limit(
            Arc::strong_count(&self.0),
            super::COMPRESSION_WORKERS.brotli.width,
        )
    }

    pub(super) fn join() -> Self {
        let mut current = CURRENT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pool = current.upgrade().unwrap_or_else(|| {
            let pool = Arc::default();
            *current = Arc::downgrade(&pool);
            pool
        });
        Self(pool)
    }
}

impl<T: 'static + Clone + Default + Send> Allocator<T> for Scratch {
    type AllocatedMemory = <StandardAlloc as Allocator<T>>::AllocatedMemory;

    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        let bytes = len.saturating_mul(size_of::<T>());
        if size_of::<T>() > 1
            && (MIN_BYTES..=MAX_BYTES).contains(&bytes)
            && let Ok(mut pool) = self.0.try_lock()
            && let Some(i) = pool
                .spare
                .iter()
                .position(|(id, n, _)| *id == TypeId::of::<T>() && *n == bytes)
        {
            let (_, _, allocation) = pool.spare.swap_remove(i);
            pool.bytes -= bytes;
            drop(pool);
            if let Ok(cell) = allocation.downcast::<Self::AllocatedMemory>() {
                return *cell;
            }
        }
        StandardAlloc::default().alloc_cell(len)
    }

    fn free_cell(&mut self, mut data: Self::AllocatedMemory) {
        let len = data.slice().len();
        let bytes = len.saturating_mul(size_of::<T>());
        if size_of::<T>() <= 1
            || !(MIN_BYTES..=MAX_BYTES).contains(&bytes)
            || self
                .0
                .try_lock()
                .map_or(true, |mut pool| !pool.make_room(self.limit(), bytes))
        {
            return;
        }
        // A subsequent encoder must see the same defaults as StandardAlloc.
        // Clear outside the lock, then recheck capacity in case another
        // encoder returned its own arrays in the meantime.
        data.slice_mut().fill(T::default());
        if let Ok(mut pool) = self.0.try_lock()
            && pool.make_room(self.limit(), bytes)
        {
            pool.spare.push((TypeId::of::<T>(), bytes, Box::new(data)));
            pool.bytes += bytes;
            #[cfg(feature = "idle-trim")]
            {
                pool.large |= pool.bytes >= 1024 * 1024;
            }
        }
    }
}

impl BrotliAlloc for Scratch {}

pub(super) fn compress(
    input: &[u8],
    scratch: Scratch,
    sink: &mut impl std::io::Write,
) -> std::io::Result<()> {
    use std::io::Write;
    let buffer = <StandardAlloc as Allocator<u8>>::alloc_cell(&mut StandardAlloc::default(), 4096);
    let mut writer = brotli::enc::writer::CompressorWriterCustomAlloc::new(
        sink,
        buffer,
        scratch,
        4,
        super::dynamic_brotli_window(input.len()),
    );
    writer.write_all(input)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn arrays_are_reset_and_typed_and_die_with_the_batch() {
        let mut first = Scratch(Arc::default());
        let mut second = Scratch(first.0.clone());
        let weak = Arc::downgrade(&first.0);
        let mut bytes = Allocator::<u16>::alloc_cell(&mut first, MIN_BYTES / 2);
        let ptr = bytes.slice().as_ptr();
        bytes.slice_mut().fill(0x9b);
        Allocator::<u16>::free_cell(&mut first, bytes);
        let other = Allocator::<u32>::alloc_cell(&mut second, MIN_BYTES / 4);
        assert_eq!(other.slice().len(), MIN_BYTES / 4);
        assert_eq!(second.0.lock().expect("pool").bytes, MIN_BYTES);
        let fresh = Allocator::<u16>::alloc_cell(&mut second, MIN_BYTES / 2);
        assert_eq!(fresh.slice().as_ptr(), ptr);
        assert!(fresh.slice().iter().all(|b| *b == 0));
        assert_eq!(first.0.lock().expect("pool").bytes, 0);
        Allocator::<u32>::free_cell(&mut second, other);
        drop((first, second));
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn scratch_bound_excludes_small_arrays_and_never_blocks_on_contention() {
        let mut a = Scratch(Arc::default());
        let b = Scratch(a.0.clone());
        let ring = Allocator::<u8>::alloc_cell(&mut a, MIN_BYTES);
        Allocator::<u8>::free_cell(&mut a, ring);
        let small = Allocator::<u16>::alloc_cell(&mut a, MIN_BYTES / 2 - 1);
        Allocator::<u16>::free_cell(&mut a, small);
        assert_eq!(b.0.lock().expect("pool").bytes, 0);
        let held = b.0.lock().expect("pool");
        let bytes = Allocator::<u16>::alloc_cell(&mut a, MIN_BYTES / 2);
        Allocator::<u16>::free_cell(&mut a, bytes);
        assert_eq!(held.bytes, 0);
        drop(held);
        let whole = Allocator::<u16>::alloc_cell(&mut a, ONE_SET / 2);
        let extra = Allocator::<u16>::alloc_cell(&mut a, MIN_BYTES / 2);
        Allocator::<u16>::free_cell(&mut a, whole);
        Allocator::<u16>::free_cell(&mut a, extra);
        assert_eq!(b.0.lock().expect("pool").bytes, ONE_SET);
        drop(b);
        let bytes = Allocator::<u16>::alloc_cell(&mut a, MIN_BYTES / 2);
        Allocator::<u16>::free_cell(&mut a, bytes);
        assert_eq!(a.0.lock().expect("pool").bytes, 0);
    }

    #[test]
    fn spare_capacity_tracks_remaining_consumers_and_cpu_slots() {
        assert_eq!(spare_limit(1, 8), 0);
        assert_eq!(spare_limit(2, 8), ONE_SET);
        assert_eq!(spare_limit(12, 1), ONE_SET);
        assert_eq!(spare_limit(3, 2), MAX_BYTES);
        let mut pool = Buffers::default();
        for _ in 0..2 {
            pool.spare
                .push((TypeId::of::<u32>(), ONE_SET, Box::new(())));
            pool.bytes += ONE_SET;
        }
        assert!(!pool.make_room(ONE_SET, MIN_BYTES));
        assert_eq!((pool.bytes, pool.spare.len()), (ONE_SET, 1));
        assert!(!pool.make_room(0, MIN_BYTES));
        assert_eq!((pool.bytes, pool.spare.len()), (0, 0));
    }

    #[test]
    fn overlapping_jobs_match_fresh_encoders_across_payload_changes() {
        let active = Scratch::join();
        for len in [262_144, 131_072, 262_144, 65_537] {
            let input: Vec<_> = (0..241u8).cycle().skip(len % 241).take(len).collect();
            let mut compressed = Vec::new();
            compress(&input, Scratch::join(), &mut compressed).expect("encode");
            let mut expected = Vec::new();
            super::super::compress_into(
                &input,
                super::super::CompressionAlgo::Br,
                super::super::dynamic_brotli_window(len),
                &mut expected,
            )
            .expect("reference");
            assert_eq!(compressed, expected);
            let mut restored = Vec::new();
            brotli::Decompressor::new(&compressed[..], 4096)
                .read_to_end(&mut restored)
                .expect("decode");
            assert_eq!(input, restored);
        }
        drop(active);
    }

    #[cfg(feature = "idle-trim")]
    #[test]
    fn releasing_a_large_shared_batch_signals_idle_maintenance() {
        let mut a = Scratch(Arc::default());
        let b = Scratch(a.0.clone());
        let cell = Allocator::<u32>::alloc_cell(&mut a, 256 * 1024);
        Allocator::<u32>::free_cell(&mut a, cell);
        assert!(b.0.lock().expect("pool").large);
        let before = released_brotli_batches();
        drop((a, b));
        assert_ne!(released_brotli_batches(), before);
    }
}
