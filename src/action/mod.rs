use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub mod dbus;
pub mod exec;
pub mod notify;

pub(crate) struct WorkerSlotGuard(Arc<AtomicUsize>);

impl Drop for WorkerSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn try_acquire_slot(
    counter: &Arc<AtomicUsize>,
    limit: usize,
) -> Option<WorkerSlotGuard> {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= limit {
            return None;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(WorkerSlotGuard(Arc::clone(counter))),
            Err(observed) => current = observed,
        }
    }
}
