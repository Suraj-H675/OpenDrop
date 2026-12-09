//! Only the Activity bridge that started the operation may stop its native I/O.
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

struct Current<T> {
    owner: T,
    active: Arc<AtomicBool>,
}

pub(crate) struct ForegroundSlot<T>(Mutex<Option<Current<T>>>);

impl<T> ForegroundSlot<T> {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(None))
    }

    pub(crate) fn claim(&self, owner: T) -> Option<Lease<'_, T>> {
        let mut slot = self.0.lock().ok()?;
        if slot.is_some() {
            return None;
        }
        let active = Arc::new(AtomicBool::new(true));
        *slot = Some(Current {
            owner,
            active: Arc::clone(&active),
        });
        Some(Lease { active, slot: self })
    }

    pub(crate) fn stop_if_owner(&self, same_owner: impl FnOnce(&T) -> bool) {
        if let Ok(slot) = self.0.lock() {
            if let Some(current) = slot.as_ref() {
                if same_owner(&current.owner) {
                    current.active.store(false, Ordering::Release);
                }
            }
        }
    }
}

pub(crate) struct Lease<'a, T> {
    pub(crate) active: Arc<AtomicBool>,
    slot: &'a ForegroundSlot<T>,
}

impl<T> Drop for Lease<'_, T> {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        // A stopped operation still occupies the slot until its worker unwinds.
        // No other worker can take this slot while this sole lease exists.
        if let Ok(mut slot) = self.slot.0.lock() {
            *slot = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_stop_never_revokes_another_owner_or_releases_a_live_lease() {
        let slot = ForegroundSlot::new();
        let previous = slot.claim("first").unwrap();
        drop(previous);
        let current = slot.claim("second").unwrap();
        assert!(slot.claim("third").is_none());
        slot.stop_if_owner(|owner| *owner == "first");
        assert!(current.active.load(Ordering::Acquire));
        slot.stop_if_owner(|owner| *owner == "second");
        assert!(!current.active.load(Ordering::Acquire));
        assert!(slot.claim("third").is_none());
        drop(current);
        let next = slot.claim("third").unwrap();
        slot.stop_if_owner(|owner| *owner == "second");
        assert!(next.active.load(Ordering::Acquire));
    }
}
