#![no_std]

use core::sync::atomic::{AtomicU32, Ordering};

use aya_ebpf::maps::RingBuf;
use oxidelift_collector_abi::MetadataEvent;

pub const RING_BUFFER_BYTES: u32 = 256 * 1024;
pub static EVENTS: RingBuf = RingBuf::with_byte_size(RING_BUFFER_BYTES, 0);
static DROPPED_EVENTS: AtomicU32 = AtomicU32::new(0);

pub fn emit_metadata(event: &MetadataEvent) -> bool {
    if !event.is_valid() || EVENTS.output(event, 0).is_err() {
        let mut current = DROPPED_EVENTS.load(Ordering::Relaxed);
        while current < u32::MAX {
            match DROPPED_EVENTS.compare_exchange_weak(
                current,
                current + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(updated) => current = updated,
            }
        }
        false
    } else {
        true
    }
}

pub fn dropped_events() -> u32 {
    DROPPED_EVENTS.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_event_is_dropped_and_counted() {
        let before = dropped_events();
        assert!(!emit_metadata(&MetadataEvent::default()));
        assert_eq!(dropped_events(), before.saturating_add(1));
    }
}
