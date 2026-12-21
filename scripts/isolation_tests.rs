use ai_guard::ShieldStore;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[test]
fn quarantine_tracks_hits_and_expires_after_ttl() {
    let store = ShieldStore::open_in_memory().expect("failed to open in-memory ShieldStore");
    let now = now_secs();

    let first = store
        .quarantine_ip("203.0.113.10", "/.env", now + 60)
        .expect("failed to quarantine IP");
    assert_eq!(first.hits, 1);
    assert_eq!(store.active_quarantine_count(now), 1);

    let second = store
        .quarantine_ip("203.0.113.10", "/admin/export", now + 120)
        .expect("failed to re-quarantine IP");
    assert_eq!(second.hits, 2);
    assert_eq!(second.reason, "/admin/export");

    // Active before TTL expires
    assert!(store.get_quarantine("203.0.113.10", now + 100).is_some());

    // Expired after TTL passes; lookup prunes stale row
    assert!(store.get_quarantine("203.0.113.10", now + 121).is_none());
    assert_eq!(store.active_quarantine_count(now + 121), 0);
}

#[test]
fn burst_window_triggers_auto_isolation_only_above_limit() {
    let store = ShieldStore::open_in_memory().expect("failed to open in-memory ShieldStore");
    let now = 1_700_000_000;

    let (c1, exceeded1) = store
        .record_and_check_burst("198.51.100.42", now, 10, 3)
        .unwrap();
    assert_eq!((c1, exceeded1), (1, false));

    let (c2, exceeded2) = store
        .record_and_check_burst("198.51.100.42", now + 1, 10, 3)
        .unwrap();
    assert_eq!((c2, exceeded2), (2, false));

    let (c3, exceeded3) = store
        .record_and_check_burst("198.51.100.42", now + 2, 10, 3)
        .unwrap();
    assert_eq!((c3, exceeded3), (3, false));

    let (c4, exceeded4) = store
        .record_and_check_burst("198.51.100.42", now + 3, 10, 3)
        .unwrap();
    assert_eq!((c4, exceeded4), (4, true));

    // Next window bucket resets the counter
    let (next_count, next_exceeded) = store
        .record_and_check_burst("198.51.100.42", now + 10, 10, 3)
        .unwrap();
    assert_eq!((next_count, next_exceeded), (1, false));
}

#[test]
fn global_lockdown_enables_and_clears_atomically() {
    let store = ShieldStore::open_in_memory().expect("failed to open in-memory ShieldStore");
    assert!(!store.is_global_lockdown());

    store.set_global_lockdown(true).expect("failed to enable lockdown");
    assert!(store.is_global_lockdown());

    store.set_global_lockdown(false).expect("failed to clear lockdown");
    assert!(!store.is_global_lockdown());
}