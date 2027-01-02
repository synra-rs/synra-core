use super::*;

#[test]
fn default_tuning_is_self_consistent() {
    assert_eq!(Tuning::default().validate(), Ok(()));
}

#[test]
fn heartbeat_timeout_above_interval_is_required() {
    let tuning = Tuning {
        heartbeat_timeout: HEARTBEAT_INTERVAL,
        ..Tuning::default()
    };
    assert!(tuning.validate().is_err());
}

#[test]
fn reply_cache_cannot_outlive_the_dedup_window() {
    let tuning = Tuning {
        reply_cache_ttl: REQUEST_DEDUP_WINDOW + Duration::from_secs(1),
        ..Tuning::default()
    };
    assert!(tuning.validate().is_err());
}

#[test]
fn zero_capacities_are_rejected() {
    for tuning in [
        Tuning {
            write_queue_capacity: 0,
            ..Tuning::default()
        },
        Tuning {
            scan_probe_concurrency: 0,
            ..Tuning::default()
        },
    ] {
        assert!(tuning.validate().is_err());
    }
}

#[test]
fn scan_budget_must_admit_a_probe() {
    let tuning = Tuning {
        scan_total: SCAN_PROBE_TIMEOUT - Duration::from_millis(1),
        ..Tuning::default()
    };
    assert!(tuning.validate().is_err());
}

#[test]
fn backoff_schedule_ascends() {
    let mut previous = Duration::ZERO;
    for step in RECONNECT_BACKOFF {
        assert!(
            *step > previous,
            "backoff must ascend: {step:?} after {previous:?}"
        );
        previous = *step;
    }
}

#[test]
fn reconnect_ceiling_exceeds_base() {
    assert!(RECONNECT_MAX > RECONNECT_BASE);
}
