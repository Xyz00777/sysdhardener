use super::*;
use sysdhardener_wire_format::activity::entry_code;

fn frame(kind: u32, tid: u32) -> Frame {
    Frame {
        scope: 123,
        ms: 10,
        pid: 7,
        tid,
        kind,
        code: 0,
    }
}

#[test]
fn scalar_diagnostics_require_matching_architecture_and_name() {
    for (nr, expected) in [
        (428, " partial_flags=0x9001"),
        (432, " partial_attr_flags=0xf"),
        (433, " partial_flags=0xf"),
        (436, " partial_flags=0x6"),
        (439, " partial_access=0x7"),
        (442, " partial_flags=0x9100"),
        (452, " partial_mode=0o7777"),
    ] {
        let entry = Frame {
            code: entry_code(nr, u32::MAX),
            ..frame(ENTER, 8)
        };
        for arch in ["x86_64", "aarch64"] {
            let name = syscall_name_for_arch(arch, u64::from(nr)).unwrap_or("unknown");
            assert_eq!(scalar_detail(arch, name, entry), expected);
            assert!(scalar_detail("unknown", name, entry).is_empty());
            assert!(scalar_detail(arch, "openat2", entry).is_empty());
        }
    }
}

#[test]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn paired_scalar_is_diagnostic_only() {
    let mut batch = ActivityBatch::default();
    for (kind, code) in [
        (ENTER, entry_code(452, 0o4755)),
        (SUCCESS, 452),
        (ENTER, 452),
    ] {
        batch.admit(
            Some(Frame {
                code,
                ..frame(kind, 8)
            }),
            2,
        );
    }
    batch.finish(0, false);
    let mut events = batch.observed("/target");
    assert!(events.next().is_some_and(|e| {
        e.syscall() == Some("fchmodat2")
            && e.outcome() == EventOutcome::Success
            && e.args_unknown()
            && e.args()
                .contains("args_unknown=true abi=unverified partial_mode=0o4755")
            && !e.args().contains(" mode=")
    }));
    assert!(
        events
            .next()
            .is_some_and(|e| !e.args().contains("partial_"))
    );
    assert_eq!(batch.dropped_events, 0);
}

#[test]
fn interleaved_calls_preserve_entry_order_and_sanitized_outcomes() {
    let mut batch = ActivityBatch::default();
    for (kind, tid) in [(ENTER, 8), (ENTER, 9), (ERROR, 9), (SUCCESS, 8), (EXEC, 8)] {
        batch.admit(Some(frame(kind, tid)), 3);
    }
    batch.finish(0, false);
    let events: Vec<_> = batch.observed("/target").collect();
    assert_eq!(
        events
            .iter()
            .map(ObservedEvent::outcome)
            .collect::<Vec<_>>(),
        [
            EventOutcome::Success,
            EventOutcome::Error,
            EventOutcome::Unknown
        ]
    );
    assert!(
        events.iter().all(|e| e.args_unknown()
            && !e.args().contains("ret=")
            && e.cgroup() == Some("/target"))
    );
    assert_eq!(events.last().and_then(ObservedEvent::syscall), None);
    assert_eq!(batch.dropped_events, 0);
}

#[test]
fn initial_exit_is_unknown_and_cannot_pair_with_later_calls() {
    let mut batch = ActivityBatch::default();
    for kind in [SUCCESS, ENTER, ERROR] {
        batch.admit(Some(frame(kind, 8)), 2);
    }
    batch.finish(0, false);
    let outcomes: Vec<_> = batch.observed("/target").map(|e| e.outcome()).collect();
    assert_eq!(outcomes, [EventOutcome::Unknown, EventOutcome::Error]);
    assert_eq!(batch.dropped_events, 0);
}

#[test]
fn kernel_and_budget_loss_fail_closed() {
    let mut batch = ActivityBatch::default();
    for kind in [ENTER, SUCCESS, FORK] {
        batch.admit(Some(frame(kind, 8)), 1);
    }
    batch.admit(None, 1);
    batch.finish(5, true);
    assert_eq!(ActivityBatch::FRAME_BYTES, 32);
    assert_eq!(batch.ring_bytes, 0);
    assert_eq!(batch.received_records, 4);
    assert_eq!(batch.kernel_dropped_records, 5);
    assert_eq!(batch.dropped_events, 7);
    assert!(batch.interrupted);
    assert_eq!(batch.limit_hit, Some(CaptureLimit::Events));
    assert!(
        batch
            .observed("/target")
            .all(|e| e.outcome() == EventOutcome::Unknown)
    );
}
