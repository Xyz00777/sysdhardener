//! Sample interpretation and advisory guidance. Never emits a drop-in.

use super::{MonitorArgs, Sample};
use serde::Serialize;
use std::io::{self, Write};

const NOTES: &str = "Read-only snapshots. Longer windows widen the interval to bound memory. Short-lived processes, bursts and intervening invocations can be missed; NRestarts counts automatic restarts and may reset. TriggeredBy lists potential activators. Manager and kernel reads are not atomic. Members map PID to open FD count (null if unknown). CPU, IO, pressure and memory events are cumulative cgroup counters; memory_peak_bytes may predate monitoring. Missing metrics are unknown. Advice is provisional: validate under representative peak load before changing any limits.";

#[derive(Serialize)]
pub(super) struct Report<'a> {
    unit: &'a str,
    requested_seconds: u64,
    interval_seconds: u64,
    notes: &'static str,
    samples: &'a [Sample],
    recommendations: Vec<String>,
}

impl<'a> Report<'a> {
    pub(super) fn new(args: &'a MonitorArgs, samples: &'a [Sample]) -> Self {
        Self {
            unit: &args.unit,
            requested_seconds: args.duration.as_secs(),
            interval_seconds: super::interval(args.duration).as_secs(),
            notes: NOTES,
            samples,
            recommendations: advice(samples),
        }
    }

    pub(super) fn text(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}: {} samples (requested {}s, nominal interval {}s)",
            self.unit,
            self.samples.len(),
            self.requested_seconds,
            self.interval_seconds
        )?;
        writeln!(out, "{}", self.notes)?;
        for sample in self.samples {
            write!(out, "+{}ms", sample.elapsed_ms)?;
            if let Some(state) = &sample.state {
                write!(
                    out,
                    " {} {}/{} InvocationID={} MainPID={} ControlPID={} NRestarts={} ControlGroup={} TriggeredBy={} Type={} ExecMainStartTimestampMonotonic={}",
                    state.id,
                    state.active,
                    state.sub,
                    state.invocation_id.as_deref().unwrap_or("?"),
                    optional(state.main_pid),
                    optional(state.control_pid),
                    optional(state.n_restarts),
                    state.control_group.as_deref().unwrap_or("?"),
                    state.triggered_by.as_deref().unwrap_or("?"),
                    state.service_type.as_deref().unwrap_or("?"),
                    optional(state.exec_start_monotonic_us)
                )?;
            }
            if !sample.transitions.is_empty() {
                write!(out, " changed={}", sample.transitions.join(","))?;
            }
            writeln!(out)?;
            for (key, value) in &sample.metrics {
                write!(out, " {key}={value}")?;
            }
            if !sample.members.is_empty() {
                write!(out, " members(pid:fds)")?;
                for (pid, count) in &sample.members {
                    write!(out, " {pid}:{}", optional(*count))?;
                }
            }
            writeln!(out)?;
            for gap in &sample.gaps {
                writeln!(out, "  gap: {gap}")?;
            }
        }
        for note in &self.recommendations {
            writeln!(out, "Advisory: {note}")?;
        }
        Ok(())
    }
}

fn optional(value: Option<impl ToString>) -> String {
    value.map_or_else(|| "?".to_owned(), |v| v.to_string())
}

fn advice(samples: &[Sample]) -> Vec<String> {
    let mut notes = vec![
        "Check CPUQuota against peak demand and latency. Test CPUWeight and IOWeight under contention with sibling services. MemorySwapMax needs tested reclaim behavior.".into(),
        "Size LimitMEMLOCK from per-process locked memory under load, not cgroup memory usage. Review IPAccounting for network traffic measurement where cgroup BPF is supported.".into(),
        "LimitCORE depends on crash-dump policy. OOMPolicy depends on recovery semantics. WatchdogSec requires heartbeat support.".into(),
        "StartLimitIntervalSec and StartLimitBurst need restart history and recovery requirements. TimeoutStartSec and TimeoutStopSec need timed startup and shutdown trials.".into(),
    ];
    let peak = |key: &str| {
        samples
            .iter()
            .filter_map(|s| s.metrics.get(key).copied())
            .max()
    };
    if peak("oom") > Some(0) || peak("oom_kill") > Some(0) {
        notes.push("Cgroup OOM history present. Investigate memory demand and existing limits before tightening MemoryMax.".into());
    }
    if peak("swap_bytes") > Some(0) {
        notes.push(
            "Swap use observed. Check latency and reclaim before considering MemorySwapMax.".into(),
        );
    }
    if peak("cpu_throttled_us") > Some(0) {
        notes.push("CPU throttling history present. Check CPUQuota and ancestor limits.".into());
    }
    if let Some(fds) = samples
        .iter()
        .flat_map(|s| s.members.values().flatten())
        .max()
    {
        notes.push(format!("Highest visible per-process FD count: {fds}. Check LimitNOFILE against connection bursts and descriptor numbers; counts alone cannot size it."));
    } else {
        notes.push("LimitNOFILE withheld: no verified descriptor counts.".into());
    }
    let stable = samples.len() >= 10
        && samples.iter().all(|s| {
            s.gaps.is_empty()
                && s.transitions.is_empty()
                && s.state
                    .as_ref()
                    .is_some_and(|state| state.active == "active" && state.invocation_id.is_some())
        });
    if stable {
        if let Some(tasks) = peak("tasks").filter(|n| *n > 0 && *n <= u64::MAX / 2) {
            notes.push(format!("Test TasksMax={} (twice sampled peak {tasks}, minimum 32); verify fork and reload bursts.", (tasks * 2).max(32)));
        } else {
            notes.push("TasksMax withheld: no usable task peak.".into());
        }
        let quiet = [
            "oom",
            "oom_kill",
            "high",
            "max",
            "swap_bytes",
            "memory_pressure_some_us",
        ]
        .iter()
        .all(|key| peak(key) == Some(0));
        if let Some((memory, base)) = peak("memory_bytes")
            .zip(peak("memory_peak_bytes"))
            .filter(|(m, b)| quiet && *m > 0 && b >= m && *b <= u64::MAX / 2)
        {
            notes.push(format!("Test MemoryHigh={} and review MemoryMax={} bytes (1.5x and 2x cgroup peak {base}; sampled peak {memory}). Exceeding MemoryMax can trigger OOM kills.", base + base / 2, base * 2));
        } else {
            notes.push(
                "MemoryHigh and MemoryMax withheld: verify pressure, memory events and working set.".into(),
            );
        }
    } else {
        notes.push("Numeric limits withheld. TasksMax, MemoryHigh and MemoryMax require at least 10 complete active samples in one stable invocation.".into());
    }
    notes
}
