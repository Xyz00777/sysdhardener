//! Foreground unit monitoring using manager, cgroup and process snapshots.

#[path = "monitor_cgroup.rs"]
mod cgroup;
#[path = "monitor_report.rs"]
mod report;
#[path = "monitor_show.rs"]
pub mod show;
#[cfg(test)]
#[path = "monitor_tests.rs"]
mod tests;

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};
use sysdhardener_core::{Error, InconclusiveReason, ProcessOutcome};

/// Read-only, bounded sampling of a system service.
#[derive(Debug, clap::Args)]
pub struct MonitorArgs {
    /// Concrete system service name, e.g. nginx.service.
    #[arg(long, value_parser = show::service)]
    unit: String,
    /// Window (1s to 7d; s, m, h, d). Longer windows use wider sample intervals.
    #[arg(long, default_value = "30s", value_parser = duration)]
    duration: Duration,
    /// Write one JSON report to stdout after sampling.
    #[arg(long)]
    json: bool,
}

fn duration(input: &str) -> Result<Duration, &'static str> {
    let error = "expected a duration from 1s to 7d (s, m, h or d)";
    let (digits, scale) = [('s', 1), ('m', 60), ('h', 3600), ('d', 86_400)]
        .into_iter()
        .find_map(|(suffix, scale)| input.strip_suffix(suffix).map(|s| (s, scale)))
        .ok_or(error)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(error);
    }
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .filter(|s| (1..=604_800).contains(s))
        .map(Duration::from_secs)
        .ok_or(error)
}

const fn interval(window: Duration) -> Duration {
    Duration::from_secs(window.as_secs().div_ceil(1440))
}

#[derive(Default, Serialize)]
struct Sample {
    elapsed_ms: u128,
    state: Option<show::State>,
    transitions: Vec<&'static str>,
    metrics: BTreeMap<&'static str, u64>,
    members: BTreeMap<u32, Option<u64>>,
    gaps: BTreeSet<&'static str>,
}

impl Sample {
    fn collect(&mut self, state: show::State, root: &Path, proc: &Path, until: Instant) {
        if state.invocation_id.is_none() {
            self.gaps.insert("InvocationID unavailable");
        }
        if state.triggered_by.is_none() {
            self.gaps.insert("TriggeredBy unavailable");
        }
        if state.n_restarts.is_none() {
            self.gaps.insert("NRestarts unavailable");
        }
        let dir = state
            .control_group
            .as_deref()
            .and_then(|path| cgroup::group(root, path, &state.id));
        if let Some(dir) = dir {
            cgroup::metrics(self, &dir);
            cgroup::members(self, root, &dir, proc, until);
            if self.members.is_empty() {
                self.gaps.insert("no visible processes");
            }
            if state
                .main_pid
                .is_some_and(|p| !self.members.contains_key(&p))
            {
                self.gaps.insert("MainPID outside sampled membership");
            }
        } else {
            self.gaps
                .insert("ControlGroup missing, unsafe or unavailable");
        }
        self.state = Some(state);
    }

    fn compare(&mut self, previous: &show::State) {
        let Some(now) = &self.state else { return };
        if let Some((before, after)) = previous.n_restarts.zip(now.n_restarts) {
            if after < before {
                self.gaps.insert("restart counter reset");
            } else if after - before > 1 {
                self.gaps
                    .insert("multiple automatic restarts between snapshots");
            }
        }
        for (changed, label) in [
            (now.invocation_id != previous.invocation_id, "invocation"),
            (now.n_restarts != previous.n_restarts, "restart_count"),
            (
                now.exec_start_monotonic_us != previous.exec_start_monotonic_us,
                "exec_start",
            ),
            (now.main_pid != previous.main_pid, "main_pid"),
            (now.control_group != previous.control_group, "control_group"),
            (
                now.active != previous.active || now.sub != previous.sub,
                "state",
            ),
        ] {
            if changed {
                self.transitions.push(label);
            }
        }
    }
}

fn observe(args: &MonitorArgs) -> Vec<Sample> {
    let start = Instant::now();
    let end = start + args.duration;
    let mut samples = Vec::<Sample>::new();
    let cadence = interval(args.duration);
    let mut next = start;
    // At most 1440 regular probes plus two early retries and a final probe.
    while next < end && samples.len() < 1443 {
        std::thread::sleep(next.saturating_duration_since(Instant::now()));
        let now = Instant::now();
        if now >= end {
            break;
        }
        next += cadence;
        let until = end.min(now + Duration::from_secs(1));
        let mut sample = Sample {
            elapsed_ms: now.duration_since(start).as_millis(),
            ..Sample::default()
        };
        match show::query(&args.unit, until) {
            Ok(state) => {
                sample.collect(
                    state,
                    Path::new("/sys/fs/cgroup"),
                    Path::new("/proc"),
                    until,
                );
                if let Some(previous) = samples.iter().rev().find_map(|s| s.state.as_ref()) {
                    sample.compare(previous);
                }
            }
            Err(error) => {
                sample.gaps.insert(error);
                if samples.iter().all(|s| s.state.is_none()) {
                    if samples.len() == 2 {
                        sample
                            .gaps
                            .insert("stopped after three initial query failures");
                        samples.push(sample);
                        return samples;
                    }
                    next = now + Duration::from_secs(1);
                }
            }
        }
        samples.push(sample);
        if next >= end && now + Duration::from_secs(1) < end {
            next = end.checked_sub(Duration::from_secs(1)).unwrap_or(end);
        }
    }
    std::thread::sleep(end.saturating_duration_since(Instant::now()));
    samples
}

/// Monitor a service without attaching to, signalling or reconfiguring it.
pub fn run(args: &MonitorArgs) -> ProcessOutcome {
    let samples = observe(args);
    let report = report::Report::new(args, &samples);
    let mut stdout = std::io::stdout().lock();
    let result = if args.json {
        serde_json::to_writer(&mut stdout, &report)
            .map_err(std::io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        report.text(&mut stdout)
    };
    if let Err(error) = result.and_then(|()| stdout.flush()) {
        return ProcessOutcome::ProcessingFailed(Error::Io {
            context: format!("cannot write monitor report: {error}"),
        });
    }
    if samples
        .iter()
        .any(|s| !s.members.is_empty() || !s.metrics.is_empty())
    {
        ProcessOutcome::Success
    } else {
        ProcessOutcome::Inconclusive(InconclusiveReason::EmptyObservation)
    }
}
