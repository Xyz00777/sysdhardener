//! Local fixtures only; no system manager or running target required.

use super::{MonitorArgs, Sample, cgroup, report, show};
use clap::Parser as _;
use std::fs;
use std::process::Command;
use std::time::{Duration, Instant};

#[derive(clap::Parser)]
struct Cli {
    #[command(flatten)]
    monitor: MonitorArgs,
}

const SHOW: &str = "Id=nginx.service
LoadState=loaded
ActiveState=active
SubState=running
MainPID=55
ControlPID=0
TriggeredBy=nginx.socket nginx.timer
ControlGroup=/system.slice/nginx.service
InvocationID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
ExecMainStartTimestampMonotonic=133
NRestarts=0
Type=forking";

type Test = Result<(), Box<dyn std::error::Error>>;

#[test]
fn monitor_contract() -> Test {
    let args = Cli::try_parse_from(["monitor", "--unit", "nginx.service"])?;
    assert_eq!(args.monitor.duration, Duration::from_secs(30));
    for (input, seconds) in [("24h", 60), ("7d", 420), ("1m", 1)] {
        assert_eq!(super::interval(super::duration(input)?).as_secs(), seconds);
    }
    for bad in ["0s", "8d", "1", "18446744073709551615m", "+2s", "30ms"] {
        assert!(
            Cli::try_parse_from(["monitor", "--unit", "ok.service", "--duration", bad]).is_err()
        );
    }
    for bad in [
        "--all.service",
        "../bad.service",
        "x*.service",
        "x@.service",
        "x.socket",
        "x\n.service",
    ] {
        assert!(show::service(bad).is_err());
    }
    assert!(Cli::try_parse_from(["monitor", "--unit", "ok.service", "--attach"]).is_err());
    Ok(())
}

#[test]
fn monitor_rejects_ambiguous_properties_and_tracks_restarts() -> Test {
    assert!(show::parse(&format!("{SHOW}\nId=other.service")).is_err());
    assert!(show::parse(&SHOW.replace("loaded", "not-found")).is_err());
    let old = show::parse(SHOW)?;
    let next = show::parse(
        &SHOW
            .replace(&"a".repeat(32), &"b".repeat(32))
            .replace("NRestarts=0", "NRestarts=1")
            .replace("MainPID=55", "MainPID=42"),
    )?;
    let mut sample = Sample {
        state: Some(next),
        ..Sample::default()
    };
    sample.compare(&old);
    assert_eq!(
        sample.transitions,
        ["invocation", "restart_count", "main_pid"]
    );
    assert_eq!(
        old.triggered_by.as_deref(),
        Some("nginx.socket nginx.timer")
    );
    Ok(())
}

#[test]
fn monitor_paths_and_gaps() -> Test {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    fs::create_dir(root.join("nginx.service"))?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(root, root.join("alias"))?;
    for path in [
        "/",
        "//nginx.service",
        "../nginx.service",
        "/../nginx.service",
        "/alias/nginx.service",
        "/other.service",
    ] {
        assert!(cgroup::group(root, path, "nginx.service").is_none());
    }
    let mut sample = Sample::default();
    sample.collect(show::parse(SHOW)?, root, root, Instant::now());
    assert!(sample.metrics.is_empty());
    assert!(!sample.gaps.is_empty());
    fs::write(root.join("io.stat"), "")?;
    cgroup::metrics(&mut sample, root);
    assert!(sample.metrics.is_empty());
    assert!(sample.gaps.contains("io_read_bytes"));
    Ok(())
}

#[test]
fn monitor_counter_jump_and_reset() -> Test {
    let first = show::parse(SHOW)?;
    let restarted = show::parse(&SHOW.replace("NRestarts=0", "NRestarts=4"))?;
    let mut sample = Sample {
        state: Some(restarted),
        ..Sample::default()
    };
    sample.compare(&first);
    assert!(
        sample
            .gaps
            .contains("multiple automatic restarts between snapshots")
    );
    let mut reset = Sample {
        state: Some(first),
        ..Sample::default()
    };
    reset.compare(sample.state.as_ref().ok_or("state missing")?);
    assert!(reset.gaps.contains("restart counter reset"));
    Ok(())
}

#[test]
fn monitor_samples_subgroups_and_withholds_on_loss() -> Test {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let dir = root.join("system.slice/nginx.service");
    fs::create_dir_all(dir.join("worker"))?;
    for (name, data) in [
        ("cgroup.procs", "55\n"),
        ("worker/cgroup.procs", "56\n"),
        ("memory.current", "1000"),
        ("memory.peak", "2000"),
        ("memory.swap.current", "0"),
        ("memory.events", "oom 0\noom_kill 0\nhigh 0\nmax 0"),
        ("cpu.stat", "usage_usec 700\nthrottled_usec 0"),
        ("pids.current", "3"),
        ("io.stat", "8:1 rbytes=10 wbytes=5\n8:2 wbytes=4 rbytes=2"),
        ("memory.pressure", "some avg10=0.00 total=0"),
        ("cpu.pressure", "some avg10=0.34 total=24"),
        ("io.pressure", "some avg10=0.34 total=10"),
    ] {
        fs::write(dir.join(name), data)?;
    }
    for (pid, suffix) in [("55", ""), ("56", "/worker")] {
        let process = root.join(pid);
        fs::create_dir_all(process.join("fd"))?;
        fs::write(process.join("fd/0"), "")?;
        fs::write(
            process.join("cgroup"),
            format!("0::/system.slice/nginx.service{suffix}\n"),
        )?;
    }
    let mut samples = Vec::new();
    for _ in 0..10 {
        let mut sample = Sample::default();
        sample.collect(
            show::parse(SHOW)?,
            root,
            root,
            Instant::now() + Duration::from_secs(1),
        );
        assert!(sample.gaps.is_empty());
        assert_eq!(sample.members.get(&56), Some(&Some(1)));
        assert_eq!(sample.metrics.get("io_read_bytes"), Some(&12));
        assert_eq!(sample.metrics.get("cpu_pressure_some_us"), Some(&24));
        samples.push(sample);
    }
    let args = Cli::try_parse_from(["monitor", "--unit", "nginx.service", "--json"])?;
    let render = |data: &[Sample]| serde_json::to_string(&report::Report::new(&args.monitor, data));
    assert!(render(&samples)?.contains("MemoryMax=4000"));
    assert!(render(&samples)?.contains("TasksMax=32"));
    fs::write(root.join("56/cgroup"), "0::/other.service")?;
    fs::write(dir.join("io.stat"), "bad")?;
    let mut lost = Sample::default();
    lost.collect(
        show::parse(SHOW)?,
        root,
        root,
        Instant::now() + Duration::from_secs(1),
    );
    assert_eq!(lost.members.get(&56), Some(&None));
    assert!(lost.gaps.contains("io_read_bytes"));
    samples.push(lost);
    assert!(render(&samples)?.contains("Numeric limits withheld"));
    Ok(())
}

#[test]
fn monitor_subprocess_deadline_and_size() {
    let start = Instant::now();
    let result = show::output(
        Command::new("sleep").arg("5"),
        start + Duration::from_millis(50),
    );
    assert_eq!(result.as_deref(), Err(&"systemctl show timed out"));
    assert!(start.elapsed() < Duration::from_secs(3));
    let result = show::output(
        Command::new("echo").arg("x".repeat(20_000)),
        Instant::now() + Duration::from_secs(2),
    );
    assert_eq!(result.as_deref(), Err(&"oversized systemctl output"));
}
