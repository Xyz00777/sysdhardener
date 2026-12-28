//! One bounded, read-only manager snapshot.

use serde::Serialize;
use std::io::Read as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub(super) struct State {
    pub id: String,
    pub active: String,
    pub sub: String,
    pub invocation_id: Option<String>,
    pub main_pid: Option<u32>,
    pub control_pid: Option<u32>,
    pub control_group: Option<String>,
    pub n_restarts: Option<u64>,
    pub exec_start_monotonic_us: Option<u64>,
    pub triggered_by: Option<String>,
    pub service_type: Option<String>,
}

pub(super) fn service(name: &str) -> Result<String, &'static str> {
    let stem = name.strip_suffix(".service").unwrap_or_default();
    if name.len() > 255
        || stem.is_empty()
        || stem.starts_with(['-', '@'])
        || stem.ends_with('@')
        || !stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:@-".contains(&b))
    {
        return Err("expected a single concrete .service name (letters, digits, _ . : @ -)");
    }
    Ok(name.to_owned())
}

pub(super) fn query(unit: &str, deadline: Instant) -> Result<State, &'static str> {
    let path = ["/usr/bin/systemctl", "/run/current-system/sw/bin/systemctl"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .ok_or("systemctl unavailable in trusted system paths")?;
    let mut command = Command::new(path);
    command.env_clear().env("LC_ALL", "C").args([
        "--system", "--no-pager", "--no-ask-password", "show", "--all",
        "--property=Id,LoadState,ActiveState,SubState,InvocationID,MainPID,ControlPID,ControlGroup,NRestarts,ExecMainStartTimestampMonotonic,TriggeredBy,Type",
        "--", unit,
    ]);
    parse(&output(&mut command, deadline)?)
}

pub fn output(command: &mut Command, deadline: Instant) -> Result<String, &'static str> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "cannot launch systemctl")?;
    let result = (|| {
        let pipe = child.stdout.take().ok_or("missing systemctl pipe")?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .spawn(move || {
                let mut text = String::new();
                let read = pipe.take(16_385).read_to_string(&mut text);
                let _ = tx.send(read.map(|_| text));
            })
            .map_err(|_| "cannot start systemctl reader")?;
        let timeout = "systemctl show timed out";
        let data = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| timeout)?
            .map_err(|_| "cannot read systemctl output")?;
        if data.len() > 16_384 {
            return Err("oversized systemctl output");
        }
        loop {
            if let Some(status) = child.try_wait().map_err(|_| "cannot wait for systemctl")? {
                return status
                    .success()
                    .then_some(data)
                    .ok_or("systemctl show failed");
            }
            if Instant::now() >= deadline {
                return Err(timeout);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

pub(super) fn parse(text: &str) -> Result<State, &'static str> {
    let mut props = std::collections::BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line.split_once('=').ok_or("invalid systemctl line")?;
        if !value.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            || props.insert(key, value).is_some()
        {
            return Err("invalid or duplicate systemctl property");
        }
    }
    let get = |key| props.get(key).copied().filter(|v| !v.is_empty());
    if get("LoadState") != Some("loaded") {
        return Err("unit is not loaded");
    }
    let pid = |key| get(key)?.parse::<u32>().ok().filter(|p| *p > 0);
    Ok(State {
        id: service(get("Id").ok_or("missing Id")?)?,
        active: get("ActiveState").ok_or("missing ActiveState")?.to_owned(),
        sub: get("SubState").ok_or("missing SubState")?.to_owned(),
        invocation_id: get("InvocationID")
            .filter(|s| {
                s.len() == 32
                    && s.bytes().all(|b| b.is_ascii_hexdigit())
                    && s.contains(|c| c != '0')
            })
            .map(str::to_owned),
        main_pid: pid("MainPID"),
        control_pid: pid("ControlPID"),
        control_group: get("ControlGroup").map(str::to_owned),
        n_restarts: get("NRestarts").and_then(|v| v.parse().ok()),
        exec_start_monotonic_us: get("ExecMainStartTimestampMonotonic")
            .and_then(|v| v.parse().ok()),
        triggered_by: props.get("TriggeredBy").map(ToString::to_string),
        service_type: get("Type").map(str::to_owned),
    })
}
