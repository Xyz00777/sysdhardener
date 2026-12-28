//! Filesystem access event model and parser.

use crate::filesystem_type_map::map_fstype;
use crate::fixture::EventOutcome;

/// Whether a captured device node is character or block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    /// Character device.
    Char,
    /// Block device.
    Block,
}

impl DeviceKind {
    /// Stable wire/diagnostic tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Char => "char",
            Self::Block => "block",
        }
    }

    fn parse(tag: &str) -> Option<Self> {
        match tag {
            "char" => Some(Self::Char),
            "block" => Some(Self::Block),
            _ => None,
        }
    }
}

/// Captured device-node identity (kind + major/minor numbers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceIdentity {
    kind: DeviceKind,
    major: u32,
    minor: u32,
}

impl DeviceIdentity {
    /// Construct a device identity.
    #[must_use]
    pub const fn new(kind: DeviceKind, major: u32, minor: u32) -> Self {
        Self { kind, major, minor }
    }

    /// Character/block kind.
    #[must_use]
    pub const fn kind(self) -> DeviceKind {
        self.kind
    }

    /// Device major number.
    #[must_use]
    pub const fn major(self) -> u32 {
        self.major
    }

    /// Device minor number.
    #[must_use]
    pub const fn minor(self) -> u32 {
        self.minor
    }
}

/// An observed filesystem access event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsAccessEvent {
    path: String,
    is_write: bool,
    outcome: EventOutcome,
    device: Option<DeviceIdentity>,
    umask: Option<u32>,
    pid: Option<i32>,
    filesystem_type: Option<&'static str>,
}

impl FsAccessEvent {
    /// Construct a new filesystem access event.
    #[must_use]
    pub fn new(path: impl Into<String>, is_write: bool, outcome: EventOutcome) -> Self {
        Self {
            path: crate::path_norm::normalize_path_str(&path.into()),
            is_write,
            outcome,
            device: None,
            umask: None,
            pid: None,
            filesystem_type: None,
        }
    }

    /// Attach captured device-node identity metadata.
    #[must_use]
    pub const fn with_device(mut self, device: DeviceIdentity) -> Self {
        self.device = Some(device);
        self
    }

    /// Attach the observed process umask for this access.
    #[must_use]
    pub const fn with_umask(mut self, umask: u32) -> Self {
        self.umask = Some(umask);
        self
    }

    /// Attach the producing process PID, when known.
    #[must_use]
    pub const fn with_pid(mut self, pid: i32) -> Self {
        self.pid = Some(pid);
        self
    }

    /// Attach a known filesystem-type name.
    #[must_use]
    pub const fn with_filesystem_type(mut self, filesystem_type: &'static str) -> Self {
        self.filesystem_type = Some(filesystem_type);
        self
    }

    /// The accessed filesystem path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Whether this access was a write operation.
    #[must_use]
    pub const fn is_write(&self) -> bool {
        self.is_write
    }

    /// The outcome of the access syscall.
    #[must_use]
    pub const fn outcome(&self) -> EventOutcome {
        self.outcome
    }

    /// Captured device identity, when the path was a character/block device
    /// and the observer/fixture supplied major/minor metadata.
    #[must_use]
    pub const fn device(&self) -> Option<DeviceIdentity> {
        self.device
    }

    /// Captured process umask for this access, when available.
    #[must_use]
    pub const fn umask(&self) -> Option<u32> {
        self.umask
    }

    /// Producing process PID, when known.
    #[must_use]
    pub const fn pid(&self) -> Option<i32> {
        self.pid
    }

    /// Captured filesystem type name, when metadata was available.
    #[must_use]
    pub const fn filesystem_type(&self) -> Option<&'static str> {
        self.filesystem_type
    }
}

/// Aggregator of filesystem access events observed during trace.
#[derive(Debug, Clone, Default)]
pub struct FsAggregator {
    events: Vec<FsAccessEvent>,
}

impl FsAggregator {
    /// Construct a new empty aggregator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an observed access event.
    pub fn record(&mut self, event: FsAccessEvent) {
        self.events.push(event);
    }

    /// Slice of all recorded events.
    #[must_use]
    pub fn events(&self) -> &[FsAccessEvent] {
        &self.events
    }

    /// Build an aggregator from observed events by extracting filesystem evidence.
    #[must_use]
    pub fn from_events(events: &[crate::ObservedEvent]) -> Self {
        let mut agg = Self::new();
        for event in events {
            if let Some(fs_event) = parse_fs_event(event) {
                agg.record(fs_event);
            }
        }
        agg
    }
}

struct MetadataTokens {
    device_kind: Option<DeviceKind>,
    device_major: Option<u32>,
    device_minor: Option<u32>,
    umask: Option<u32>,
    filesystem_type: Option<&'static str>,
}

impl MetadataTokens {
    fn parse(tail: &str) -> Self {
        let mut tokens = Self {
            device_kind: None,
            device_major: None,
            device_minor: None,
            umask: None,
            filesystem_type: None,
        };
        for token in tail.split_whitespace().skip(1) {
            if let Some(value) = token.strip_prefix("umask=") {
                tokens.umask = u32::from_str_radix(value, 8)
                    .ok()
                    .filter(|mask| *mask <= 0o7777);
            } else if let Some(value) = token.strip_prefix("dev_kind=") {
                tokens.device_kind = DeviceKind::parse(value);
            } else if let Some(value) = token.strip_prefix("dev_major=") {
                tokens.device_major = value.parse::<u32>().ok();
            } else if let Some(value) = token.strip_prefix("dev_minor=") {
                tokens.device_minor = value.parse::<u32>().ok();
            } else if let Some(value) = token.strip_prefix("fstype=") {
                tokens.filesystem_type = map_fstype(value);
            }
        }
        tokens
    }

    fn device(&self) -> Option<DeviceIdentity> {
        Some(DeviceIdentity::new(
            self.device_kind?,
            self.device_major?,
            self.device_minor?,
        ))
    }
}

fn parse_fs_event(event: &crate::ObservedEvent) -> Option<FsAccessEvent> {
    let args = event.args();
    let path_start = if args.starts_with("path=") {
        Some(0)
    } else {
        args.find(" path=").map(|i| i + 1)
    }?;
    let after_path = args.get(path_start + 5..)?;
    let (path_str, is_write, metadata_tail) = after_path.rfind(" write=").map_or_else(
        || {
            (
                after_path.split_whitespace().next().unwrap_or(after_path),
                false,
                "",
            )
        },
        |write_idx| {
            let p = after_path.get(..write_idx).unwrap_or(after_path);
            let tail = after_path.get(write_idx + 7..).unwrap_or("");
            let is_write = tail.starts_with("true");
            (p, is_write, tail)
        },
    );
    if path_str.is_empty() {
        return None;
    }
    let metadata = MetadataTokens::parse(metadata_tail);
    let mut fs_event = FsAccessEvent::new(path_str, is_write, event.outcome());
    if let Some(device) = metadata.device() {
        fs_event = fs_event.with_device(device);
    }
    if let Some(umask) = metadata.umask {
        fs_event = fs_event.with_umask(umask);
    }
    if let Some(pid) = event.pid() {
        fs_event = fs_event.with_pid(pid);
    }
    if let Some(filesystem_type) = metadata.filesystem_type {
        fs_event = fs_event.with_filesystem_type(filesystem_type);
    }
    Some(fs_event)
}
