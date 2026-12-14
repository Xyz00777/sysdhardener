//! Atomic file sink for captured fixtures.

use std::path::PathBuf;

use crate::atomic_write::write_bytes;
use crate::error::Error;
use crate::fixture::Fixture;
use crate::fixture_serialize::serialize_fixture_v2;
use crate::ports::OutputSink;

/// Writes a v2 fixture capture with the same atomic `0600` contract as
/// every other artifact sink.
#[derive(Debug)]
pub struct FixtureFileSink {
    path: PathBuf,
    bytes: Vec<u8>,
}

impl FixtureFileSink {
    /// Build a capture sink, serializing the fixture immediately.
    ///
    /// # Errors
    /// Returns the typed serialization error from
    /// [`serialize_fixture_v2`].
    pub fn new(path: &std::path::Path, fixture: &Fixture) -> Result<Self, Error> {
        Ok(Self {
            path: path.to_path_buf(),
            bytes: serialize_fixture_v2(fixture)?,
        })
    }
}

impl OutputSink for FixtureFileSink {
    fn write(&self) -> Result<(), Error> {
        write_bytes(&self.path, "fixture", &self.bytes)
    }

    fn name(&self) -> &'static str {
        "fixture"
    }

    fn destination(&self) -> PathBuf {
        self.path.clone()
    }
}
