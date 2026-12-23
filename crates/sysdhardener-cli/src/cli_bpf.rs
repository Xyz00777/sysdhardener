//! Clap argument behavior for `bpf-observe`.

use std::path::PathBuf;

use crate::tracing_init::Verbosity;

impl crate::bpf_observe::BpfObserveArgs {
    /// Business-level sink validation (mirrors the other commands).
    pub(crate) fn validate(&self) -> Result<(), String> {
        crate::cli::validate_target_systemd_version(self.target_systemd_version)?;
        crate::sinks_select::validate_sink_selection(
            self.no_detailed,
            self.no_concise,
            self.emit_config,
            self.json.as_deref(),
            self.capture_fixture.as_deref(),
            &self.output_dir,
        )?;
        self.seccomp.validate()
    }

    /// Return the resolved trace file path.
    #[must_use]
    pub(crate) fn trace_file_path(&self, verbosity: Verbosity) -> Option<PathBuf> {
        self.trace_file.clone().or_else(|| {
            (verbosity == Verbosity::Trace).then(|| self.output_dir.join("raw-events.log"))
        })
    }

    /// Resolve the verbosity dial.
    #[must_use]
    pub(crate) fn verbosity(&self) -> (Verbosity, Option<&str>) {
        self.verbose
            .first()
            .map_or((Verbosity::Default, None), |raw| {
                crate::tracing_init::parse_verbosity(raw.as_str())
            })
    }
}
