//! Shell-completion and man-page generation for the CLI.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use clap::{CommandFactory, ValueEnum};
use sysdhardener_core::{Error, ProcessOutcome};

use crate::cli::Cli;

/// Supported shell targets for completion generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    /// Bourne-again shell.
    Bash,
    /// Z shell.
    Zsh,
    /// Friendly interactive shell.
    Fish,
    /// `PowerShell`.
    Powershell,
    /// Elvish shell.
    Elvish,
}

impl CompletionShell {
    const fn to_clap(self) -> clap_complete::Shell {
        match self {
            Self::Bash => clap_complete::Shell::Bash,
            Self::Zsh => clap_complete::Shell::Zsh,
            Self::Fish => clap_complete::Shell::Fish,
            Self::Powershell => clap_complete::Shell::PowerShell,
            Self::Elvish => clap_complete::Shell::Elvish,
        }
    }
}

/// Arguments for `sysdhardener completions`.
#[derive(Debug, clap::Args)]
pub struct CompletionsArgs {
    /// Target shell.
    #[arg(value_name = "SHELL", value_enum)]
    pub shell: CompletionShell,
}

/// Arguments for `sysdhardener man`.
#[derive(Debug, clap::Args)]
pub struct ManArgs {
    /// Write root and subcommand man pages into this directory instead of stdout.
    #[arg(long = "output-dir", value_name = "DIR")]
    pub output_dir: Option<PathBuf>,
}

pub fn write_stdout(bytes: &[u8]) -> ProcessOutcome {
    let mut stdout = std::io::stdout().lock();
    match stdout.write_all(bytes) {
        Ok(()) => ProcessOutcome::Success,
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => ProcessOutcome::Success,
        Err(error) => ProcessOutcome::ProcessingFailed(Error::Io {
            context: format!("cannot write stdout: {error}"),
        }),
    }
}

/// Run one `completions` invocation.
#[must_use]
pub fn run_completions(args: &CompletionsArgs) -> ProcessOutcome {
    let mut command = Cli::command();
    let mut buffer = Vec::new();
    clap_complete::generate(
        args.shell.to_clap(),
        &mut command,
        "sysdhardener",
        &mut buffer,
    );
    write_stdout(&buffer)
}

fn render_page(command: &clap::Command) -> Result<Vec<u8>, String> {
    let man = clap_mangen::Man::new(command.clone());
    let mut buffer = Vec::new();
    man.render(&mut buffer)
        .map_err(|error| format!("cannot render man page: {error}"))?;
    Ok(buffer)
}

fn page_name(prefix: &str, command: &clap::Command) -> String {
    if prefix.is_empty() {
        format!("{}.1", command.get_name())
    } else {
        format!("{prefix}-{}.1", command.get_name())
    }
}

fn write_pages(command: &clap::Command, dir: &Path, prefix: &str) -> Result<(), ProcessOutcome> {
    let page = render_page(command)
        .map_err(|message| ProcessOutcome::ProcessingFailed(Error::Io { context: message }))?;
    let path = dir.join(page_name(prefix, command));
    sysdhardener_core::write_private_atomic(&path, &page).map_err(|error| {
        ProcessOutcome::ProcessingFailed(Error::Io {
            context: format!("cannot write {}: {error}", path.display()),
        })
    })?;
    for subcommand in command.get_subcommands() {
        if subcommand.is_hide_set() {
            continue;
        }
        let child_prefix = if prefix.is_empty() {
            command.get_name().to_owned()
        } else {
            format!("{prefix}-{}", command.get_name())
        };
        write_pages(subcommand, dir, &child_prefix)?;
    }
    Ok(())
}

/// Run one `man` invocation.
#[must_use]
pub fn run_man(args: &ManArgs) -> ProcessOutcome {
    let command = Cli::command();
    if let Some(dir) = &args.output_dir {
        if let Err(error) = std::fs::create_dir_all(dir) {
            return ProcessOutcome::ProcessingFailed(Error::Io {
                context: format!("cannot create man output dir {}: {error}", dir.display()),
            });
        }
        return match write_pages(&command, dir, "") {
            Ok(()) => ProcessOutcome::Success,
            Err(outcome) => outcome,
        };
    }
    let page = match render_page(&command) {
        Ok(page) => page,
        Err(message) => {
            return ProcessOutcome::ProcessingFailed(Error::Io { context: message });
        }
    };
    write_stdout(&page)
}
