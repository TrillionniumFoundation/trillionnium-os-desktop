//! Build the cell entry without a host ELF interpreter. CP3A supplies Bionic;
//! its root must not need an injected host loader to execute the host facade.
use std::{path::Path, process::Command};

fn cargo_command(source: &Path, target: &Path, jobs: usize) -> Command {
    let mut command = Command::new("cargo");
    command
        .current_dir(source)
        .env("CARGO_TARGET_DIR", target)
        .args(["rustc", "--locked", "--release", "--jobs"])
        .arg(jobs.to_string())
        .args([
            "-p",
            "droidloom-supervisor",
            "--bin",
            "droidloom-container-entry",
        ]);
    command
}

fn static_entry(mut command: Command) -> Command {
    command.args(["--", "-C", "target-feature=+crt-static"]);
    command
}

pub fn command(source: &Path, target: &Path, jobs: usize) -> Command {
    static_entry(cargo_command(source, target, jobs))
}

pub(super) fn command_with_audio_inputs(
    source: &Path,
    target: &Path,
    jobs: usize,
    inputs: &crate::audio_build_inputs::AudioBuildInputs,
) -> crate::util::Result<Command> {
    let mut command = cargo_command(source, target, jobs);
    inputs.configure(&mut command)?;
    Ok(static_entry(command))
}
