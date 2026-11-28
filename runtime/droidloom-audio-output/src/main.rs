fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 2 || args[1] != "--production" {
        eprintln!("droidloom-audio-output requires its fixed --production entrypoint");
        return std::process::ExitCode::from(2);
    }
    match droidloom_audio_output::production::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("original audio output owner terminated: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
