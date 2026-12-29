//! guardian CLI.
//!
//!   guardian eval --engine wine --format pe --arch i386 \
//!       --path /opt/app/run.exe [--cap display --cap network] \
//!       [--audit audit.log] [--ask-door]
//!   guardian verify-audit <audit.log>
//!
//! `eval` prints the verdict JSON on stdout; with `--ask-door` and an
//! ask verdict it also prints the ask-door event JSON (one line each).
//! `--warn-door` is accepted as a deprecated alias for `--ask-door`.
//! Exit codes: allow 0, ask 2, deny 3, usage 64, io error 1.

use guardian::{ask_door_event_json, audit_append, audit_verify, evaluate, verdict_json, Request};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "\
usage:
  guardian eval --engine <e> --format <f> --arch <a> --path <abs-path>
                [--cap <capability>]...
                [--audit <file>] [--ask-door]
  guardian verify-audit <file>
capabilities: fs-read-home fs-write-home fs-read-system network
              spawn-process clipboard display audio devices
engines: native(elf/x86_64|i386) wine(pe/x86_64|i386-WoW64)
         darling(macho/x86_64|i386) dos(mz-dos|com/none)
         later/not approvable (always deny): qemu wasm
exit: allow 0, ask 2, deny 3, usage 64";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("eval") => eval(&args[1..]),
        Some("verify-audit") => match args.get(1) {
            Some(file) => match audit_verify(Path::new(file)) {
                Ok(n) => {
                    println!("audit ok: {n} entries, chain intact");
                    ExitCode::from(0)
                }
                Err(e) => {
                    eprintln!("audit FAILED: {e}");
                    ExitCode::from(1)
                }
            },
            None => usage(),
        },
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(64)
}

fn eval(args: &[String]) -> ExitCode {
    let (mut engine, mut format, mut arch, mut path) = (None, None, None, None);
    let mut caps: Vec<String> = Vec::new();
    let mut audit: Option<String> = None;
    let mut ask_door = false;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let mut take = |slot: &mut Option<String>| -> bool {
            match args.get(i + 1) {
                Some(v) => {
                    *slot = Some(v.clone());
                    i += 2;
                    true
                }
                None => false,
            }
        };
        let ok = match flag {
            "--engine" => take(&mut engine),
            "--format" => take(&mut format),
            "--arch" => take(&mut arch),
            "--path" => take(&mut path),
            "--audit" => take(&mut audit),
            "--cap" => match args.get(i + 1) {
                Some(v) => {
                    caps.push(v.clone());
                    i += 2;
                    true
                }
                None => false,
            },
            // --warn-door: deprecated alias, same ask-door event.
            "--ask-door" | "--warn-door" => {
                ask_door = true;
                i += 1;
                true
            }
            _ => false,
        };
        if !ok {
            eprintln!("bad or incomplete flag: {flag}");
            return usage();
        }
    }
    let (Some(engine), Some(format), Some(arch), Some(path)) = (engine, format, arch, path) else {
        eprintln!("eval requires --engine --format --arch --path");
        return usage();
    };
    let cap_refs: Vec<&str> = caps.iter().map(String::as_str).collect();
    let req = Request::new(&engine, &format, &arch, &path, &cap_refs);
    let verdict = evaluate(&req);
    let json = verdict_json(&req, &verdict);
    println!("{json}");
    if ask_door {
        if let Some(event) = ask_door_event_json(&req, &verdict) {
            println!("{event}");
        }
    }
    if let Some(file) = audit {
        if let Err(e) = audit_append(Path::new(&file), &json) {
            eprintln!("audit append failed: {e}");
            return ExitCode::from(1);
        }
    }
    ExitCode::from(verdict.decision.exit_code() as u8)
}
