//! guardian CLI.
//!
//!   guardian eval --engine wine --format pe --arch i386 \
//!       --path /opt/app/run.exe [--cap display --cap network] \
//!       [--audit audit.log] [--ask-door] \
//!       [--binary-hash <hex> --remembered-store <file>]
//!   guardian remember --remembered-store <file> --engine wine \
//!       --binary-hash <hex> --cap network --decision allow|deny \
//!       [--ttl-days <n> | --expires-unix <n>]
//!   guardian list-remembered <file>
//!   guardian revoke-remembered <file> --binary-hash <hex> \
//!       [--engine <e>] [--cap <capability>]
//!   guardian verify-audit <audit.log>
//!
//! `eval` prints the verdict JSON on stdout; with `--ask-door` and an
//! ask verdict it also prints the ask-door event JSON (one line each).
//! `--warn-door` is accepted as a deprecated alias for `--ask-door`.
//! The remembered store is consulted only when both `--binary-hash`
//! and `--remembered-store` are passed (no ambient state); it can
//! resolve `ask` caps only, never a hard deny or qemu/wasm.
//! Exit codes: allow 0, ask 2, deny 3, usage 64, io error 1.
//! Headless: verdicts and ask-door JSON are rendered by the desktop
//! UI, which collects the user's decision.

use guardian::{
    ask_door_event_json, audit_append, audit_verify, evaluate_remembered, remember_decision,
    revoke_remembered, verdict_json, Capability, Decision, RememberedStore, Request,
};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "\
usage:
  guardian eval --engine <e> --format <f> --arch <a> --path <abs-path>
                [--cap <capability>]...
                [--audit <file>] [--ask-door]
                [--binary-hash <hex> --remembered-store <file>]
  guardian remember --remembered-store <file> --engine <e>
                --binary-hash <hex> --cap <capability>
                --decision allow|deny [--ttl-days <n>|--expires-unix <n>]
  guardian list-remembered <file>
  guardian revoke-remembered <file> --binary-hash <hex>
                [--engine <e>] [--cap <capability>]
  guardian verify-audit <file>
capabilities: fs-read-home fs-write-home fs-read-system network
              spawn-process clipboard display audio devices
engines: native(elf/x86_64|i386) wine(pe/x86_64|i386-WoW64)
         darling(macho/x86_64|i386) dos(mz-dos|com/none)
         later/not approvable (always deny): qemu wasm
exit: allow 0, ask 2, deny 3, usage 64";

/// CLI entry point: parse arguments, dispatch, set the exit code. Headless; output is consumed by the launcher and GUI.
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("eval") => eval(&args[1..]),
        Some("remember") => remember(&args[1..]),
        Some("list-remembered") => match args.get(1) {
            Some(file) => list_remembered(file),
            None => usage(),
        },
        Some("revoke-remembered") => revoke(&args[1..]),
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

/// Print usage to stderr and return the usage exit code.
fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(64)
}

/// Run the `eval` subcommand: evaluate policy and emit the verdict/ask-door JSON for the desktop UI.
fn eval(args: &[String]) -> ExitCode {
    let (mut engine, mut format, mut arch, mut path) = (None, None, None, None);
    let mut caps: Vec<String> = Vec::new();
    let mut audit: Option<String> = None;
    let mut binary_hash: Option<String> = None;
    let mut remembered_store: Option<String> = None;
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
            "--binary-hash" => take(&mut binary_hash),
            "--remembered-store" => take(&mut remembered_store),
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
    if binary_hash.is_some() != remembered_store.is_some() {
        eprintln!("--binary-hash and --remembered-store must be passed together");
        return usage();
    }
    let cap_refs: Vec<&str> = caps.iter().map(String::as_str).collect();
    let req = Request::new(&engine, &format, &arch, &path, &cap_refs);
    let verdict = evaluate_remembered(
        &req,
        binary_hash.as_deref(),
        remembered_store.as_deref().map(Path::new),
    );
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

/// Print warnings to stderr, one per line.
fn report_warnings(warnings: &[String]) {
    for w in warnings {
        eprintln!("warning: {w}");
    }
}

/// Parse `--flag value` pairs into (flag, value); None on bad shape.
fn flag_pairs(args: &[String]) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let (flag, value) = (args.get(i)?, args.get(i + 1)?);
        if !flag.starts_with("--") {
            return None;
        }
        out.push((flag.clone(), value.clone()));
        i += 2;
    }
    Some(out)
}

/// Value of a `--flag value` pair, when present.
fn flag<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(f, _)| f == name)
        .map(|(_, v)| v.as_str())
}

/// Run the `remember` subcommand: store a remembered decision.
fn remember(args: &[String]) -> ExitCode {
    let Some(pairs) = flag_pairs(args) else {
        return usage();
    };
    let (Some(store), Some(engine), Some(hash), Some(cap_s), Some(decision_s)) = (
        flag(&pairs, "--remembered-store"),
        flag(&pairs, "--engine"),
        flag(&pairs, "--binary-hash"),
        flag(&pairs, "--cap"),
        flag(&pairs, "--decision"),
    ) else {
        eprintln!("remember requires --remembered-store --engine --binary-hash --cap --decision");
        return usage();
    };
    let Some(cap) = Capability::parse(cap_s) else {
        eprintln!("unknown capability: {cap_s}");
        return usage();
    };
    let decision = match decision_s {
        "allow" => Decision::Allow,
        "deny" => Decision::Deny,
        _ => {
            eprintln!("--decision must be allow or deny");
            return usage();
        }
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let expires = match (flag(&pairs, "--ttl-days"), flag(&pairs, "--expires-unix")) {
        (Some(days), None) => match days.parse::<u64>() {
            Ok(d) if d > 0 => now + d * 86_400,
            _ => {
                eprintln!("--ttl-days must be a positive integer");
                return usage();
            }
        },
        (None, Some(ts)) => match ts.parse::<u64>() {
            Ok(t) => t,
            Err(_) => {
                eprintln!("--expires-unix must be an integer");
                return usage();
            }
        },
        (None, None) => 0, // never; no default TTL (held, the maintainers' call)
        (Some(_), Some(_)) => {
            eprintln!("--ttl-days and --expires-unix are mutually exclusive");
            return usage();
        }
    };
    match remember_decision(Path::new(store), engine, hash, cap, decision, expires) {
        Ok(warnings) => {
            report_warnings(&warnings);
            println!(
                "remembered {} {} for {engine} hash:{}",
                decision.as_str(),
                cap.as_str(),
                hash.trim_start_matches("hash:").to_ascii_lowercase()
            );
            ExitCode::from(0)
        }
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
            eprintln!("refused: {e}");
            ExitCode::from(64)
        }
        Err(e) => {
            eprintln!("remember failed: {e}");
            ExitCode::from(1)
        }
    }
}

/// Run the remembered-decisions listing for the UI/CLI.
fn list_remembered(file: &str) -> ExitCode {
    let (store, warnings) = RememberedStore::load(Path::new(file));
    report_warnings(&warnings);
    for e in store.entries() {
        println!(
            "{}\thash:{}\t{}\t{}\tcreated={}\texpires={}",
            e.engine,
            e.binary_hash,
            e.capability.as_str(),
            e.decision.as_str(),
            e.created_unix,
            if e.expires_unix == 0 {
                "never".to_string()
            } else {
                e.expires_unix.to_string()
            }
        );
    }
    println!("{} remembered decision(s)", store.len());
    ExitCode::from(0)
}

/// Run the `revoke` subcommand: remove remembered decisions.
fn revoke(args: &[String]) -> ExitCode {
    let Some(file) = args.first() else {
        return usage();
    };
    let Some(pairs) = flag_pairs(&args[1..]) else {
        return usage();
    };
    let Some(hash) = flag(&pairs, "--binary-hash") else {
        eprintln!("revoke-remembered requires --binary-hash");
        return usage();
    };
    let cap = match flag(&pairs, "--cap") {
        Some(c) => match Capability::parse(c) {
            Some(cap) => Some(cap),
            None => {
                eprintln!("unknown capability: {c}");
                return usage();
            }
        },
        None => None,
    };
    match revoke_remembered(Path::new(file), flag(&pairs, "--engine"), hash, cap) {
        Ok((0, warnings)) => {
            report_warnings(&warnings);
            eprintln!("no remembered decision matched; nothing revoked");
            ExitCode::from(1)
        }
        Ok((n, warnings)) => {
            report_warnings(&warnings);
            println!("revoked {n} remembered decision(s)");
            ExitCode::from(0)
        }
        Err(e) => {
            eprintln!("revoke failed: {e}");
            ExitCode::from(1)
        }
    }
}
