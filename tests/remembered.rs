//! Remembered decisions store (M2): ask-caps only, per binary hash +
//! capability, never over a hard deny, never qemu/wasm.

use guardian::{
    ask_door_event_json, evaluate, evaluate_remembered, evaluate_remembered_at, remember_decision,
    revoke_remembered, Capability, Decision, RememberedStore, Request,
};
use std::path::PathBuf;

const HASH: &str = "0123456789abcdef";
const OTHER_HASH: &str = "fedcba9876543210";

fn req(engine: &str, format: &str, arch: &str, caps: &[&str]) -> Request {
    Request::new(engine, format, arch, "/opt/app/run.exe", caps)
}

fn temp_store(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "guardian-remembered-{}-{name}.tsv",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&p);
    p
}

#[test]
fn remember_allow_resolves_ask_and_persists() {
    let store = temp_store("allow");
    let r = req("wine", "pe", "x86_64", &["display", "network"]);
    assert_eq!(evaluate(&r).decision, Decision::Ask);

    let warnings = remember_decision(
        &store,
        "wine",
        HASH,
        Capability::Network,
        Decision::Allow,
        0,
    )
    .unwrap();
    assert!(warnings.is_empty());

    let v = evaluate_remembered(&r, Some(HASH), Some(&store));
    assert_eq!(v.decision, Decision::Allow, "{:?}", v.reasons);
    assert_eq!(v.verdict_for(Capability::Network), Some(Decision::Allow));
    assert!(v.reasons.iter().any(|x| x.contains("remembered allow")));
    // Resolved allow emits no ask-door event.
    assert!(ask_door_event_json(&r, &v).is_none());

    // On disk in documented v1 format; reload round-trips.
    let text = std::fs::read_to_string(&store).unwrap();
    assert!(text.contains(&format!("v1\twine\thash:{HASH}\tnetwork\tallow\t")));
    let (loaded, warnings) = RememberedStore::load(&store);
    assert!(warnings.is_empty() && loaded.len() == 1);
    // Atomic write left no temp file behind. Scoped to this store's
    // own tmp name: sibling tests save in parallel in the same dir.
    let dir = store.parent().unwrap();
    let own_tmp = format!(".guardian-remembered-{}-allow.tsv.tmp-", std::process::id());
    assert!(!std::fs::read_dir(dir).unwrap().any(|e| {
        let name = e.unwrap().file_name().to_string_lossy().into_owned();
        name.starts_with(&own_tmp)
    }));
    let _ = std::fs::remove_file(&store);
}

#[test]
fn remember_deny_resolves_ask_to_deny() {
    let store = temp_store("deny");
    remember_decision(&store, "wine", HASH, Capability::Network, Decision::Deny, 0).unwrap();
    let r = req("wine", "pe", "x86_64", &["display", "network"]);
    let v = evaluate_remembered(&r, Some(HASH), Some(&store));
    assert_eq!(v.decision, Decision::Deny);
    assert_eq!(v.verdict_for(Capability::Network), Some(Decision::Deny));
    assert_eq!(v.verdict_for(Capability::Display), Some(Decision::Allow));
    assert!(ask_door_event_json(&r, &v).is_none());

    // Upsert: re-remembering the same key replaces, not duplicates.
    remember_decision(
        &store,
        "wine",
        HASH,
        Capability::Network,
        Decision::Allow,
        0,
    )
    .unwrap();
    let (loaded, _) = RememberedStore::load(&store);
    assert_eq!(loaded.len(), 1);
    assert_eq!(
        evaluate_remembered(&r, Some(HASH), Some(&store)).decision,
        Decision::Allow
    );
    let _ = std::fs::remove_file(&store);
}

#[test]
fn hard_deny_and_qemu_wasm_are_never_rememberable_or_overridable() {
    let store = temp_store("hard");
    // Remember-time refusal: hard-deny caps, allow-default caps,
    // native (all allow), qemu, wasm, unknown engine, ask decision.
    for (engine, cap, decision) in [
        ("wine", Capability::SpawnProcess, Decision::Allow),
        ("wine", Capability::FsReadSystem, Decision::Allow),
        ("dos", Capability::SpawnProcess, Decision::Deny),
        ("wine", Capability::Display, Decision::Deny),
        ("native", Capability::Network, Decision::Deny),
        ("qemu", Capability::Network, Decision::Allow),
        ("wasm", Capability::Network, Decision::Allow),
        ("bogus", Capability::Network, Decision::Allow),
        ("wine", Capability::Network, Decision::Ask),
    ] {
        assert!(
            remember_decision(&store, engine, HASH, cap, decision, 0).is_err(),
            "{engine}/{cap:?}/{decision:?} must be refused"
        );
    }
    assert!(!store.exists(), "refusals must not create the store");

    // Hand-edited store trying to override hard deny + qemu: lines
    // are ignored with warnings, verdicts unchanged.
    std::fs::write(
        &store,
        format!(
            "v1\twine\thash:{HASH}\tspawn-process\tallow\t1\t0\n\
             v1\tqemu\thash:{HASH}\tnetwork\tallow\t1\t0\n\
             v1\twasm\thash:{HASH}\tnetwork\tallow\t1\t0\n"
        ),
    )
    .unwrap();
    let r = req("wine", "pe", "x86_64", &["network", "spawn-process"]);
    let v = evaluate_remembered(&r, Some(HASH), Some(&store));
    assert_eq!(v.decision, Decision::Deny);
    assert_eq!(
        v.verdict_for(Capability::SpawnProcess),
        Some(Decision::Deny)
    );
    assert_eq!(v.verdict_for(Capability::Network), Some(Decision::Ask));
    assert_eq!(
        v.reasons
            .iter()
            .filter(|x| x.contains("remembered-store line"))
            .count(),
        3,
        "{:?}",
        v.reasons
    );
    for (engine, format, arch) in [("qemu", "elf", "aarch64"), ("wasm", "wasm", "wasm32")] {
        let r = req(engine, format, arch, &["network"]);
        let v = evaluate_remembered(&r, Some(HASH), Some(&store));
        assert_eq!(v.decision, Decision::Deny, "{engine}");
        assert!(ask_door_event_json(&r, &v).is_none(), "{engine}");
    }
    // Structural deny (unknown cap) cannot be remembered away either.
    remember_decision(
        &store,
        "wine",
        HASH,
        Capability::Network,
        Decision::Allow,
        0,
    )
    .unwrap();
    let r = req("wine", "pe", "x86_64", &["network", "camera"]);
    assert_eq!(
        evaluate_remembered(&r, Some(HASH), Some(&store)).decision,
        Decision::Deny
    );
    let _ = std::fs::remove_file(&store);
}

#[test]
fn corrupt_store_is_ignored_and_reported_not_a_crash() {
    let store = temp_store("corrupt");
    std::fs::write(
        &store,
        format!(
            "garbage line\n\
             v1\twine\thash:nothex!!\tnetwork\tallow\t1\t0\n\
             v2\twine\thash:{HASH}\tnetwork\tallow\t1\t0\n\
             v1\twine\thash:{HASH}\tnetwork\tmaybe\t1\t0\n\
             v1\twine\thash:{HASH}\tclipboard\tallow\t100\t0\n"
        ),
    )
    .unwrap();
    let r = req("wine", "pe", "x86_64", &["network", "clipboard"]);
    let v = evaluate_remembered(&r, Some(HASH), Some(&store));
    // Valid line applies; corrupt ones only warn; network still asks.
    assert_eq!(v.verdict_for(Capability::Clipboard), Some(Decision::Allow));
    assert_eq!(v.verdict_for(Capability::Network), Some(Decision::Ask));
    assert_eq!(v.decision, Decision::Ask);
    assert_eq!(
        v.reasons
            .iter()
            .filter(|x| x.contains("remembered-store line"))
            .count(),
        4,
        "{:?}",
        v.reasons
    );

    // Wholly corrupt / non-UTF-8 / missing file: plain ask, no crash.
    std::fs::write(&store, [0xff, 0xfe, 0x00]).unwrap();
    let v = evaluate_remembered(&r, Some(HASH), Some(&store));
    assert_eq!(v.decision, Decision::Ask);
    assert!(v.reasons.iter().any(|x| x.contains("not valid UTF-8")));
    let _ = std::fs::remove_file(&store);
    let v = evaluate_remembered(&r, Some(HASH), Some(&store));
    assert_eq!(v.decision, Decision::Ask);
}

#[test]
fn revoke_removes_one_cap_or_whole_hash() {
    let store = temp_store("revoke");
    for cap in [Capability::Network, Capability::Clipboard] {
        remember_decision(&store, "wine", HASH, cap, Decision::Allow, 0).unwrap();
    }
    remember_decision(
        &store,
        "wine",
        OTHER_HASH,
        Capability::Network,
        Decision::Allow,
        0,
    )
    .unwrap();
    let r = req("wine", "pe", "x86_64", &["network", "clipboard"]);
    assert_eq!(
        evaluate_remembered(&r, Some(HASH), Some(&store)).decision,
        Decision::Allow
    );

    // Revoke one capability: that cap asks again, the other stays.
    let (removed, _) =
        revoke_remembered(&store, Some("wine"), HASH, Some(Capability::Network)).unwrap();
    assert_eq!(removed, 1);
    let v = evaluate_remembered(&r, Some(HASH), Some(&store));
    assert_eq!(v.decision, Decision::Ask);
    assert_eq!(v.verdict_for(Capability::Network), Some(Decision::Ask));
    assert_eq!(v.verdict_for(Capability::Clipboard), Some(Decision::Allow));

    // Revoke the whole hash; the other binary is untouched.
    let (removed, _) = revoke_remembered(&store, None, HASH, None).unwrap();
    assert_eq!(removed, 1);
    assert_eq!(
        evaluate_remembered(&r, Some(HASH), Some(&store)).decision,
        Decision::Ask
    );
    let (loaded, _) = RememberedStore::load(&store);
    assert_eq!(loaded.len(), 1);
    // Revoking nothing is a clean 0, not an error.
    assert_eq!(revoke_remembered(&store, None, HASH, None).unwrap().0, 0);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn hash_or_engine_mismatch_asks_again_and_no_ambient_store() {
    let store = temp_store("mismatch");
    remember_decision(
        &store,
        "wine",
        HASH,
        Capability::Network,
        Decision::Allow,
        0,
    )
    .unwrap();
    let r = req("wine", "pe", "x86_64", &["network"]);
    // Different binary (new version/hash): ask again.
    assert_eq!(
        evaluate_remembered(&r, Some(OTHER_HASH), Some(&store)).decision,
        Decision::Ask
    );
    // Same hash, different engine: grant does not leak across engines.
    let d = Request::new("darling", "macho", "x86_64", "/opt/app/run", &["network"]);
    assert_eq!(
        evaluate_remembered(&d, Some(HASH), Some(&store)).decision,
        Decision::Ask
    );
    // No store path or no hash passed: store never consulted.
    assert_eq!(
        evaluate_remembered(&r, Some(HASH), None).decision,
        Decision::Ask
    );
    assert_eq!(
        evaluate_remembered(&r, None, Some(&store)).decision,
        Decision::Ask
    );
    assert_eq!(evaluate(&r).decision, Decision::Ask);
    // Invalid hash: not consulted, reported, still ask.
    let v = evaluate_remembered(&r, Some("xyz"), Some(&store));
    assert_eq!(v.decision, Decision::Ask);
    assert!(v.reasons.iter().any(|x| x.contains("invalid binary hash")));
    // Uppercase / hash:-prefixed spellings normalise to the same key.
    assert_eq!(
        evaluate_remembered(&r, Some("hash:0123456789ABCDEF"), Some(&store)).decision,
        Decision::Allow
    );
    let _ = std::fs::remove_file(&store);
}

#[test]
fn expired_entry_asks_again_unexpired_applies() {
    let store = temp_store("expiry");
    std::fs::write(
        &store,
        format!("v1\twine\thash:{HASH}\tnetwork\tallow\t1000\t2000\n"),
    )
    .unwrap();
    let r = req("wine", "pe", "x86_64", &["network"]);
    assert_eq!(
        evaluate_remembered_at(&r, Some(HASH), Some(&store), 1999).decision,
        Decision::Allow
    );
    let v = evaluate_remembered_at(&r, Some(HASH), Some(&store), 2000);
    assert_eq!(v.decision, Decision::Ask);
    assert!(v.reasons.iter().any(|x| x.contains("expired")));
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cli_remember_eval_list_revoke_round_trip() {
    let store = temp_store("cli");
    let bin = env!("CARGO_BIN_EXE_guardian");
    let run = |args: &[&str]| {
        let out = std::process::Command::new(bin).args(args).output().unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let store_s = store.to_str().unwrap();
    let eval_args = [
        "eval",
        "--engine",
        "wine",
        "--format",
        "pe",
        "--arch",
        "x86_64",
        "--path",
        "/opt/app/run.exe",
        "--cap",
        "network",
        "--binary-hash",
        HASH,
        "--remembered-store",
        store_s,
    ];
    assert_eq!(run(&eval_args).0, 2, "ask before remembering");
    let (code, out, _) = run(&[
        "remember",
        "--remembered-store",
        store_s,
        "--engine",
        "wine",
        "--binary-hash",
        HASH,
        "--cap",
        "network",
        "--decision",
        "allow",
    ]);
    assert_eq!(code, 0, "{out}");
    let (code, out, _) = run(&eval_args);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"decision\":\"allow\""), "{out}");
    // Hard-deny remember via CLI is refused (usage-class exit).
    let (code, _, err) = run(&[
        "remember",
        "--remembered-store",
        store_s,
        "--engine",
        "wine",
        "--binary-hash",
        HASH,
        "--cap",
        "spawn-process",
        "--decision",
        "allow",
    ]);
    assert_eq!(code, 64);
    assert!(err.contains("hard-deny"), "{err}");
    let (code, out, _) = run(&["list-remembered", store_s]);
    assert_eq!(code, 0);
    assert!(
        out.contains("network") && out.contains("1 remembered"),
        "{out}"
    );
    let (code, out, _) = run(&[
        "revoke-remembered",
        store_s,
        "--binary-hash",
        HASH,
        "--cap",
        "network",
    ]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(run(&eval_args).0, 2, "ask again after revoke");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn remembered_gate_is_ask_only_exhaustively_and_cannot_upgrade_deny() {
    // §5 defaults confirmed settled by the maintainers 2026-12-29:
    // remembered decisions are ask-only. Exhaustive gate: every
    // engine x all 9 capabilities x allow/deny remembers iff the
    // engine is wine/darling/dos and the cap is ask-class there.
    use Decision::{Allow, Ask, Deny};
    let ask_caps = [
        Capability::FsReadHome,
        Capability::FsWriteHome,
        Capability::Network,
        Capability::Clipboard,
        Capability::Devices,
    ];
    for engine in ["native", "wine", "darling", "dos", "qemu", "wasm", "bogus"] {
        for cap in Capability::ALL {
            for decision in [Allow, Deny] {
                let mut store = RememberedStore::new();
                let got = store.remember(engine, HASH, cap, decision, 100, 0);
                let want_ok =
                    matches!(engine, "wine" | "darling" | "dos") && ask_caps.contains(&cap);
                assert_eq!(
                    got.is_ok(),
                    want_ok,
                    "{engine}/{cap:?}/{decision:?}: {got:?}"
                );
                assert_eq!(store.len(), usize::from(want_ok), "{engine}/{cap:?}");
            }
            // Remembering "ask" itself is never a decision.
            let mut store = RememberedStore::new();
            assert!(
                store.remember(engine, HASH, cap, Ask, 100, 0).is_err(),
                "{engine}/{cap:?} ask must be refused"
            );
        }
    }

    // Hand-edited store cannot upgrade any deny either: allow lines
    // for both hard-deny caps on all three foreign engines and for
    // all 9 caps on qemu/wasm are all ignored-with-warning, the
    // store loads empty, and verdicts stay exactly the §5 defaults.
    let store = temp_store("no-upgrade");
    let mut text = String::new();
    for engine in ["wine", "darling", "dos"] {
        for cap in ["fs-read-system", "spawn-process"] {
            text.push_str(&format!("v1\t{engine}\thash:{HASH}\t{cap}\tallow\t1\t0\n"));
        }
    }
    for engine in ["qemu", "wasm"] {
        for cap in guardian::CAPABILITIES {
            text.push_str(&format!("v1\t{engine}\thash:{HASH}\t{cap}\tallow\t1\t0\n"));
        }
    }
    std::fs::write(&store, &text).unwrap();
    let (loaded, warnings) = RememberedStore::load(&store);
    assert!(loaded.is_empty(), "no deny/qemu/wasm line may load");
    assert_eq!(warnings.len(), 6 + 18, "{warnings:?}");
    for (engine, format, arch) in [
        ("wine", "pe", "x86_64"),
        ("darling", "macho", "x86_64"),
        ("dos", "com", "none"),
        ("qemu", "elf", "aarch64"),
        ("wasm", "wasm", "wasm32"),
    ] {
        let r = req(engine, format, arch, &guardian::CAPABILITIES);
        let v = evaluate_remembered(&r, Some(HASH), Some(&store));
        assert_eq!(v.decision, Deny, "{engine}");
        for cap in [Capability::FsReadSystem, Capability::SpawnProcess] {
            assert_eq!(v.verdict_for(cap), Some(Deny), "{engine}/{cap:?}");
        }
        if matches!(engine, "qemu" | "wasm") {
            assert!(
                v.capability_verdicts.iter().all(|(_, d)| *d == Deny),
                "{engine} all-9 stay deny"
            );
            assert!(ask_door_event_json(&r, &v).is_none(), "{engine} never ask");
        }
    }
    let _ = std::fs::remove_file(&store);
}
