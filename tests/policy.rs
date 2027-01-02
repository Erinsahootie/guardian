use guardian::{
    ask_door_event_json, audit_append, audit_verify, default_capability_verdict, evaluate,
    is_approvable_engine, verdict_json, Capability, Decision, Request, Verdict, CAPABILITIES,
    ENGINES,
};
use std::path::PathBuf;

fn req(engine: &str, format: &str, arch: &str, caps: &[&str]) -> Request {
    Request::new(engine, format, arch, "/opt/app/run", caps)
}

const ALL_CAPS: &[&str] = &CAPABILITIES;

#[test]
fn nine_capabilities_in_spec_order() {
    assert_eq!(
        CAPABILITIES,
        [
            "fs-read-home",
            "fs-write-home",
            "fs-read-system",
            "network",
            "spawn-process",
            "clipboard",
            "display",
            "audio",
            "devices",
        ]
    );
    assert_eq!(Capability::ALL.len(), 9);
    for (cap, name) in Capability::ALL.iter().zip(CAPABILITIES) {
        assert_eq!(cap.as_str(), name);
        assert_eq!(Capability::parse(name), Some(*cap));
    }
    // Legacy pre-round-4 names are unknown, not aliases.
    for old in ["fs-home", "fs-root", "net", "exec-child", "warn", "camera"] {
        assert_eq!(Capability::parse(old), None, "{old}");
    }
}

#[test]
fn default_verdict_table_matches_spec_section_5() {
    use Decision::{Allow, Ask, Deny};
    // native: allow all nine.
    for cap in Capability::ALL {
        assert_eq!(default_capability_verdict("native", cap), Allow, "{cap:?}");
    }
    // Foreign engines: display/audio allow; five ask; two deny.
    let foreign = [
        (Capability::FsReadHome, Ask),
        (Capability::FsWriteHome, Ask),
        (Capability::FsReadSystem, Deny),
        (Capability::Network, Ask),
        (Capability::SpawnProcess, Deny),
        (Capability::Clipboard, Ask),
        (Capability::Display, Allow),
        (Capability::Audio, Allow),
        (Capability::Devices, Ask),
    ];
    for engine in ["wine", "darling", "dos"] {
        for (cap, want) in foreign {
            assert_eq!(
                default_capability_verdict(engine, cap),
                want,
                "{engine} {cap:?}"
            );
        }
    }
    // Later/unknown engines: deny everything, never allow/ask.
    for engine in ["qemu", "wasm", "nope", ""] {
        assert!(!is_approvable_engine(engine), "{engine}");
        for cap in Capability::ALL {
            assert_eq!(default_capability_verdict(engine, cap), Deny);
        }
    }
    for engine in ["native", "wine", "darling", "dos"] {
        assert!(is_approvable_engine(engine), "{engine}");
    }
}

#[test]
fn policy_matrix() {
    use Decision::{Allow, Ask, Deny};
    let cases: &[(&str, &str, &str, &[&str], Decision)] = &[
        // Native: allow all nine, x86_64 and i386 ELF (§4 rule 1).
        ("native", "elf", "x86_64", &[], Allow),
        ("native", "elf", "amd64", ALL_CAPS, Allow),
        ("native", "elf", "i386", &[], Allow),
        ("native", "elf", "i386", ALL_CAPS, Allow),
        // Wine: PE x86_64 + i386 WoW64; display/audio allow only.
        ("wine", "pe", "x86_64", &[], Allow),
        ("wine", "pe", "i386", &["display", "audio"], Allow),
        ("wine", "pe", "amd64", &["display"], Allow),
        // Darling: Mach-O x86_64 and i386 (§4 rule 3), both spellings.
        ("darling", "macho", "x86_64", &["display", "audio"], Allow),
        ("darling", "macho", "i386", &[], Allow),
        ("darling", "mach-o", "i386", &["display"], Allow),
        ("darling", "mach-o", "amd64", &[], Allow),
        // DOS: mz-dos/com arch none (§4 rule 4) + legacy spellings.
        ("dos", "mz-dos", "none", &["display", "audio"], Allow),
        ("dos", "com", "none", &[], Allow),
        ("dos", "mz", "i386", &[], Allow),
        ("dos", "com", "i8086", &[], Allow),
        // Ask: each ask capability, on each foreign engine class,
        // including i386 doors (arch acceptance waives no policy).
        ("wine", "pe", "x86_64", &["fs-read-home"], Ask),
        ("wine", "pe", "i386", &["fs-write-home"], Ask),
        ("wine", "pe", "i386", &["network", "display"], Ask),
        ("darling", "macho", "i386", &["clipboard"], Ask),
        ("darling", "macho", "x86_64", &["devices"], Ask),
        ("dos", "mz-dos", "none", &["network"], Ask),
        ("dos", "com", "none", &["fs-read-home", "audio"], Ask),
        // Deny capabilities beat ask/allow in the overall decision.
        ("wine", "pe", "x86_64", &["fs-read-system"], Deny),
        ("wine", "pe", "i386", &["spawn-process"], Deny),
        (
            "darling",
            "macho",
            "i386",
            &["display", "network", "spawn-process"],
            Deny,
        ),
        ("dos", "com", "none", &["fs-read-system", "display"], Deny),
        // qemu/wasm: not approvable — deny with no caps, with
        // allow-class caps, and with ask-class caps alike.
        ("qemu", "elf", "aarch64", &[], Deny),
        ("qemu", "elf", "arm64", &["display", "audio"], Deny),
        ("qemu", "elf", "x86_64", &["network"], Deny),
        ("qemu", "elf", "i386", ALL_CAPS, Deny),
        ("wasm", "wasm", "wasm32", &[], Deny),
        ("wasm", "wasm", "wasm64", &["display"], Deny),
        ("wasm", "wasm", "none", &["fs-read-home"], Deny),
        // Deny: unknown anything (default deny), incl. legacy caps.
        ("dosbox", "elf", "x86_64", &[], Deny),
        ("native", "aout", "x86_64", &[], Deny),
        ("native", "unknown", "none", &[], Deny),
        ("native", "elf", "sparc", &[], Deny),
        ("native", "elf", "x86_64", &["camera"], Deny),
        ("native", "elf", "x86_64", &["fs-home"], Deny),
        ("wine", "pe", "x86_64", &["net"], Deny),
        ("wine", "pe", "x86_64", &["exec-child"], Deny),
        ("darling", "macho", "x86_64", &["fs-root"], Deny),
        // Deny: wrong arch / format for the engine. i386 is accepted
        // by native/wine/darling only as their own format; foreign
        // arches still deny everywhere approvable.
        ("native", "elf", "aarch64", &[], Deny),
        ("native", "elf", "none", &[], Deny),
        ("native", "pe", "i386", &[], Deny),
        ("wine", "elf", "i386", &[], Deny),
        ("wine", "pe", "aarch64", &[], Deny),
        ("wine", "pe", "i8086", &[], Deny),
        ("darling", "elf", "i386", &[], Deny),
        ("darling", "macho", "aarch64", &[], Deny),
        ("darling", "macho", "none", &[], Deny),
        ("dos", "elf", "i386", &[], Deny),
        ("dos", "mz-dos", "x86_64", &[], Deny),
        ("native", "mz-dos", "none", &[], Deny),
    ];
    for (engine, format, arch, caps, want) in cases {
        let v = evaluate(&req(engine, format, arch, caps));
        assert_eq!(
            v.decision, *want,
            "{engine}/{format}/{arch} caps={caps:?} reasons={:?}",
            v.reasons
        );
        assert!(!v.reasons.is_empty(), "every verdict carries reasons");
        // Per-capability map covers exactly the requested known caps.
        assert_eq!(
            v.capability_verdicts.len(),
            caps.iter()
                .filter(|c| Capability::parse(c).is_some())
                .count(),
            "{engine}/{format}/{arch} caps={caps:?}"
        );
        if *want == Deny {
            assert!(
                v.capability_verdicts
                    .iter()
                    .all(|(_, d)| *d == Deny || caps.contains(&"spawn-process") || caps.contains(&"fs-read-system")),
                "deny overall must not grant ask/allow caps on invalid launches: {engine} {caps:?} {:?}",
                v.capability_verdicts
            );
        }
    }
}

#[test]
fn per_capability_verdicts_are_exact() {
    // All nine on wine: the §5 foreign table, in spec order.
    let v = evaluate(&req("wine", "pe", "i386", ALL_CAPS));
    assert_eq!(v.decision, Decision::Deny); // fs-read-system/spawn deny
    let got: Vec<(&str, Decision)> = v
        .capability_verdicts
        .iter()
        .map(|(c, d)| (c.as_str(), *d))
        .collect();
    assert_eq!(
        got,
        [
            ("fs-read-home", Decision::Ask),
            ("fs-write-home", Decision::Ask),
            ("fs-read-system", Decision::Deny),
            ("network", Decision::Ask),
            ("spawn-process", Decision::Deny),
            ("clipboard", Decision::Ask),
            ("display", Decision::Allow),
            ("audio", Decision::Allow),
            ("devices", Decision::Ask),
        ]
    );
    assert_eq!(v.verdict_for(Capability::Network), Some(Decision::Ask));

    // All nine on native i386: all allow.
    let v = evaluate(&req("native", "elf", "i386", ALL_CAPS));
    assert_eq!(v.decision, Decision::Allow);
    assert!(v
        .capability_verdicts
        .iter()
        .all(|(_, d)| *d == Decision::Allow));

    // qemu/wasm: every requested capability deny, no exceptions.
    for (engine, format, arch) in [("qemu", "elf", "aarch64"), ("wasm", "wasm", "wasm32")] {
        let v = evaluate(&req(engine, format, arch, ALL_CAPS));
        assert_eq!(v.decision, Decision::Deny);
        assert_eq!(v.capability_verdicts.len(), 9);
        assert!(v
            .capability_verdicts
            .iter()
            .all(|(_, d)| *d == Decision::Deny));
        assert!(
            v.reasons.iter().any(|r| r.contains("not approvable")),
            "{:?}",
            v.reasons
        );
    }
}

#[test]
fn engine_set_is_the_settled_contract() {
    let names: Vec<&str> = ENGINES.iter().map(|e| e.name).collect();
    assert_eq!(names, ["native", "wine", "darling", "dos", "qemu", "wasm"]);
    for e in ENGINES {
        let want_routed = !matches!(e.name, "qemu" | "wasm");
        assert_eq!(e.routed, want_routed, "engine {} routed flag", e.name);
        assert!(!e.formats.is_empty() && !e.arches.is_empty(), "{}", e.name);
    }
    let arches = |name: &str| ENGINES.iter().find(|e| e.name == name).unwrap().arches;
    // i386 on native, wine (WoW64), and darling (§4 rules 1-3).
    assert_eq!(arches("native"), ["amd64", "x86_64", "i386"]);
    assert_eq!(arches("wine"), ["amd64", "x86_64", "i386"]);
    assert_eq!(arches("darling"), ["amd64", "x86_64", "i386"]);
    assert_eq!(arches("dos"), ["none", "i8086", "i386"]);
}

#[test]
fn bad_paths_deny_and_grant_nothing() {
    for path in ["", "relative/run", "./run"] {
        let r = Request::new("wine", "pe", "x86_64", path, &["display", "network"]);
        let v = evaluate(&r);
        assert_eq!(v.decision, Decision::Deny, "path={path:?}");
        assert!(v
            .capability_verdicts
            .iter()
            .all(|(_, d)| *d == Decision::Deny));
    }
}

#[test]
fn deny_reasons_name_the_offender() {
    let v = evaluate(&req("wine", "pe", "x86_64", &["spawn-process"]));
    assert!(
        v.reasons.iter().any(|r| r.contains("spawn-process")),
        "{:?}",
        v.reasons
    );
    let v = evaluate(&req("nope", "elf", "x86_64", &[]));
    assert!(
        v.reasons.iter().any(|r| r.contains("nope")),
        "{:?}",
        v.reasons
    );
}

#[test]
fn ask_door_event_only_on_ask_and_escapes_json() {
    let r = Request::new(
        "wine",
        "pe",
        "i386",
        "/opt/we\"ird\\app.exe",
        &["display", "network"],
    );
    let v = evaluate(&r);
    assert_eq!(v.decision, Decision::Ask);
    let event = ask_door_event_json(&r, &v).expect("ask emits event");
    assert!(
        event.contains("\"schema\":\"guardian.ask_door/1\""),
        "{event}"
    );
    assert!(event.contains("\"event\":\"ask_door\""), "{event}");
    assert!(event.contains("\"decision\":\"ask\""), "{event}");
    assert!(
        event.contains("\"capability_verdicts\":{\"network\":\"ask\",\"display\":\"allow\"}"),
        "{event}"
    );
    assert!(
        event.contains("\"choices\":[\"allow_once\",\"allow_remember_hash\",\"deny\"]"),
        "{event}"
    );
    assert!(
        event.contains("/opt/we\\\"ird\\\\app.exe"),
        "path escaped: {event}"
    );
    assert!(!event.contains('\n'), "single line: {event}");

    // No event on allow, on deny, or for qemu/wasm in any shape.
    for (engine, format, arch, caps) in [
        ("native", "elf", "i386", &[][..]),
        ("wine", "pe", "x86_64", &["spawn-process"][..]),
        ("qemu", "elf", "aarch64", &["network"][..]),
        ("wasm", "wasm", "wasm32", &["display"][..]),
    ] {
        let r = req(engine, format, arch, caps);
        assert!(ask_door_event_json(&r, &evaluate(&r)).is_none(), "{engine}");
    }

    // Defence in depth: even a hand-constructed Ask verdict cannot
    // ask-approve qemu/wasm or a launch with a denied capability.
    let fake_ask = Verdict {
        decision: Decision::Ask,
        reasons: vec!["fake".into()],
        capability_verdicts: vec![(Capability::Network, Decision::Ask)],
    };
    for (engine, format, arch) in [("qemu", "elf", "aarch64"), ("wasm", "wasm", "wasm32")] {
        let r = req(engine, format, arch, &["network"]);
        assert!(ask_door_event_json(&r, &fake_ask).is_none(), "{engine}");
    }
    let fake_ask_with_deny = Verdict {
        decision: Decision::Ask,
        reasons: vec!["fake".into()],
        capability_verdicts: vec![
            (Capability::Network, Decision::Ask),
            (Capability::SpawnProcess, Decision::Deny),
        ],
    };
    let r = req("wine", "pe", "x86_64", &["network", "spawn-process"]);
    assert!(ask_door_event_json(&r, &fake_ask_with_deny).is_none());

    // Verdict JSON is single-line too (audit payload requirement)
    // and carries the per-capability map.
    let r = req("darling", "macho", "i386", &["display", "network"]);
    let j = verdict_json(&r, &evaluate(&r));
    assert!(j.contains("\"decision\":\"ask\"") && !j.contains('\t') && !j.contains('\n'));
    assert!(
        j.contains("\"capability_verdicts\":{\"network\":\"ask\",\"display\":\"allow\"}"),
        "{j}"
    );
}

fn temp_log(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("guardian-test-{}-{name}.log", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

#[test]
fn audit_chain_appends_and_verifies() {
    let log = temp_log("ok");
    for i in 0..5 {
        let r = req("native", "elf", "x86_64", &[]);
        let seq = audit_append(&log, &verdict_json(&r, &evaluate(&r))).unwrap();
        assert_eq!(seq, i);
    }
    assert_eq!(audit_verify(&log).unwrap(), 5);
    // Appending after verify continues the chain, does not restart it.
    assert_eq!(audit_append(&log, "{\"extra\":true}").unwrap(), 5);
    assert_eq!(audit_verify(&log).unwrap(), 6);
    let _ = std::fs::remove_file(&log);
}

#[test]
fn audit_chain_detects_tamper_delete_and_reorder() {
    let log = temp_log("tamper");
    for n in 0..4 {
        audit_append(&log, &format!("{{\"n\":{n}}}")).unwrap();
    }
    let original = std::fs::read_to_string(&log).unwrap();
    assert_eq!(audit_verify(&log).unwrap(), 4);

    // Tamper: flip a payload digit, keep hashes.
    std::fs::write(&log, original.replacen("\"n\":1", "\"n\":9", 1)).unwrap();
    assert!(audit_verify(&log).is_err(), "payload edit must break chain");

    // Delete a middle line.
    let lines: Vec<&str> = original.lines().collect();
    std::fs::write(&log, format!("{}\n{}\n{}\n", lines[0], lines[2], lines[3])).unwrap();
    assert!(audit_verify(&log).is_err(), "deletion must break chain");

    // Reorder two lines.
    std::fs::write(
        &log,
        format!("{}\n{}\n{}\n{}\n", lines[0], lines[2], lines[1], lines[3]),
    )
    .unwrap();
    assert!(audit_verify(&log).is_err(), "reorder must break chain");

    // Truncating the tail is the known FNV-chain limit: the remaining
    // prefix still verifies. Documented in README, asserted here so
    // nobody mistakes this for cryptographic proof.
    std::fs::write(&log, format!("{}\n{}\n", lines[0], lines[1])).unwrap();
    assert_eq!(audit_verify(&log).unwrap(), 2);

    let _ = std::fs::remove_file(&log);
}

#[test]
fn settled_section_5_defaults_at_evaluate_level_all_engines() {
    // §5 default matrix confirmed settled by the maintainers 2026-12-29.
    // Exhaustive at the evaluate() level (not just the default-table
    // fn): all 9 capabilities x native/wine/darling/dos, plus
    // qemu/wasm deny-never-ask, plus .COM.
    use Decision::{Allow, Ask, Deny};
    let foreign: [(&str, Decision); 9] = [
        ("fs-read-home", Ask),
        ("fs-write-home", Ask),
        ("fs-read-system", Deny),
        ("network", Ask),
        ("spawn-process", Deny),
        ("clipboard", Ask),
        ("display", Allow),
        ("audio", Allow),
        ("devices", Ask),
    ];
    let native: [(&str, Decision); 9] = CAPABILITIES.map(|c| (c, Allow));
    let never: [(&str, Decision); 9] = CAPABILITIES.map(|c| (c, Deny));
    // (engine, format, arch, expected per-cap table, expected overall)
    type Case<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a [(&'a str, Decision); 9],
        Decision,
    );
    let cases: [Case; 7] = [
        ("native", "elf", "x86_64", &native, Allow),
        ("wine", "pe", "x86_64", &foreign, Deny),
        ("darling", "macho", "x86_64", &foreign, Deny),
        ("dos", "mz-dos", "none", &foreign, Deny),
        // .COM routes to dos: dos defaults apply unchanged.
        ("dos", "com", "none", &foreign, Deny),
        ("qemu", "elf", "aarch64", &never, Deny),
        ("wasm", "wasm", "wasm32", &never, Deny),
    ];
    let mut dos_mz = None;
    for (engine, format, arch, want, overall) in cases {
        let r = req(engine, format, arch, ALL_CAPS);
        let v = evaluate(&r);
        assert_eq!(v.decision, overall, "{engine}/{format}");
        let got: Vec<(&str, Decision)> = v
            .capability_verdicts
            .iter()
            .map(|(c, d)| (c.as_str(), *d))
            .collect();
        assert_eq!(got, want.to_vec(), "{engine}/{format} all-9 defaults");
        if matches!(engine, "qemu" | "wasm") {
            // Deny, never ask: no ask-door event, ever.
            assert!(ask_door_event_json(&r, &v).is_none(), "{engine}");
            assert!(!is_approvable_engine(engine), "{engine}");
        }
        if (engine, format) == ("dos", "mz-dos") {
            dos_mz = Some(got.clone());
        }
        if (engine, format) == ("dos", "com") {
            assert_eq!(
                Some(got),
                dos_mz,
                ".COM defaults must equal mz-dos defaults exactly"
            );
        }
    }
}
