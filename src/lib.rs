//! Guardian: policy layer evaluated before any Universal engine
//! launches a binary. Std-only, no dependencies.
//!
//! Aligned to `universal-specs` AI-SPEC.md §5 (round 4): exactly nine
//! named capabilities ([`Capability::ALL`]) and per-capability
//! verdicts `allow` / `ask` / `deny` — there is no `warn` verdict.
//! `native` allows all nine; foreign engines (`wine`, `darling`,
//! `dos`) allow `display`/`audio`, ask for `fs-read-home`,
//! `fs-write-home`, `network`, `clipboard`, `devices`, and deny
//! `fs-read-system` (beyond the engine prefix/container) and
//! `spawn-process` (outside the engine process tree).
//!
//! `qemu` and `wasm` are documented later engines (§§4–6): they stay
//! in [`ENGINES`] with `routed: false`, but a request naming them is
//! **not approvable** — always overall `deny`, every requested
//! capability `deny`, and no ask-door event is ever emitted for them,
//! so they cannot be allowed or ask-approved. The same all-deny
//! per-capability result applies to any structurally invalid request
//! (unknown engine/format/arch/capability, wrong arch/format for the
//! engine, non-absolute path): default is deny, never waved through.
//!
//! Routing facts guardian mirrors from §4: `native` takes ELF
//! `x86_64` **and `i386`**; `wine` takes PE `x86_64` and `i386` via
//! WoW64; `darling` takes Mach-O `x86_64` **and `i386`**; `dos`
//! takes `mz-dos`/`com`. Canonical spec spellings (`macho`,
//! `mz-dos`, `x86_64`, `aarch64`) are preferred; legacy guardian
//! spellings (`mach-o`, `mz`, `amd64`, `arm64`, `i8086`) are still
//! accepted as aliases. Legacy capability names (`fs-home`,
//! `fs-root`, `net`, `exec-child`) are **not** aliases: they are
//! unknown capabilities and deny, because e.g. `fs-home` does not say
//! read vs write.
//!
//! Guardian only *decides* and *emits events*. It does not launch
//! anything, and it does not touch Rocky/Torus: an `Ask` decision
//! yields an ask-door event JSON document (see
//! `docs/ask-door.schema.json`) that the desktop layer (Erin's
//! interface) may render, e.g. as a Rocky jiggle, collecting
//! `allow_once` / `allow_remember_hash` / `deny`. What the user
//! answers at that door is the caller's business; guardian records
//! the decision in the audit log either way.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// One of the nine AI-SPEC.md §5 capabilities, in spec order.
/// Unknown capability strings are denied: [`Capability::parse`]
/// returns `None` and [`Request`] records them so [`evaluate`]
/// denies rather than ignoring them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Capability {
    FsReadHome,
    FsWriteHome,
    FsReadSystem,
    Network,
    SpawnProcess,
    Clipboard,
    Display,
    Audio,
    Devices,
}

impl Capability {
    /// All nine capabilities, in AI-SPEC.md §5 order.
    pub const ALL: [Capability; 9] = [
        Self::FsReadHome,
        Self::FsWriteHome,
        Self::FsReadSystem,
        Self::Network,
        Self::SpawnProcess,
        Self::Clipboard,
        Self::Display,
        Self::Audio,
        Self::Devices,
    ];

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.as_str() == s)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FsReadHome => "fs-read-home",
            Self::FsWriteHome => "fs-write-home",
            Self::FsReadSystem => "fs-read-system",
            Self::Network => "network",
            Self::SpawnProcess => "spawn-process",
            Self::Clipboard => "clipboard",
            Self::Display => "display",
            Self::Audio => "audio",
            Self::Devices => "devices",
        }
    }
}

/// The nine capability names, in AI-SPEC.md §5 order.
pub const CAPABILITIES: [&str; 9] = [
    "fs-read-home",
    "fs-write-home",
    "fs-read-system",
    "network",
    "spawn-process",
    "clipboard",
    "display",
    "audio",
    "devices",
];

/// One launch request to evaluate. Strings are kept raw so unknown
/// values can be denied with the offending value in the reason.
#[derive(Debug, Clone)]
pub struct Request {
    pub engine: String,
    pub format: String,
    pub arch: String,
    pub path: String,
    pub capabilities: BTreeSet<Capability>,
    /// Capability strings that did not parse; non-empty forces deny.
    pub unknown_capabilities: Vec<String>,
}

impl Request {
    pub fn new(engine: &str, format: &str, arch: &str, path: &str, caps: &[&str]) -> Self {
        let mut capabilities = BTreeSet::new();
        let mut unknown_capabilities = Vec::new();
        for c in caps {
            match Capability::parse(c) {
                Some(cap) => {
                    capabilities.insert(cap);
                }
                None => unknown_capabilities.push((*c).to_string()),
            }
        }
        Self {
            engine: engine.into(),
            format: format.into(),
            arch: arch.into(),
            path: path.into(),
            capabilities,
            unknown_capabilities,
        }
    }
}

/// Per-capability verdict (AI-SPEC.md §5), also used as the overall
/// decision: deny beats ask beats allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Granted silently.
    Allow,
    /// Prompt the user once; remember per binary hash if they choose.
    Ask,
    /// Refused; engine must run without it or fail visibly.
    Deny,
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }
    /// CLI exit code: allow 0, ask 2, deny 3 (64 is usage error).
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Allow => 0,
            Self::Ask => 2,
            Self::Deny => 3,
        }
    }
    fn severity(&self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Ask => 1,
            Self::Deny => 2,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Verdict {
    /// Overall decision: the most severe per-capability verdict, or
    /// `Deny` for a structurally invalid / not-approvable request
    /// even when no capabilities were requested.
    pub decision: Decision,
    pub reasons: Vec<String>,
    /// Verdict for each requested capability, in spec order. On a
    /// structurally invalid or not-approvable (`qemu`/`wasm`)
    /// request every entry is `Deny`: nothing is granted.
    pub capability_verdicts: Vec<(Capability, Decision)>,
}

impl Verdict {
    pub fn verdict_for(&self, cap: Capability) -> Option<Decision> {
        self.capability_verdicts
            .iter()
            .find(|(c, _)| *c == cap)
            .map(|(_, d)| *d)
    }
}

/// One engine in the settled Universal engine set: the formats and
/// arches it may launch on an amd64 host, and whether the router
/// routes to it yet. `qemu`/`wasm` are documented later engines:
/// kept in the set so the names are recognised and refused as
/// not-approvable, never silently removed and never approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineRule {
    pub name: &'static str,
    pub formats: &'static [&'static str],
    pub arches: &'static [&'static str],
    /// False = documented later engine, not routable/approvable yet.
    pub routed: bool,
}

/// The settled engine set. Order: routed engines first, then the
/// later/not-approvable ones (`qemu`, `wasm`).
pub const ENGINES: &[EngineRule] = &[
    EngineRule {
        name: "native",
        formats: &["elf"],
        // §4 rule 1: elf + x86_64/i386 -> native.
        arches: &["amd64", "x86_64", "i386"],
        routed: true,
    },
    EngineRule {
        name: "wine",
        formats: &["pe"],
        // §4 rule 2: pe + x86_64/i386 (WoW64) -> wine.
        arches: &["amd64", "x86_64", "i386"],
        routed: true,
    },
    EngineRule {
        name: "darling",
        formats: &["macho", "mach-o"],
        // §4 rule 3: macho + x86_64/i386 -> darling.
        arches: &["amd64", "x86_64", "i386"],
        routed: true,
    },
    EngineRule {
        name: "dos",
        formats: &["mz-dos", "mz", "com"],
        // §4 rule 4: mz-dos/com, arch none, bits 16; i8086/i386 are
        // the legacy guardian spellings for the same door.
        arches: &["none", "i8086", "i386"],
        routed: true,
    },
    // Later / not approvable — kept in the set, do not remove.
    EngineRule {
        name: "qemu",
        formats: &["elf"],
        arches: &[
            "amd64", "x86_64", "arm64", "aarch64", "arm", "other", "i386",
        ],
        routed: false,
    },
    EngineRule {
        name: "wasm",
        formats: &["wasm"],
        arches: &["wasm32", "wasm64", "none"],
        routed: false,
    },
];

fn engine_rule(engine: &str) -> Option<&'static EngineRule> {
    ENGINES.iter().find(|e| e.name == engine)
}

/// Engines guardian may approve (`allow` or `ask`) under the current
/// contract: `native`, `wine`, `darling`, `dos`. `qemu`, `wasm`, and
/// unknown engines are not approvable.
pub fn is_approvable_engine(engine: &str) -> bool {
    engine_rule(engine).is_some_and(|r| r.routed)
}

/// Default per-capability verdict for an engine (AI-SPEC.md §5).
/// `native` allows all nine; foreign engines allow display/audio,
/// ask for the five user-data capabilities, and deny
/// `fs-read-system`/`spawn-process`. Later (`qemu`/`wasm`) and
/// unknown engines deny everything: no launch, no granted host
/// capabilities.
pub fn default_capability_verdict(engine: &str, cap: Capability) -> Decision {
    match engine {
        "native" => Decision::Allow,
        "wine" | "darling" | "dos" => match cap {
            Capability::Display | Capability::Audio => Decision::Allow,
            Capability::FsReadHome
            | Capability::FsWriteHome
            | Capability::Network
            | Capability::Clipboard
            | Capability::Devices => Decision::Ask,
            Capability::FsReadSystem | Capability::SpawnProcess => Decision::Deny,
        },
        _ => Decision::Deny,
    }
}

const KNOWN_FORMATS: &[&str] = &[
    "elf", "pe", "macho", "mach-o", "mz-dos", "mz", "com", "wasm", "unknown",
];
const KNOWN_ARCHES: &[&str] = &[
    "amd64", "x86_64", "i386", "arm64", "aarch64", "arm", "other", "none", "riscv64", "i8086",
    "wasm32", "wasm64",
];

/// Evaluate a launch request. All applicable structural reasons are
/// collected so the ask-door / audit log can show the full picture,
/// not just the first hit.
pub fn evaluate(req: &Request) -> Verdict {
    let mut structural_deny: Vec<String> = Vec::new();

    if req.path.is_empty() {
        structural_deny.push("empty path".into());
    } else if !req.path.starts_with('/') {
        structural_deny.push(format!("path is not absolute: {}", req.path));
    }
    for c in &req.unknown_capabilities {
        structural_deny.push(format!("unknown capability: {c}"));
    }
    if req.format == "unknown" {
        structural_deny
            .push("unknown format: unknown (never guess an engine for unrecognized bytes)".into());
    } else if !KNOWN_FORMATS.contains(&req.format.as_str()) {
        structural_deny.push(format!("unknown format: {}", req.format));
    }
    if !KNOWN_ARCHES.contains(&req.arch.as_str()) {
        structural_deny.push(format!("unknown arch: {}", req.arch));
    }

    match engine_rule(&req.engine) {
        None => structural_deny.push(format!("unknown engine: {}", req.engine)),
        Some(rule) => {
            if !rule.routed {
                // §5: qemu/wasm get no guardian verdicts yet; a
                // request naming them is not approvable. This deny
                // stands even for an otherwise-valid format/arch and
                // even with no capabilities requested, and (via the
                // overall deny + ask-door guard) can never become an
                // allow or an ask-approval.
                structural_deny.push(format!(
                    "engine {} is a documented later engine: not routable, \
                     not approvable, no host capabilities granted",
                    req.engine
                ));
            }
            if KNOWN_FORMATS.contains(&req.format.as_str())
                && req.format != "unknown"
                && !rule.formats.contains(&req.format.as_str())
            {
                structural_deny.push(format!(
                    "format {} not launchable by engine {} (expects {})",
                    req.format,
                    req.engine,
                    rule.formats.join("|")
                ));
            }
            if KNOWN_ARCHES.contains(&req.arch.as_str())
                && !rule.arches.contains(&req.arch.as_str())
            {
                structural_deny.push(format!(
                    "wrong arch {} for engine {} on amd64 host",
                    req.arch, req.engine
                ));
            }
        }
    }

    if !structural_deny.is_empty() {
        // Nothing is granted on a denied launch, whatever the
        // per-capability defaults would have said.
        let capability_verdicts = req
            .capabilities
            .iter()
            .map(|c| (*c, Decision::Deny))
            .collect();
        return Verdict {
            decision: Decision::Deny,
            reasons: structural_deny,
            capability_verdicts,
        };
    }

    // Structurally valid, approvable engine: apply §5 defaults.
    let mut capability_verdicts = Vec::new();
    let mut reasons = Vec::new();
    let mut decision = Decision::Allow;
    for cap in &req.capabilities {
        let verdict = default_capability_verdict(&req.engine, *cap);
        if verdict.severity() > decision.severity() {
            decision = verdict;
        }
        match verdict {
            Decision::Allow => {}
            Decision::Ask => reasons.push(format!(
                "{}: ask for {} (prompt once; remember per binary hash if user chooses)",
                cap.as_str(),
                req.engine
            )),
            Decision::Deny => reasons.push(match cap {
                Capability::FsReadSystem => format!(
                    "fs-read-system: deny for {} beyond the engine's own prefix/container",
                    req.engine
                ),
                Capability::SpawnProcess => format!(
                    "spawn-process: deny for {} outside the engine's process tree",
                    req.engine
                ),
                _ => format!("{}: deny for {}", cap.as_str(), req.engine),
            }),
        }
        capability_verdicts.push((*cap, verdict));
    }
    if reasons.is_empty() {
        reasons.push(format!(
            "known engine/format/arch; requested capabilities allow for {}",
            req.engine
        ));
    }
    Verdict {
        decision,
        reasons,
        capability_verdicts,
    }
}

// ---------- JSON (hand-rolled, std-only) ----------

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn json_str_array(items: &[String]) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    format!("[{}]", inner.join(","))
}

fn json_capability_verdicts(verdict: &Verdict) -> String {
    let inner: Vec<String> = verdict
        .capability_verdicts
        .iter()
        .map(|(c, d)| format!("\"{}\":\"{}\"", c.as_str(), d.as_str()))
        .collect();
    format!("{{{}}}", inner.join(","))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Decision document (also the audit-log payload). Includes the
/// per-capability verdict map a launch plan carries (§§5–6).
pub fn verdict_json(req: &Request, verdict: &Verdict) -> String {
    let caps: Vec<String> = req
        .capabilities
        .iter()
        .map(|c| c.as_str().to_string())
        .collect();
    format!(
        "{{\"schema\":\"guardian.verdict/1\",\"ts_unix\":{},\"decision\":\"{}\",\
         \"engine\":\"{}\",\"format\":\"{}\",\"arch\":\"{}\",\"path\":\"{}\",\
         \"capabilities\":{},\"capability_verdicts\":{},\"reasons\":{}}}",
        now_unix(),
        verdict.decision.as_str(),
        json_escape(&req.engine),
        json_escape(&req.format),
        json_escape(&req.arch),
        json_escape(&req.path),
        json_str_array(&caps),
        json_capability_verdicts(verdict),
        json_str_array(&verdict.reasons),
    )
}

/// Ask-door event JSON, emitted only for `Ask` verdicts on an
/// approvable engine with no denied capability. This is the whole
/// interface to the desktop layer: guardian emits, Erin/Rocky
/// renders (jiggle etc.). Schema: `docs/ask-door.schema.json`.
///
/// The engine/denied-capability guards are defence in depth for
/// hand-constructed verdicts: `qemu`/`wasm` (and any launch with a
/// denied capability) can never be turned into an ask-approval.
pub fn ask_door_event_json(req: &Request, verdict: &Verdict) -> Option<String> {
    if verdict.decision != Decision::Ask
        || !is_approvable_engine(&req.engine)
        || verdict
            .capability_verdicts
            .iter()
            .any(|(_, d)| *d == Decision::Deny)
    {
        return None;
    }
    let caps: Vec<String> = req
        .capabilities
        .iter()
        .map(|c| c.as_str().to_string())
        .collect();
    Some(format!(
        "{{\"schema\":\"guardian.ask_door/1\",\"event\":\"ask_door\",\
         \"ts_unix\":{},\"decision\":\"ask\",\"engine\":\"{}\",\"format\":\"{}\",\
         \"arch\":\"{}\",\"path\":\"{}\",\"capabilities\":{},\
         \"capability_verdicts\":{},\"reasons\":{},\
         \"prompt\":\"Allow this launch?\",\
         \"choices\":[\"allow_once\",\"allow_remember_hash\",\"deny\"]}}",
        now_unix(),
        json_escape(&req.engine),
        json_escape(&req.format),
        json_escape(&req.arch),
        json_escape(&req.path),
        json_str_array(&caps),
        json_capability_verdicts(verdict),
        json_str_array(&verdict.reasons),
    ))
}

/// Deprecated name for [`ask_door_event_json`] (pre-round-4 `warn`
/// terminology). Emits the ask-door event, never a `warn` event.
#[deprecated(note = "renamed to ask_door_event_json; verdict is ask, not warn")]
pub fn warn_door_event_json(req: &Request, verdict: &Verdict) -> Option<String> {
    ask_door_event_json(req, verdict)
}

// ---------- Append-only audit log with hash chain ----------
//
// Hash is hand-rolled FNV-1a 64-bit: std has no SHA, and this crate is
// std-only. FNV is NOT cryptographic. The chain is tamper-EVIDENT only
// against naive edits (changing/deleting/reordering a line breaks
// verification); an attacker who can rewrite the whole file can
// recompute the chain. Treat it as an integrity tripwire, not proof.
// Upgrade path: swap `fnv1a64` for SHA-256 when a crypto dep is allowed;
// the line format does not change.

pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn chain_hash(seq: u64, prev: u64, payload: &str) -> u64 {
    let mut buf = Vec::with_capacity(payload.len() + 24);
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(&prev.to_le_bytes());
    buf.extend_from_slice(payload.as_bytes());
    fnv1a64(&buf)
}

/// One audit line: `seq<TAB>prev_hash_hex<TAB>hash_hex<TAB>payload_json`.
/// Payload must contain no TAB/newline (our JSON never does: control
/// chars are escaped).
fn format_line(seq: u64, prev: u64, payload: &str) -> String {
    format!(
        "{seq}\t{prev:016x}\t{:016x}\t{payload}\n",
        chain_hash(seq, prev, payload)
    )
}

fn parse_line(line: &str) -> Option<(u64, u64, u64, &str)> {
    let mut parts = line.splitn(4, '\t');
    let seq: u64 = parts.next()?.parse().ok()?;
    let prev = u64::from_str_radix(parts.next()?, 16).ok()?;
    let hash = u64::from_str_radix(parts.next()?, 16).ok()?;
    let payload = parts.next()?;
    Some((seq, prev, hash, payload))
}

/// Append one payload, chaining onto the current tail. Creates the
/// file if absent. Returns the sequence number written.
pub fn audit_append(path: &Path, payload: &str) -> io::Result<u64> {
    if payload.contains('\t') || payload.contains('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "payload has tab/newline",
        ));
    }
    let (seq, prev) = match std::fs::read_to_string(path) {
        Ok(existing) => match existing.lines().last() {
            None => (0, 0),
            Some(last) => {
                let (last_seq, _, last_hash, _) = parse_line(last).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "audit tail is corrupt; refusing to append",
                    )
                })?;
                (last_seq + 1, last_hash)
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => (0, 0),
        Err(e) => return Err(e),
    };
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(format_line(seq, prev, payload).as_bytes())?;
    f.sync_data()?;
    Ok(seq)
}

/// Verify the whole chain: contiguous seq from 0, prev links, hashes.
/// Returns the number of entries, or an error naming the bad line.
pub fn audit_verify(path: &Path) -> io::Result<u64> {
    let mut content = String::new();
    std::fs::File::open(path)?.read_to_string(&mut content)?;
    let mut expect_seq = 0u64;
    let mut expect_prev = 0u64;
    for (i, line) in content.lines().enumerate() {
        let (seq, prev, hash, payload) = parse_line(line).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("line {}: unparseable", i + 1),
            )
        })?;
        if seq != expect_seq {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "line {}: seq {seq}, expected {expect_seq} (deleted/reordered?)",
                    i + 1
                ),
            ));
        }
        if prev != expect_prev {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("line {}: prev-hash link broken", i + 1),
            ));
        }
        if hash != chain_hash(seq, prev, payload) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("line {}: hash mismatch (payload tampered?)", i + 1),
            ));
        }
        expect_seq += 1;
        expect_prev = hash;
    }
    Ok(expect_seq)
}
