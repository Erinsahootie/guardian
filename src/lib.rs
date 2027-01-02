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
//! `docs/ask-door.schema.json`) that the desktop layer (desktop interface)
//!  may render, e.g. as a Rocky jiggle, collecting
//! `allow_once` / `allow_remember_hash` / `deny`. What the user
//! answers at that door is the caller's business; guardian records
//! the decision in the audit log either way.
//! Headless: verdicts and ask-door JSON are rendered by the desktop
//! UI, which collects the user's decision.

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

    /// Parse the input; errors name the failure in plain language.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.as_str() == s)
    }

    /// Stable string form used in JSON reports and the UI.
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
    /// Construct a new value with the given fields.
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
    /// Stable string form used in JSON reports and the UI.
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
    /// Ordering rank for decisions, most restrictive first.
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
    /// Decision recorded for one capability, when present.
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

/// Default policy rule for an engine, when one is defined.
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

/// Escape a string for inclusion in JSON output.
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

/// Render a string list as a JSON array.
fn json_str_array(items: &[String]) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    format!("[{}]", inner.join(","))
}

/// Render per-capability verdicts as JSON for the ask-door UI event.
fn json_capability_verdicts(verdict: &Verdict) -> String {
    let inner: Vec<String> = verdict
        .capability_verdicts
        .iter()
        .map(|(c, d)| format!("\"{}\":\"{}\"", c.as_str(), d.as_str()))
        .collect();
    format!("{{{}}}", inner.join(","))
}

/// Current Unix time in seconds.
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
/// interface to the desktop layer: guardian emits, the desktop layer (Rocky)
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

/// FNV-1a 64-bit hash, used for audit-chain linking.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Hash one audit-log link from sequence, previous hash, and payload.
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

/// Parse one audit-log line into its fields.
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

// ---------- Remembered decisions store (M2) ----------
//
// Persistent per-binary-hash + per-capability remembered allow/deny
// for `ask` capabilities only. This is the store behind the
// ask-door's `allow_remember_hash` choice (and a remembered deny).
//
// Identity seam (HELD, undecided): binary identity is the caller-
// supplied content hash today, written `hash:<hex>` in the file.
// Signer-vs-hash identity is not settled; the `hash:` prefix is the
// seam — a future `signer:<id>` identity can join the format without
// breaking existing lines, and hash entries keep meaning exactly
// "these bytes", never "this publisher". Guardian does not hash the
// binary itself: the caller (sniffer/router) supplies the hash, the
// same hash the Wine prefix naming uses (§6). Hash algorithm is the
// caller's contract; guardian only requires 8..=128 hex chars.
//
// Hard rules, enforced at remember time, at load time, AND at apply
// time (defence in depth against a hand-edited store):
// - only capabilities whose §5 default for that engine is `ask` can
//   be remembered — never over a hard deny (`fs-read-system`,
//   `spawn-process` for foreign engines), never an allow-default;
// - `qemu`/`wasm`/unknown engines can never be remembered and a
//   store entry naming them is ignored with a warning;
// - applying the store only rewrites caps whose base verdict is
//   `ask`, so a structural deny (unknown cap, wrong arch, qemu/wasm,
//   ...) can never be overridden by any entry.
//
// No ambient state: [`evaluate`] never touches the store. Only
// [`evaluate_remembered`], given an explicit store path and binary
// hash by the caller, consults it.
//
// File format v1 (hand-rolled, std-only): UTF-8 text, one entry per
// line, TAB-separated, `#` comments and blank lines ignored:
//
//   v1<TAB>engine<TAB>hash:<hex><TAB>capability<TAB>allow|deny
//      <TAB>created_unix<TAB>expires_unix
//
// `expires_unix` 0 = never expires (explicit revoke is the removal
// path; a default TTL is HELD pending maintainer confirmation, so none
// is invented here). Entries are written sorted by
// (engine, hash, capability) for stable diffs. Writes are atomic:
// temp file in the same directory, fsync, rename over the target
// (0600 on Unix). A corrupt line never crashes anything: load
// ignores it and returns a warning naming the line; valid lines in
// the same file still apply. Rewriting (remember/revoke) drops
// corrupt lines and reports them in the returned warnings.

use std::collections::BTreeMap;
use std::path::PathBuf;

/// One remembered decision. `decision` is `Allow` or `Deny`, never
/// `Ask` (remembering "ask me again" is just not remembering).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RememberedEntry {
    pub engine: String,
    /// Binary content hash, lowercase hex, without the `hash:` prefix.
    pub binary_hash: String,
    pub capability: Capability,
    pub decision: Decision,
    pub created_unix: u64,
    /// 0 = never expires.
    pub expires_unix: u64,
}

impl RememberedEntry {
    /// Whether this entry has expired at the given Unix time.
    pub fn is_expired(&self, now_unix: u64) -> bool {
        self.expires_unix != 0 && now_unix >= self.expires_unix
    }
    /// Serialise to the on-disk line format.
    fn to_line(&self) -> String {
        format!(
            "v1\t{}\thash:{}\t{}\t{}\t{}\t{}",
            self.engine,
            self.binary_hash,
            self.capability.as_str(),
            self.decision.as_str(),
            self.created_unix,
            self.expires_unix
        )
    }
}

/// Normalise/validate a caller-supplied binary hash: 8..=128 hex
/// chars, returned lowercase. `None` = not a hash we will key on.
pub fn normalize_binary_hash(hash: &str) -> Option<String> {
    let h = hash.strip_prefix("hash:").unwrap_or(hash);
    if (8..=128).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(h.to_ascii_lowercase())
    } else {
        None
    }
}

/// Why a decision may not be remembered, or `None` if it may. The
/// single gate used by remember, load, and (implicitly) apply.
fn remember_refusal(engine: &str, cap: Capability, decision: Decision) -> Option<String> {
    if decision == Decision::Ask {
        return Some("cannot remember an ask decision".into());
    }
    if !is_approvable_engine(engine) {
        return Some(format!(
            "engine {engine} is not approvable (qemu/wasm/unknown are never rememberable)"
        ));
    }
    match default_capability_verdict(engine, cap) {
        Decision::Ask => None,
        Decision::Deny => Some(format!(
            "{} is hard-deny for {engine}; remembered decisions never override a hard deny",
            cap.as_str()
        )),
        Decision::Allow => Some(format!(
            "{} already allows for {engine}; nothing to remember",
            cap.as_str()
        )),
    }
}

/// In-memory remembered-decisions store, keyed by
/// (engine, binary_hash, capability). Engine is part of the key so a
/// grant remembered under one engine never leaks to another engine
/// interpreting the same bytes.
#[derive(Debug, Default, Clone)]
pub struct RememberedStore {
    entries: BTreeMap<(String, String, Capability), RememberedEntry>,
}

impl RememberedStore {
    /// Construct a new value with the given fields.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of stored entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no entries are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// All entries, sorted by (engine, hash, capability).
    pub fn entries(&self) -> Vec<&RememberedEntry> {
        self.entries.values().collect()
    }

    /// Look up a value by key; `None` when absent.
    pub fn get(
        &self,
        engine: &str,
        binary_hash: &str,
        cap: Capability,
    ) -> Option<&RememberedEntry> {
        let hash = normalize_binary_hash(binary_hash)?;
        self.entries.get(&(engine.to_string(), hash, cap))
    }

    /// Insert/replace one entry after the remember gate. Returns the
    /// refusal reason on `Err`; the store is unchanged then.
    pub fn remember(
        &mut self,
        engine: &str,
        binary_hash: &str,
        cap: Capability,
        decision: Decision,
        created_unix: u64,
        expires_unix: u64,
    ) -> Result<(), String> {
        if let Some(why) = remember_refusal(engine, cap, decision) {
            return Err(why);
        }
        let hash = normalize_binary_hash(binary_hash)
            .ok_or_else(|| format!("invalid binary hash: {binary_hash}"))?;
        if expires_unix != 0 && expires_unix <= created_unix {
            return Err("expires_unix must be 0 (never) or after created_unix".into());
        }
        self.entries.insert(
            (engine.to_string(), hash.clone(), cap),
            RememberedEntry {
                engine: engine.to_string(),
                binary_hash: hash,
                capability: cap,
                decision,
                created_unix,
                expires_unix,
            },
        );
        Ok(())
    }

    /// Remove entries matching the hash, optionally narrowed by
    /// engine and/or capability. Returns how many were removed.
    pub fn revoke(
        &mut self,
        engine: Option<&str>,
        binary_hash: &str,
        cap: Option<Capability>,
    ) -> usize {
        let Some(hash) = normalize_binary_hash(binary_hash) else {
            return 0;
        };
        let before = self.entries.len();
        self.entries.retain(|(e, h, c), _| {
            !(h == &hash
                && engine.is_none_or(|want| e == want)
                && cap.is_none_or(|want| *c == want))
        });
        before - self.entries.len()
    }

    /// Parse store text. Corrupt/invalid lines are ignored and
    /// reported in the warnings; valid lines still load. Never fails.
    pub fn parse(text: &str) -> (Self, Vec<String>) {
        let mut store = Self::new();
        let mut warnings = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_store_line(line) {
                Ok(entry) => {
                    // Duplicate key in file: last line wins, same as
                    // an upsert; note it so hand-edits are visible.
                    let key = (
                        entry.engine.clone(),
                        entry.binary_hash.clone(),
                        entry.capability,
                    );
                    if store.entries.insert(key, entry).is_some() {
                        warnings.push(format!(
                            "remembered-store line {}: duplicate entry, last wins",
                            i + 1
                        ));
                    }
                }
                Err(why) => {
                    warnings.push(format!("remembered-store line {} ignored: {why}", i + 1))
                }
            }
        }
        (store, warnings)
    }

    /// Load from disk. Missing file = empty store, no warning.
    /// Unreadable/non-UTF-8/corrupt file = empty-or-partial store
    /// plus warnings. Never crashes the verdict path.
    pub fn load(path: &Path) -> (Self, Vec<String>) {
        match std::fs::read(path) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(text) => Self::parse(&text),
                Err(_) => (
                    Self::new(),
                    vec![format!(
                        "remembered-store {} ignored: not valid UTF-8",
                        path.display()
                    )],
                ),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => (Self::new(), Vec::new()),
            Err(e) => (
                Self::new(),
                vec![format!("remembered-store {} ignored: {e}", path.display())],
            ),
        }
    }

    /// Serialise (header + sorted entries), the exact file format.
    pub fn to_text(&self) -> String {
        let mut out = String::from(
            "# guardian remembered decisions v1\n\
             # v1<TAB>engine<TAB>hash:<hex><TAB>capability<TAB>allow|deny\
             <TAB>created_unix<TAB>expires_unix (0=never)\n\
             # ask-capabilities only; qemu/wasm and hard-deny caps are \
             never rememberable.\n",
        );
        for entry in self.entries.values() {
            out.push_str(&entry.to_line());
            out.push('\n');
        }
        out
    }

    /// Atomic save: temp file in the same directory + fsync + rename.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        let mut tmp: PathBuf = dir.map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "remembered".into());
        tmp.push(format!(".{name}.tmp-{}", std::process::id()));
        let write_tmp = || -> io::Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(self.to_text().as_bytes())?;
            f.sync_all()
        };
        if let Err(e) = write_tmp() {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        // Best-effort directory fsync so the rename itself is durable.
        if let Some(d) = dir {
            if let Ok(f) = std::fs::File::open(d) {
                let _ = f.sync_all();
            }
        }
        Ok(())
    }
}

/// Parse one remembered-decisions store line.
fn parse_store_line(line: &str) -> Result<RememberedEntry, String> {
    let f: Vec<&str> = line.split('\t').collect();
    if f.len() != 7 || f[0] != "v1" {
        return Err("expected 7 TAB-separated fields starting with v1".into());
    }
    let engine = f[1];
    let hash = f[2]
        .strip_prefix("hash:")
        .and_then(normalize_binary_hash)
        .ok_or_else(|| format!("bad binary identity: {}", f[2]))?;
    let cap = Capability::parse(f[3]).ok_or_else(|| format!("unknown capability: {}", f[3]))?;
    let decision = match f[4] {
        "allow" => Decision::Allow,
        "deny" => Decision::Deny,
        other => return Err(format!("bad remembered decision: {other}")),
    };
    let created_unix: u64 = f[5].parse().map_err(|_| "bad created_unix".to_string())?;
    let expires_unix: u64 = f[6].parse().map_err(|_| "bad expires_unix".to_string())?;
    if expires_unix != 0 && expires_unix <= created_unix {
        return Err("expires_unix not after created_unix".into());
    }
    // Same gate as remember(): a hand-edited hard-deny / qemu / wasm
    // entry is corrupt as far as policy is concerned.
    if let Some(why) = remember_refusal(engine, cap, decision) {
        return Err(why);
    }
    Ok(RememberedEntry {
        engine: engine.to_string(),
        binary_hash: hash,
        capability: cap,
        decision,
        created_unix,
        expires_unix,
    })
}

/// Load, upsert one remembered decision, save atomically. Returns
/// load warnings (corrupt lines dropped by the rewrite). Refusals
/// (hard deny, qemu/wasm, bad hash, ...) are `InvalidInput` errors
/// and leave the file untouched.
pub fn remember_decision(
    path: &Path,
    engine: &str,
    binary_hash: &str,
    cap: Capability,
    decision: Decision,
    expires_unix: u64,
) -> io::Result<Vec<String>> {
    let (mut store, warnings) = RememberedStore::load(path);
    store
        .remember(engine, binary_hash, cap, decision, now_unix(), expires_unix)
        .map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?;
    store.save(path)?;
    Ok(warnings)
}

/// Load, revoke matching entries, save atomically (only if something
/// was removed). Returns (removed count, load warnings).
pub fn revoke_remembered(
    path: &Path,
    engine: Option<&str>,
    binary_hash: &str,
    cap: Option<Capability>,
) -> io::Result<(usize, Vec<String>)> {
    let (mut store, warnings) = RememberedStore::load(path);
    let removed = store.revoke(engine, binary_hash, cap);
    if removed > 0 {
        store.save(path)?;
    }
    Ok((removed, warnings))
}

/// Apply a loaded store to a base verdict at time `now_unix`. Only
/// caps whose base verdict is `Ask` can change; expired entries are
/// ignored (and noted). Overall decision is recomputed from the
/// per-capability map, except a base overall `Deny` with no denied
/// cap (structural deny, qemu/wasm, no caps) stays `Deny`.
pub fn apply_remembered(
    req: &Request,
    base: Verdict,
    binary_hash: &str,
    store: &RememberedStore,
    now_unix: u64,
) -> Verdict {
    let Some(hash) = normalize_binary_hash(binary_hash) else {
        let mut v = base;
        v.reasons.push(format!(
            "remembered-store not consulted: invalid binary hash {binary_hash}"
        ));
        return v;
    };
    let mut verdict = base;
    let mut applied = false;
    for (cap, cap_verdict) in &mut verdict.capability_verdicts {
        if *cap_verdict != Decision::Ask {
            continue; // allow stays, hard deny stays — never overridden
        }
        let Some(entry) = store.get(&req.engine, &hash, *cap) else {
            continue; // no entry (incl. hash/engine mismatch): ask again
        };
        if entry.is_expired(now_unix) {
            verdict.reasons.push(format!(
                "{}: remembered {} for hash:{} expired; asking again",
                cap.as_str(),
                entry.decision.as_str(),
                hash
            ));
            continue;
        }
        *cap_verdict = entry.decision;
        applied = true;
        verdict.reasons.push(format!(
            "{}: remembered {} for hash:{} (per binary hash + capability)",
            cap.as_str(),
            entry.decision.as_str(),
            hash
        ));
    }
    if applied {
        let mut decision = Decision::Allow;
        for (_, d) in &verdict.capability_verdicts {
            if d.severity() > decision.severity() {
                decision = *d;
            }
        }
        // Structural deny (no denied cap in the map) cannot be
        // upgraded; in practice `applied` implies an ask cap existed,
        // which implies a structurally valid request.
        if verdict.decision == Decision::Deny
            && !verdict
                .capability_verdicts
                .iter()
                .any(|(_, d)| *d == Decision::Deny)
        {
            decision = Decision::Deny;
        }
        verdict.decision = decision;
    }
    verdict
}

/// [`evaluate`] plus the remembered store — but only when the caller
/// explicitly passes both a store path and the binary hash. Either
/// missing = plain [`evaluate`], no ambient state, no file touched.
/// Store load warnings are appended to the verdict reasons
/// (ignore-and-report, never crash).
pub fn evaluate_remembered(
    req: &Request,
    binary_hash: Option<&str>,
    store_path: Option<&Path>,
) -> Verdict {
    evaluate_remembered_at(req, binary_hash, store_path, now_unix())
}

/// [`evaluate_remembered`] at an explicit time (expiry tests, replay).
pub fn evaluate_remembered_at(
    req: &Request,
    binary_hash: Option<&str>,
    store_path: Option<&Path>,
    now_unix: u64,
) -> Verdict {
    let base = evaluate(req);
    let (Some(hash), Some(path)) = (binary_hash, store_path) else {
        return base;
    };
    let (store, warnings) = RememberedStore::load(path);
    let mut verdict = apply_remembered(req, base, hash, &store, now_unix);
    verdict.reasons.extend(warnings);
    verdict
}
