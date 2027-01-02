# guardian

Policy layer for Universal (amd64 host), aligned to
`universal-specs` AI-SPEC.md §5. Evaluated **before** any engine
launches a binary. Guardian decides and records; it never launches
anything itself.

Std-only Rust crate + CLI, zero dependencies. GPL-3.0-or-later.

## Policy

Input: `engine`, `format`, `arch`, `path`, requested capabilities.
Output: per-capability verdicts plus an overall decision —
`allow` / `ask` / `deny` with reasons (deny beats ask beats allow).
There is no `warn` verdict (pre-round-4 terminology).

Exactly nine capabilities (AI-SPEC.md §5, in spec order):
`fs-read-home`, `fs-write-home`, `fs-read-system`, `network`,
`spawn-process`, `clipboard`, `display`, `audio`, `devices`.

Default verdicts — the §5 matrix below is **settled, confirmed by
the maintainers 2026-12-29** (not a proposal):

| Capability | `native` | `wine` / `darling` / `dos` | `qemu` / `wasm` |
|---|---|---|---|
| `fs-read-home` | allow | ask | deny |
| `fs-write-home` | allow | ask | deny |
| `fs-read-system` | allow | deny (beyond prefix/container) | deny |
| `network` | allow | ask | deny |
| `spawn-process` | allow | deny (outside engine process tree) | deny |
| `clipboard` | allow | ask | deny |
| `display` | allow | allow | deny |
| `audio` | allow | allow | deny |
| `devices` | allow | ask | deny |

- `ask` = prompt the user once; remember per binary hash if they
  choose (`allow_remember_hash`).
- `.COM` routes to `dos`, so the `dos` column applies to `.COM`
  unchanged — no separate `.COM` defaults.
- **`qemu` / `wasm` are not approvable — settled default `deny`,
  never `ask`** (confirmed the maintainers 2026-12-29). They are kept
  in the engine set with `routed: false`, but a request naming
  them is always overall `deny` with every requested capability
  `deny` — even with no capabilities requested — and no ask-door
  event is ever emitted for them.
- **Default deny.** Unknown engine, format, arch, or capability →
  deny, with every requested capability `deny`. Wrong arch or
  format for the engine → deny. Non-absolute path → deny. Legacy
  capability names (`fs-home`, `fs-root`, `net`, `exec-child`) are
  unknown capabilities, not aliases, and deny.
- Engines (§4): `native` = elf on x86_64 **or i386**,
  `wine` = pe on x86_64 or i386 via WoW64, `darling` = macho on
  x86_64 **or i386**, `dos` = mz-dos|com (arch `none`). Canonical
  spec spellings preferred; legacy `amd64`, `mach-o`, `mz`, `i8086`
  still accepted as aliases.

## Ask-door event

An `ask` verdict can emit one line of JSON conforming to
[`docs/ask-door.schema.json`](docs/ask-door.schema.json)
(`schema: guardian.ask_door/1`), including the per-capability
verdict map. That event is the entire interface to the desktop
layer: guardian emits, the desktop layer (Rocky) renders it (jiggle) and collects
`allow_once` / `allow_remember_hash` / `deny`. Guardian does not
touch Rocky/Torus. `--warn-door` / `warn_door_event_json` remain as
deprecated aliases emitting the same ask-door event.

## Remembered decisions (M2)

The store behind `allow_remember_hash`: persistent remembered
`allow`/`deny` per **binary hash + capability** (engine-scoped, so a
grant never leaks across engines), for **`ask` capabilities only**.

- Never over a hard deny (`fs-read-system`, `spawn-process` for
  foreign engines), never an allow-default, never `qemu`/`wasm` or
  an unknown engine — refused at remember time, ignored-with-warning
  if hand-edited into the file, and apply only ever rewrites caps
  whose base verdict is `ask`, so a structural deny cannot be
  remembered away either.
- No ambient state: `evaluate` never touches the store.
  `evaluate_remembered(req, Some(hash), Some(path))` consults it
  only when the caller passes both. Hash/engine mismatch or an
  expired entry = ask again.
- Identity seam (**held, undecided**): identity is the
  caller-supplied content hash, written `hash:<hex>` (8–128 hex
  chars; guardian does not hash the binary itself). Signer-vs-hash
  is not settled — the `hash:` prefix leaves room for a future
  `signer:<id>` without breaking existing lines.
- Format v1, hand-rolled TSV, `#` comments ignored, entries sorted:

  ```
  v1<TAB>engine<TAB>hash:<hex><TAB>capability<TAB>allow|deny<TAB>created_unix<TAB>expires_unix
  ```

  `expires_unix` 0 = never (no default TTL invented — **held**,
  the maintainers' call; `--ttl-days`/`--expires-unix` set one explicitly,
  `revoke-remembered` removes). Writes are atomic (temp file +
  fsync + rename, 0600). A corrupt line is ignored and reported
  (verdict reasons / stderr), never a crash; valid lines still
  apply. Rewriting drops corrupt lines and reports them.

## Audit log

Append-only, hash-chained, one line per verdict:

```
seq<TAB>prev_hash_hex<TAB>hash_hex<TAB>verdict_json
```

Hash is hand-rolled **FNV-1a 64-bit** (std has no SHA; crate is
std-only). **FNV is not cryptographic.** The chain is tamper-*evident*
against naive edits — changing, deleting, or reordering a line breaks
`verify-audit` — but an attacker who can rewrite the whole file can
recompute it, and truncating the tail leaves a valid prefix. It is an
integrity tripwire, not proof. Upgrade path: swap in SHA-256 when a
crypto dependency is allowed; the line format does not change.

## CLI

```sh
guardian eval --engine wine --format pe --arch i386 \
    --path /opt/app/run.exe --cap display --cap network \
    --audit audit.log --ask-door \
    --binary-hash 0123456789abcdef --remembered-store remembered.tsv
guardian remember --remembered-store remembered.tsv --engine wine \
    --binary-hash 0123456789abcdef --cap network --decision allow
guardian list-remembered remembered.tsv
guardian revoke-remembered remembered.tsv \
    --binary-hash 0123456789abcdef --cap network
guardian verify-audit audit.log
```

`eval` prints verdict JSON on stdout (including
`capability_verdicts`), plus the ask-door event line when
`--ask-door` is given and the verdict is ask.
Exit codes: allow `0`, ask `2`, deny `3`, usage `64`, I/O error `1`.

## Tests

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

Nine-capability table (§5 settled defaults: all 9 ×
native/wine/darling/dos at table and `evaluate()` level, `.COM`
= `dos` defaults unchanged, qemu/wasm deny-never-ask), policy
matrix (allow/ask/deny incl. native/darling i386, unknown +
wrong-arch default deny), ask-door
emission/escaping, audit chain append/verify, and
tamper/delete/reorder detection. Remembered store
(`tests/remembered.rs`): remember-allow/deny, ask-only gate
exhaustively (every engine × 9 caps × allow/deny/ask), hard-deny +
qemu/wasm never rememberable or overridable (incl. hand-edited
store), corrupt file
ignore-and-report, revoke (one cap / whole hash), hash/engine
mismatch asks again, expiry, no-ambient-store, CLI round-trip.

## Documentation

- Project documentation: see the `docs/` directory.
- [Style guide](docs/STYLE.md) — design, documentation, and code style for this project family.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).
