# Rust Workspace Guidelines

These instructions apply to this repository — a root Rust workspace with
sources under `crates/`. The binding design contract is `docs/DESIGN.md`;
when this file and DESIGN.md disagree, DESIGN.md wins.

## Workspace Commands

Run commands from the repository root:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p bugwarden --features gen --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --locked
RUSTDOCFLAGS="-D warnings" cargo doc -p bugwarden --features gen --no-deps --document-private-items --locked
cargo test --workspace --all-targets --locked
cargo test --workspace --doc --locked
cargo deny check
```

Use the toolchain pinned in `rust-toolchain.toml` (repo root, currently
`1.100.0`). That pin, the `toolchain:` inputs in `.github/workflows/`, and
the `FROM rust:` tag in the `Dockerfile` all name the same version and move
together; `rust-msrv` (the MSRV) and `rust-beta` (`beta`) are the deliberate
exceptions. An input only installs that toolchain and sets the rustup
default, which `rust-toolchain.toml` outranks: a job compiles with the pin
unless it also overrides the toml. Both exceptions do, via an exported
`RUSTUP_TOOLCHAIN` plus an assert on `rustc --version`; anything else off
the pin needs the same two parts or it silently re-tests the pin. The
workspace MSRV is declared once in `Cargo.toml` (`rust-version = "1.88"`)
and `rust-msrv` reads it from there; do not introduce APIs or dependencies
which require a newer compiler without deliberately updating both the pin
and the MSRV policy. CI and reproducible local checks use the committed
`Cargo.lock`, so use `--locked` for verification.

## Workspace Architecture

- `bugwarden-core` is the portable domain layer: the guard policy engine
  (`policy`, `guard`) and the async Bugzilla REST client (`client`). It
  MUST NOT depend on `rmcp`, `axum`, `clap`, or any MCP/transport crate.
- `bugwarden` is the binary: clap CLI parsing, the rmcp MCP server, and the
  stdio / streamable-HTTP transports. It must not duplicate guard or client
  logic.
- Keep the dependency direction acyclic: `bugwarden -> bugwarden-core`,
  never the reverse.
- Both crates inherit `[workspace.package]` metadata and
  `[workspace.lints]` (`[lints] workspace = true` in each crate manifest).

## Security guard rules

The security guards are defined in `docs/DESIGN.md` as invariants numbered
**I1 onward**. DESIGN.md holds the authoritative list — read it there rather
than assuming an upper bound here. They are normative: reviewers verify every
one of them, and CI failures are never a reason to relax them.

- **NEVER weaken a guard to fix a build or test.** In particular, do not
  turn fail-closed behavior into fail-open (I4), do not vary the uniform
  denial text `Bug {id} is not accessible through this server` between
  denied and nonexistent bugs (I2), and do not surface filtered/dropped
  result counts to the client (I3). If a guard blocks a test, fix the test
  or the design — not the guard.
- The guard policy comes only from the operator's TOML file at startup and
  is immutable at runtime (I1). **The policy file must never become
  readable or writable through MCP** — no tool may expose rule names or
  match criteria, and no tool may create, modify, or point the server at a
  policy file.
- CLI/env flags may only tighten policy, never loosen it (I9).
- The Bugzilla API key must never appear in logs, error messages, or tool
  results; sanitize reqwest errors with `.without_url()` (I12). Never log
  secret material of any kind.
- In read-only mode, and for `global.disabled_tools`, write tools are
  removed from the tool listing (`ToolRouter::remove_route`), not merely
  made to error (I13).
- A bug id the policy would deny must not appear inside something the client
  IS shown — dependency/duplicate/`see_also` fields, history entries naming
  other bugs, and duplicate-marker comments are scrubbed at the
  `Capability::Summary` bar (I14), subject to the known limits DESIGN.md
  records. A new field that can carry a bug id extends the scrub.
- A write tool's upstream failure never carries Bugzilla's error text: its
  fixed first line, plus at most one hint from the code-keyed table in
  `server.rs` (`UPSTREAM_HINTS`, #323).
- **The audit stream is never reachable through any MCP surface** (I15) — no
  tool, resource, or prompt may read, list, or replay it.
- The discovery tools `bugzilla_products` and `bug_fields` return Bugzilla
  instance metadata exactly as Bugzilla returned it — **NEVER filtered
  against the guard policy**, because a policy-filtered catalog would itself
  be a policy-enumeration oracle. They are gated behind
  `global.allow_discovery` (default `false`), never filtered (I16).

## DESIGN.md Records Deliberate Decisions

docs/DESIGN.md is the sole design authority. It records decisions that may
look like accidents but are deliberate (for example the strict
`allow_private_comments = false` default, I5, and the absence of any
header-echo tool, I10); convenience, precedent, or other implementations
are never a justification for undoing them.

## Rust Style and APIs

- Follow `rustfmt`; use idiomatic ownership and borrowing rather than
  cloning to resolve a lifetime issue by default.
- Public items need rustdoc that explains purpose, relevant errors, and
  behavioral constraints. Keep crate documentation accurate.
- Module docs live in the module's own `//!`, never as a `///` on the `mod`
  declaration: one outer line there makes rustdoc resolve the *whole* merged
  block's intra-doc links in the parent scope, and the `unresolved link` error
  prints no file or line — only the offending doc text, which is the module's,
  never `lib.rs`.
- Return errors with actionable context (`anyhow` with context in the
  core crate). Do not use `unwrap`, `expect`, or panics in recoverable
  production paths.
- Keep `unsafe` forbidden. Do not weaken workspace lint configuration
  merely to silence a new warning.
- Prefer small, focused functions and exhaustive `match` expressions for
  externally meaningful enums (`Capability`, `Action`, `Access`).

## Async and Networking

- Do not block Tokio worker threads with synchronous I/O, sleeps, or
  process calls. Bound network operations with the client's configured
  timeout.
- Tracing goes to stderr always — stdout belongs to the stdio transport.
  A client string in a tracing field goes through `Capped`, on the audit
  record's 1024-char boundary, and as a `?` field, never `%`: `Capped`
  renders a quoted, escaped value that closes inside its own budget, so a
  value cannot forge a later `key=value` pair on the line, and
  `%Capped(..)` does not compile. Upstream error text is quoted the same
  way (`QuotedError`), Display through Debug, never `%e` and never `?e`
  on anyhow. A client-sized id array is logged as a count plus a
  `MAX_ASSESS_IDS` head.

## Tests and Dependencies

- Add focused unit tests alongside changed modules (`policy.rs`,
  `guard.rs`); use wiremock for HTTP-level integration tests in
  `crates/bugwarden-core/tests/` and, for server- and transport-level
  behavior, `crates/bugwarden/tests/`. The guard test list in DESIGN.md
  ("Testing") is the minimum bar, not a ceiling.
- Nothing a test awaits for an answer from the server may be awaited
  without a deadline: rmcp sets none, and `reqwest::Client::new()` sets
  none, so an unanswered request parks the binary and everything cargo
  queues behind it instead of failing one test. Three site classes, each
  with its own form. A request through an rmcp client — the `initialize`
  handshake and any later one included — goes through `bounded`. So does
  a direct `ServerHandler::call_tool` or `list_tools` await in
  `server.rs`'s tests, with no client or transport in between:
  `call_tool` reaches the same `dispatch`, and that is where the mutants
  which used to hang the suite lived. A hand-built POST to `/mcp` takes
  its client from `raw_client()` instead, because `send()` resolves at the
  response headers and only reqwest's own total timeout also covers the
  body. `bounded` and `CALL_DEADLINE` live in
  `crates/bugwarden/tests/common/deadline.rs`, `raw_client()` beside them
  in `common/raw_client.rs`, and the library's test module includes the
  same file by `#[path]`.
- A dependency change must update `Cargo.lock`, preserve the MSRV, and pass
  `cargo deny check`. Prefer the smallest compatible version change; do not
  run a broad `cargo update` as part of an unrelated change.
- `typos` runs as its own workflow and is not part of the verification
  commands above; `typos.toml` is an allowlist of deliberate spellings,
  never a mask for a real typo.
- Instruction-count benches (`cargo bench -p bugwarden-core --bench guard
  --features iai`) live in `perf.yml`, weekly and never a required check.
  They pin Callgrind Ir for classify and I14 scrub, not wall-clock. The
  `iai` feature keeps them off `cargo test --all-targets`.

## Commits and Pull Requests

- One logical, self-contained change per pull request. Independent concerns —
  two unrelated features, a feature and a drive-by refactor, mechanical
  reformatting and behavior changes — are separate PRs, even when they were
  developed together. A reviewer should be able to hold the whole PR in their
  head.
- Commit subjects follow Conventional Commits (repo's practice):
  `type(scope): imperative lowercase subject`, no trailing period, at most
  ~72 characters. Types in use: `feat`, `fix`, `docs`, `test`, `refactor`,
  `chore`, `ci`, `build`. Dependabot's automated bumps land as
  `build(deps)`, but that type is not reserved to it — humans use `build`
  and `build(deps)` for dependency, lockfile and packaging changes. The
  scope is the crate or area (`core` for bugwarden-core, `server` for the
  binary crate, `policy`, `release`, …) and is omitted for cross-cutting
  changes. The body explains what and why, wrapped at ~72 columns.
- `main` takes rebase merges only, so every commit in a PR lands on `main`
  verbatim: each commit must build and pass the workspace verification
  commands on its own (bisectability). Squash fixup noise before pushing;
  "address review" commits do not land on `main`.
- PR titles equal the primary commit subject and name the change, not the
  activity ("feat(server): add attachment download", never "Adding…" /
  "Updates for…" / "Misc fixes"). The PR body states what changed, why, and
  how it was verified; security-relevant changes name the DESIGN.md
  invariants they touch.
- Changes to guard behavior get an adversarial review against the DESIGN.md
  invariants before the PR is opened, and the findings addressed or
  explicitly rebutted in the PR body.

## Releases

A release is one push of an annotated tag; nothing is released by hand.

- The tag is the bare version, no `v` prefix (`0.1.0`, `0.2.0-rc.1`; a
  pre-release must be hyphenated semver, Cargo rejects `0.2.0rc1`), and
  must equal `[workspace.package] version` — the workflow refuses to build
  a tag that disagrees with the manifest. Bump the version in a normal PR
  first, then tag the merge commit on `main`.
- `.github/workflows/release.yml` then does everything: hermetic builds for
  x86_64-unknown-linux-gnu and aarch64-apple-darwin, an x86_64 `.deb` and
  `.rpm`, a GitHub release with all of those and their `.sha256` files (a
  tag that is not bare `X.Y.Z` is published as a pre-release and never
  becomes Latest, as it never becomes the image's `:latest`), and
  finally the crates.io publish — `bugwarden-core` before `bugwarden`,
  because the binary crate resolves its dependency from the index and cannot
  be packaged before core is there.
- Every released artifact is attested with
  `actions/attest-build-provenance` in the `release` job, between the
  artifact download and `gh release create`: a provenance failure must cost
  the tag rather than leave a published release nobody can verify. Subjects
  are `dist/*` less the `.sha256` files, so a new artifact is covered
  without editing the step. Verify with `gh attestation verify <file>
  --repo plusky/bugwarden`. crates.io gets its own provenance from Trusted
  Publishing. Each architecture's container digest is attested in the
  `container` job after push-by-digest and before smoke, so a provenance
  failure cannot publish `:$VERSION` / `:latest`; verify with
   `gh attestation verify oci://ghcr.io/plusky/bugwarden@<digest>
   --repo plusky/bugwarden`. The platform image child is attested alongside
   it and verified digest-pinned before smoke, so a single-platform pull
   verifies, and the `imagetools create` result digest is attested in
   `container-manifest` (inspect cross-checks the tag still points at it),
   with the job verifying `oci://ghcr.io/plusky/bugwarden@<digest>` before
   finishing; tag-based lookups are informational only.
- The same tag also ships the multi-arch container image
  `ghcr.io/plusky/bugwarden` (jobs `container`, `container-manifest`).
  `container` runs `scripts/container-smoke.sh` — ci.yml's own assertions —
  against the digest each architecture just pushed, so a misbehaving image
  fails its leg and `container-manifest` publishes no tag naming it; the
  rejected bytes stay in ghcr.io as an unreferenced digest, which
  push-by-digest makes unavoidable. `container` is a sibling of `publish`,
  not upstream of it — a broken image build must not hold back the crates.io
  release of a tag whose binaries already shipped.
- GitHub tarball, `.deb`, `.rpm` and container binaries are built with
  `cargo auditable` 0.7.5 so `cargo audit bin` / `rust-audit-info` work;
  the packaged ELF is stripped with `--keep-section=.dep-v0`.
- The `.deb`/`.rpm` come from `cargo-deb` and `cargo-generate-rpm`, both
  pinned to an exact version and installed `--locked`, reading
  `[package.metadata.deb]` / `[package.metadata.generate-rpm]` in
  `crates/bugwarden/Cargo.toml`. That layout deliberately mirrors the
  openSUSE spec in `devel:tools` — same binary, config, man and completion
  paths, same two example configs under `/etc/bugwarden/` marked noreplace
  in all three — so the packagings do not disagree about where a file
  lives. Two documented exceptions: the spec's `%doc` resolves to
  `/usr/share/doc/packages/bugwarden` on SUSE while these use the
  Fedora/Debian `/usr/share/doc/bugwarden`, and cargo-generate-rpm 0.16.1
  cannot emit rpm's `%license` flag. A new installed file is added to both
  metadata blocks AND to the spec. x86_64 only: OBS builds every tier-1
  arch from the source tarball, so these cover the distributions OBS does
  not, rather than replacing it.
- Two cargo-generate-rpm traps the workflow works around, both of which
  fail silently if reintroduced: `auto-req` must be passed on the CLI,
  because in metadata every value but `no`/`disabled` is discarded; and the
  RPM `Version` is overridden with the `-`→`~` form of the tag, because RPM
  forbids `-` there and, unlike cargo-deb, cargo-generate-rpm will not
  convert it — leaving a pre-release that sorts *newer* than its own GA.
  The `package` job re-checks both, plus dependency discovery and the asset
  list, before `release` may run.
- Publishing uses crates.io Trusted Publishing over the workflow's OIDC
  token, so the repository stores no registry credential. Both crates must
  have this repository, workflow `release.yml`, and no environment
  configured under their crates.io *Trusted Publishing* settings; without
  that the publish job fails to authenticate.
- The publish step skips a crate whose version is already on crates.io, so a
  re-run of a partially failed release is safe. A published version can be
  yanked but never replaced: treat the tag push as irreversible, and prefer
  fixing forward with a new patch version.

## Follow-ups

- Blocking findings stay on the PR. Anything else — a follow-up, a nit, a future improvement — gets filed as a GitHub issue so it is not lost. Check for duplicates first; link the existing issue instead of opening a new one.
- Security-sensitive findings (guard bypasses, hidden-bug information, anything the audit stream redacts) go through the private route in `SECURITY.md`, never a public issue, PR comment or review body. The PR gets a content-free note that a private report exists.
