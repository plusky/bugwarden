<p align="center">
  <img src="https://raw.githubusercontent.com/plusky/bugwarden/main/assets/logo.svg" alt="bugwarden logo" width="180">
</p>

# bugwarden

![Build Status](https://github.com/plusky/bugwarden/actions/workflows/ci.yml/badge.svg?branch=main)
[![Crates.io](https://img.shields.io/crates/v/bugwarden)](https://crates.io/crates/bugwarden)
[![Docs](https://docs.rs/bugwarden/badge.svg)](https://docs.rs/bugwarden)
[![License](https://img.shields.io/crates/l/bugwarden)](https://github.com/plusky/bugwarden/blob/main/LICENSE)

**bugwarden** is a Model Context Protocol (MCP) server, written in Rust, with
operator-controlled security guards. It exposes a Bugzilla instance to LLM
clients — querying bugs,
searching, reading comments and history, and (where permitted) updating bugs —
while a policy file that the model can neither see nor change decides, per bug,
what the model is allowed to do.

The Bugzilla REST API already enforces *user* permissions via the API key. What
it cannot do is enforce a *narrower* set of permissions for an AI agent acting
on that user's behalf. bugwarden sits in between: the operator writes a small
TOML policy ("embargoed security bugs are invisible", "on the Security product
the agent may only read summaries and leave comments", "nothing younger than a
week exists"), and every tool call is checked against it before Bugzilla is
touched or data is returned.

## Getting started

The shortest path to a working setup: the MCP client launches bugwarden
itself (the stdio transport), read-only, under a policy that hides every bug
that is not world-readable.

1. **Install it.** `sudo zypper install bugwarden` on openSUSE Tumbleweed,
   or `cargo install bugwarden` (needs a C compiler and `cmake`). Packages,
   the container image and source builds are under
   [Installation](#installation).

2. **Create a Bugzilla API key**, in Bugzilla under *Preferences → API
   Keys*. bugwarden acts as that account; the policy can only narrow what
   the account may do.

3. **Write a policy**, for example `~/.config/bugwarden/policy.toml`:

   ```toml
   # What happens to a bug no rule matches.
   default_action = "allow"

   [global]
   read_only = true            # offer no write tools at all

   [[rule]]
   name = "restricted-bugs"
   action = "deny"             # answered as if the bug did not exist
   [rule.match]
   group_restricted = true     # every bug that is not world-readable
   ```

   The file is read once, at startup: restart the server after editing it.
   Without `--policy` an allow-all policy applies — every bug the key can
   reach, writes included — so always name a file.

4. **Register it with your MCP client.** The format varies by client. Give
   the policy as an absolute path — the client starts the server without a
   shell, so `~` is not expanded — and the binary by its full path if it is
   not on the client's `PATH`:

   ```json
   {
     "mcpServers": {
       "bugzilla": {
         "command": "bugwarden",
         "args": [
           "--bugzilla-server", "https://bugzilla.opensuse.org",
           "--transport", "stdio",
           "--policy", "/home/you/.config/bugwarden/policy.toml"
         ],
         "env": {
           "BUGZILLA_API_KEY": "YOUR_BUGZILLA_API_KEY"
         }
       }
     }
   }
   ```

   This guards what the model does through MCP. A client that also gives
   its model shell or file access as your user lets it read the key and the
   policy from disk; there, run the [HTTP transport](#http-transport-default)
   with a [server-held key](#server-held-key-mode-fleet-deployments) under
   another account.

5. **Try it.** Ask the model to call `mcp_server_info`: its `policy` block
   reports `rule_count: 1` and `read_only: true`. Then ask for a public bug
   you know exists. A bug the policy hides is answered
   `Bug {id} is not accessible through this server`, exactly like one that
   does not exist, and is absent from search results.

   If the server does not show up in the client, run the same command with
   the same environment in a terminal: the startup error is on stderr. If
   *every* bug is not accessible, the key or the server URL is wrong — the
   answer is the same by design, and `RUST_LOG=bugwarden=debug` puts the
   reason on stderr.

Where to go from here:

- **Hide or restrict more.** [`examples/policy.toml`](examples/policy.toml)
  is a commented worked example; the [Policy file
  reference](#policy-file-reference) lists every key.
- **Let the model write.** Remove `read_only`. `allow` then grants every
  write to an existing bug; filing stays refused while a rule consults
  `group_restricted` (see `create` under [capabilities](#capabilities)). To
  grant less, use `restrict` rules, whose list is the whole grant, reads
  included.
- **Serve several users from one server.** The [HTTP
  transport](#http-transport-default) and the [container image](#container).
- **See what the guard decided and hid.** The [Audit stream](#audit-stream).
- **Know what the guard promises.** The [Security model](#security-model).

## Features

- **Complete Bugzilla tool surface**: bug details, history, comments,
  attachment metadata and content, quicksearch, comment/status/field/
  assignee/CC/dependency updates, duplicate marking, bug filing, attachment
  upload, server info, quicksearch syntax docs, and a bug-summarization
  prompt tool.
- **Guard policy engine**: per-bug `allow` / `deny` / `restrict` decisions
  matched on product, component, group, keyword, status, severity, priority,
  whiteboard, summary, group-restrictedness, bug age, and authorship (whether
  the requesting account filed the bug) — with a fine-grained 13-capability
  vocabulary for `restrict`.
- **No existence oracle**: a policy-denied bug is indistinguishable from a
  nonexistent one.
- **Silent search filtering**: denied bugs simply never appear in search
  results; summary-only bugs appear redacted.
- **Minimum-age quarantine**: `min_bug_age_days` makes recently filed bugs
  (the ones most likely to contain not-yet-triaged sensitive data) invisible.
- **Read-only mode and tool disabling** remove write tools from the MCP tool
  listing entirely — clients never see them, rather than seeing them error.
- **Audit stream**: an operator-only JSONL record of every tool call — the
  guard's verdict, the deciding rule, the bug ids it suppressed — with
  fail-closed modes that hold back further work while records cannot be
  persisted. The stream is the operator's half of the bargain the guard
  makes with the client, and no MCP surface can reach it.
- **Two transports**: streamable HTTP (per-request API key header, or a
  server-held key via `--api-key-file` for fleet deployments) and stdio
  (subprocess launch by a desktop MCP client).
- Single static binary, async throughout (tokio + [rmcp](https://crates.io/crates/rmcp)),
  shipping with a man page and bash/zsh/fish completions.

## Security model

### The guard concept

The guard policy is loaded **once, at startup**, from a TOML file passed via
`--policy` (or `BUGWARDEN_POLICY`). It lives on the operator's filesystem. The
MCP client — i.e. the model — has no tool to read it, list its rules, or
modify it. `mcp_server_info` intentionally exposes only coarse facts: the rule
count, the default action, `min_bug_age_days`, whether the server is
read-only, and which tool names are disabled. Rule names and match criteria
are never revealed.

Every tool that takes a bug id first fetches the bug's classification metadata
(product, groups, keywords, creation time, …) and evaluates the policy
**before** any side effect happens or any data is returned. The only exception
is `bug_url`, which computes a URL string locally and contacts nothing.

### Invariants

- **Uniform denial.** A denied bug and a nonexistent bug produce the exact
  same response: `Bug {id} is not accessible through this server`. No wording
  or detail difference can be used as an existence oracle for embargoed bugs.
- **Silent search filtering.** Search results are post-filtered through the
  policy; the client is never told how many results were dropped or that
  filtering happened at all. The operator is: a server-side debug log
  records it, and an audited deployment gets the scan's counts and the
  withheld ids in the audit stream.
- **Fail closed.** If the classification fetch fails, if a bug is absent from
  the response, or if a rule consulted for the operation being decided cannot
  be decided because the bug object did not carry a field that rule asks
  about — or, for the identity criterion `created_by_me`, because the
  bug–caller relationship could not be established — the bug is treated as
  denied — never as allowed. (A rule scoped away from the operation via
  `operations` is not consulted at all — scoping changes which rules run,
  never how a consulted rule resolves.)
- **Private-comment gate.** Private comments are returned only when the policy
  sets `allow_private_comments = true` **and** the individual call opts in
  with `include_private = true`. Either alone is not enough.
- **Custom fields cannot smuggle writes.** `update_bug_fields.custom_fields`
  and `create_bug.custom_fields` accept only keys starting with `cf_`;
  anything else (e.g. `groups`, `cc`, `assigned_to`) is rejected before
  Bugzilla is contacted.
- **Custom fields cannot smuggle links either.** A Bugzilla "Bug ID" custom
  field is a link like `depends_on`. A served bug body is judged by JSON
  type with no lookup (stock Bugzilla renders only that custom type as a
  number), while a history change and a write are judged by looking the
  field's type up by name from Bugzilla — so a hidden bug named in such a
  field is scrubbed from `bug_info`, `bugs_quicksearch` and `bug_history`,
  and a write naming one must pass the same `summary` check as any other
  link target. Such a field takes a numeric bug id or an empty value; a
  value the server cannot judge (an alias, an object) is refused, and a
  call may set at most 50 custom fields.
- **The API key never leaks.** The Bugzilla API key is never written to logs,
  error messages, or tool results; HTTP errors are sanitized so that a key
  passed as a URL query parameter cannot appear in error text.
- **CLI can only tighten.** `--read-only` ORs into the policy's read-only
  flag; there is no CLI switch that loosens the policy.

### Deliberate omissions and strict defaults

- **No header-echo tool.** Incoming request headers — including the API-key
  header — are never exposed to the model.
- **Private comments default to off.** The default policy has
  `allow_private_comments = false`, so a policy file is required to enable
  them.
- **`update_bug_fields` and `create_bug` custom fields are restricted** to
  `cf_*` keys as described above.
- **HTTP is deny-by-default.** The http transport refuses to start without a
  bearer token unless `--insecure-no-auth` says so explicitly; see
  [Authentication and scopes](#authentication-and-scopes).

## Installation

### openSUSE (zypper)

bugwarden is packaged in openSUSE Tumbleweed:

```bash
sudo zypper install bugwarden
```

For other openSUSE distributions (Leap 16.x, Slowroll), packages are built in
the [`devel:tools`](https://build.opensuse.org/package/show/devel:tools/bugwarden)
project on the openSUSE Build Service.

The package installs worked-example configuration files —
`/etc/bugwarden/policy.toml` (guard policy) and `/etc/bugwarden/audit.toml`
(audit stream) — marked `%config(noreplace)`, so local edits survive package
upgrades. Neither is loaded implicitly: the server reads a policy only when
one is named via `--policy` / `BUGWARDEN_POLICY`, and an audit configuration
only via `--audit-config` / `BUGWARDEN_AUDIT_CONFIG`, so installing the
package does not by itself activate anything.

### .deb / .rpm from the release page

Every [release](https://github.com/plusky/bugwarden/releases) carries an
x86_64 `.deb` and `.rpm` next to the tarballs, each with a `.sha256`:

```bash
sudo apt install ./bugwarden_<version>-1_amd64.deb   # Debian, Ubuntu
sudo dnf install ./bugwarden-<version>-1.x86_64.rpm  # Fedora, RHEL
```

`apt`/`dnf` rather than `dpkg -i`/`rpm -i` because neither of the latter
resolves dependencies. Both packages are built on current Ubuntu and link
the system glibc, so they need a comparably recent one (2.38+ as of
writing; the package's own `Depends`/`Requires` is authoritative). On an
older enterprise base such as RHEL 9 or Debian 12 the install will refuse
— use the container image or build from source there.

Same layout as the openSUSE package above, including both
`/etc/bugwarden/*.toml` example configs marked noreplace — so an upgrade
keeps local edits, and installing still activates nothing on its own. On
openSUSE prefer the OBS package: these two are x86_64 only and would
conflict with its completion subpackages, while OBS covers every tier-1
architecture.

### Container image

```bash
podman pull ghcr.io/plusky/bugwarden
```

A multi-architecture (amd64/arm64) image for HTTP-transport deployments — no
Rust toolchain needed. See [Container](#container) for the run contract.

### crates.io (cargo)

```bash
cargo install bugwarden
```

This installs the `bugwarden` binary into `~/.cargo/bin`. Unlike the openSUSE
package it ships no configuration files — copy
[`examples/policy.toml`](examples/policy.toml) somewhere and name it via
`--policy`.

### From source

```bash
git clone https://github.com/plusky/bugwarden
cd bugwarden
cargo build --release
# binary at target/release/bugwarden
```

Release artifacts embed the crate list for `cargo audit bin`; a local
`cargo build --release` does not.

The repository pins its Rust toolchain via `rust-toolchain.toml`; `cargo`
picks it up automatically (rustup-managed installs). Any recent stable Rust
works if you build without the pin. The build compiles `aws-lc-sys` from
source, so it needs a C toolchain (a C compiler and `cmake`) as well as
Rust — this applies to `cargo install bugwarden` too, not only a source
build.

### Man page and shell completions

Every release tarball carries the generated CLI assets next to the binary,
for a distribution package or a manual install to place:

| Path in the tarball | Conventional destination |
|---------------------|--------------------------|
| `man/bugwarden.1` | `/usr/share/man/man1/bugwarden.1` |
| `completions/bugwarden.bash` | `/usr/share/bash-completion/completions/bugwarden` |
| `completions/_bugwarden` | `/usr/share/zsh/site-functions/_bugwarden` |
| `completions/bugwarden.fish` | `/usr/share/fish/vendor_completions.d/bugwarden.fish` |

Man page and completions alike are derived from the clap command itself —
including the man page's `ENVIRONMENT` section, so every flag with an
environment variable is listed exactly once — by a second binary behind the
`gen` cargo feature:

```bash
cargo run --locked -p bugwarden --features gen --bin bugwarden-gen
# or, to write somewhere else:
cargo run --locked -p bugwarden --features gen --bin bugwarden-gen -- /tmp/out
```

Without an argument the generator rewrites the committed copies under
`crates/bugwarden/`; with one it writes `man/` and `completions/` under that
directory instead. CI regenerates and diffs them, so the committed assets
cannot drift from the CLI. The feature gates only this generator — the
server binary never links `clap_complete` or `clap_mangen`, and a plain
`cargo build` skips it.

### TLS trust anchors and proxies

bugwarden validates the Bugzilla server's certificate against the **OS
trust store**, not a bundled root set. A Bugzilla instance behind a
corporate or internal CA works as soon as that CA is installed
system-wide — no bugwarden-side configuration is needed. The corollary: an
environment with no CA bundle at all — a `scratch` image, some minimal base
images — fails every HTTPS request to Bugzilla with a TLS handshake error.
Install `ca-certificates` in the image, or mount the host's bundle into it.
The [published image](#container) needs neither: its
`gcr.io/distroless/static-debian13` base ships the `ca-certificates` bundle.

`HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` from the environment are honored
for outbound Bugzilla traffic. Every request to Bugzilla — authenticated
REST calls and the unauthenticated quicksearch-syntax page alike — carries
`User-Agent: bugwarden/<version> (+https://github.com/plusky/bugwarden)`, so
the instance's access log names this build rather than an anonymous HTTP
client. The header carries nothing else: no key material, no policy path,
no host.

## Usage

> **Note:** some Bugzilla deployments protect their interactive host with an
> anti-bot challenge that rejects API clients regardless of credentials. If
> tools fail with "response body is not valid JSON", check whether the
> instance offers a dedicated API host (for example `apibugzilla.suse.com`
> instead of `bugzilla.suse.com`) and point `--bugzilla-server` at that.

### HTTP transport (default)

The server listens on `http://<host>:<port>/mcp`.

#### Authentication and scopes

Unlike stdio — where the client already owns the process it launched — HTTP
serves anyone who can reach the port, and in [server-held key
mode](#server-held-key-mode-fleet-deployments) that means serving them with the
deployment's own Bugzilla credential. Authentication is therefore **mandatory
and deny-by-default**. Two tokens define two scopes:

| Variable | Scope | Tools |
| --- | --- | --- |
| `BUGWARDEN_HTTP_TOKEN` | write | every tool this deployment's policy serves |
| `BUGWARDEN_HTTP_READ_TOKEN` | read | the read tools only |

Either may be set alone. A caller presents its token as `Authorization: Bearer
<token>`, which is compared in constant time; anything else — no header, the
wrong token, another scheme, an unrouted path — gets the same empty `401` with
`WWW-Authenticate: Bearer`, so probing tells a stranger nothing.

A read-scope caller is offered only the read tools in `tools/list`, and calling
a write tool anyway is answered exactly as calling a tool that does not exist,
with no Bugzilla request made. The split is the same set `--read-only` removes
from the tool router, so the two cannot drift. Because the advertised tool set
depends on the credential, a client that caches `tools/list` across tokens will
show a stale list.

Tokens are never accepted as command-line flags — argv is world-readable via
`ps` — so they come from the environment only. bugwarden reads no `.env` file:
supply them through the container runtime, or through a systemd unit's
`EnvironmentFile=` written with a restrictive umask.

Mint one token and keep it: the clients have to present the same value, so a
token generated inline on the command line (`BUGWARDEN_HTTP_TOKEN=$(openssl
rand -hex 32) bugwarden …`) starts a server nobody can talk to.

```bash
umask 077
openssl rand -hex 32 > /etc/bugwarden/http-token
```

```bash
export BUGWARDEN_HTTP_TOKEN="$(cat /etc/bugwarden/http-token)"

bugwarden \
  --bugzilla-server https://bugzilla.opensuse.org \
  --policy /etc/bugwarden/policy.toml \
  --host 127.0.0.1 --port 8000
```

Under systemd, name the file in an `EnvironmentFile=` instead — one
`BUGWARDEN_HTTP_TOKEN=<value>` line, mode 0600 — so the value never reaches a
shell history or a `ps` listing.

The server refuses to start — before the port is bound, exit status `1` — when:

- the http transport is in use (it is the default) with no token and no
  `--insecure-no-auth`;
- `--insecure-no-auth` is combined with either token;
- a token is shorter than 32 characters, or contains anything but printable
  non-space ASCII;
- the read token equals the write token.

Tokens set while running over stdio are ignored, and so is `--insecure-no-auth`
— there is no network principal to authenticate there.

`--insecure-no-auth` serves the endpoint with no authentication at all: every
caller reaching the port gets the full write scope. It is a command-line flag
with no environment variable, so no ambient value can turn authentication off,
and the server says so loudly at startup.

> **The transport is plaintext HTTP.** A bearer token sent over it is readable
> by anything on the path, so do not expose the port beyond a trusted network
> without terminating TLS in front of it (reverse proxy, service mesh, or an
> SSH tunnel).
>
> **A static bearer token is not MCP's OAuth 2.1 authorization flow.** A client
> that only implements the spec's `401` → resource-metadata → OAuth dance will
> not authenticate; use one that lets you set a header. And the token
> authenticates a *deployment*, not a caller: audit records carry no
> `principal` and no `work_context`. Both slots are reserved for a validator
> that can prove *which* caller made a call and *what work* it was authorized
> under, which stays
> [issue #32](https://github.com/plusky/bugwarden/issues/32)'s job.

#### Bugzilla credentials

Each client request carries the Bugzilla API key in an HTTP header (default
header name: `ApiKey`), so one server can serve multiple users with their own
keys. This is independent of the bearer gate above: bearer authenticates the
caller to bugwarden, the API key authenticates bugwarden's request to Bugzilla.

MCP client configuration (exact format varies by client) — both headers are
required over http, one for each hop:

```json
{
  "mcpServers": {
    "bugzilla": {
      "url": "http://127.0.0.1:8000/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_BUGWARDEN_HTTP_TOKEN",
        "ApiKey": "YOUR_BUGZILLA_API_KEY"
      }
    }
  }
}
```

In [server-held key mode](#server-held-key-mode-fleet-deployments) drop the
`ApiKey` line: the server supplies the Bugzilla key, so `Authorization` is the
only credential a client holds — which is the point of that mode.

The header name is configurable with `--api-key-header`. For Bugzilla
instances that reject the `api_key` query parameter and require
`Authorization: Bearer` (e.g. Red Hat Bugzilla), add `--use-auth-header` —
this affects only server-to-Bugzilla authentication, not the client-facing
header.

Choose the placement the deployment in front of you honours: the query
parameter is what stock Bugzilla accepts, and what BMO still accepts
but documents as deprecated — BMO's supported forms are its own
`X-Bugzilla-API-Key` header and OAuth2 bearer tokens. The Bearer token
is the Red Hat form, and no other header form is sent. If the network
path between bugwarden and Bugzilla strips the chosen form — a proxy
dropping headers, a gateway rewriting query strings — every request
arrives anonymous: reads quietly narrow to what an anonymous caller may see,
and writes fail with "You must log in before using this part of
Bugzilla" (code 410). The key itself is fine in that state; switch the
placement to the form that survives the path. When the guard policy
consults identity, the startup preflight names this cause before the
server starts serving.

#### Server-held key mode (fleet deployments)

With `--api-key-file` the Bugzilla API key belongs to the *server*: every
request is served with the key read from that file, clients present no
credential at all, and the per-request header is not consulted — a request
that does carry one is served with the server's key, and the header value is
never read. There is **no fallback between the two modes in either
direction** (handing clients the real key would let them bypass the guard by
talking to Bugzilla directly). This fits deployments where the key is
provisioned as a container secret or a systemd credential
(`LoadCredential=bugzilla-key:/etc/bugwarden/bugzilla-key` plus
`--api-key-file ${CREDENTIALS_DIRECTORY}/bugzilla-key`):

```bash
export BUGWARDEN_HTTP_TOKEN="$(cat /etc/bugwarden/http-token)"

bugwarden \
  --bugzilla-server https://bugzilla.opensuse.org \
  --policy /etc/bugwarden/policy.toml \
  --api-key-file /run/secrets/bugzilla-key \
  --host 127.0.0.1 --port 8000
```

The file's content is trimmed, so a trailing newline is fine; an empty or
unreadable file is a startup error naming the path (never its contents). The
file is read exactly once, at startup — rotating the key requires a restart.
Keep it mode 0600: bugwarden warns when group or others can access it.

One policy consequence to know: in this mode every client authenticates to
Bugzilla — and resolves identity — as the service account that owns the key,
so a policy rule matching on `created_by_me` describes that one account's
bug reports for *all* clients, not each caller's own. bugwarden warns at
startup when server-held mode meets such a policy.

### stdio transport

For MCP clients that launch the server as a subprocess and speak over
stdin/stdout. There are no per-request HTTP headers here, so the API key must
be provided up front via `--api-key` / `BUGZILLA_API_KEY` or `--api-key-file`
(starting without one is an error). One request is one newline-delimited
line, bounded by the same cap as an HTTP POST body (see
`global.max_attachment_bytes` below); a line that runs past it is refused,
the transport closes and the process exits `1`, since nothing can be sent
back for a request that was never parsed. That refusal is logged at `WARN` —
it is the cap doing its job, not something to page an operator about. Beside
it the MCP library echoes the same reason at `ERROR`, and before a completed
handshake the server adds one `ERROR` of its own, the line that reports the
session is over; after a completed handshake the library's echo is the only
`ERROR` there is. The first JSON-RPC message the server parses has to open a
session — `initialize`, or a request whose `_meta` declares the handshake-free
lifecycle (see *MCP protocol revisions* below); a `ping` or a `server/discover`
probe may come first and commits neither. A line that is no JSON-RPC message at
all does not count as that first message: an unparsable one is dropped, a
well-formed one of the wrong shape is answered `-32600`, and the server goes on
waiting either way. Any other opening message ends the process with exit `1`,
and there the log line and the `Error:` line the process exits with name only
the *kind* of message that arrived — never its content, whose size only the
cap bounds.

```bash
BUGZILLA_API_KEY=your_api_key \
  bugwarden \
  --bugzilla-server https://bugzilla.opensuse.org \
  --transport stdio \
  --policy /etc/bugwarden/policy.toml
```

MCP client configuration:

```json
{
  "mcpServers": {
    "bugzilla": {
      "command": "/usr/local/bin/bugwarden",
      "args": [
        "--bugzilla-server", "https://bugzilla.opensuse.org",
        "--transport", "stdio",
        "--policy", "/etc/bugwarden/policy.toml"
      ],
      "env": {
        "BUGZILLA_API_KEY": "YOUR_BUGZILLA_API_KEY"
      }
    }
  }
}
```

### Container

`ghcr.io/plusky/bugwarden` runs the HTTP transport on a distroless base with
no shell, as `nonroot` (uid 65532), built from the [`Dockerfile`](Dockerfile)
in this repository. It presets `MCP_TRANSPORT=http`, `MCP_HOST=0.0.0.0`,
`MCP_PORT=8000` and `BUGWARDEN_POLICY=/etc/bugwarden/policy.toml`; everything
else comes from the environment variables in the
[CLI reference](#cli-reference) below. The bearer tokens are environment-only
by design, and `--insecure-no-auth` is the one setting with no environment
variable at all — see
[Authentication and scopes](#authentication-and-scopes), which applies here
unchanged.

Mint the token once into a file — generating it inline would start a server
nobody can talk to — and hand the file to the runtime, so the value never
reaches argv or a shell history:

```bash
umask 077
printf 'BUGWARDEN_HTTP_TOKEN=%s\n' "$(openssl rand -hex 32)" > ./bugwarden.env
```

```bash
podman run --init --rm \
  --env-file ./bugwarden.env \
  -v "$PWD/policy.toml:/etc/bugwarden/policy.toml:ro" \
  -v "$PWD/bugzilla-key:/run/secrets/bugzilla-key:ro" \
  -e BUGZILLA_SERVER=https://bugzilla.opensuse.org \
  -e BUGZILLA_API_KEY_FILE=/run/secrets/bugzilla-key \
  -p 127.0.0.1:8000:8000 \
  ghcr.io/plusky/bugwarden
```

`docker run` takes the same arguments. Use `BUGWARDEN_HTTP_READ_TOKEN`
instead to hand out a read-scope credential. Drop `BUGZILLA_API_KEY_FILE` and
its mount to serve each client with the key it sends in the `ApiKey` header
instead (the two modes never fall back to each other — see
[server-held key mode](#server-held-key-mode-fleet-deployments)). Or use the
bundled [`compose.yaml`](compose.yaml), which reads the same `bugwarden.env`
and adds a read-only root filesystem, `cap_drop: ALL` and
`no-new-privileges`:

```bash
docker compose up
```

To run it as a rootless systemd service under Podman instead, use the
Quadlet unit [`contrib/quadlet/bugwarden.container`](contrib/quadlet/bugwarden.container);
its header lists the setup steps.

Gotchas specific to the image:

- **The policy mount is mandatory.** Run without `--policy` and the bare
  binary falls back to a built-in allow-all policy; the image instead
  presets `BUGWARDEN_POLICY`, so a missing mount is a startup error and the
  container never binds a port. Mount it `:ro` — the guard reads it at
  startup and nothing, least of all an MCP client, may reach it afterwards
  (I1). Start from
  [`examples/policy.toml`](examples/policy.toml), which is not baked into
  the image precisely so it cannot be mistaken for a default.
- **The token is the container's, not the caller's.** Delivering it by
  environment puts its custody in the runtime: anyone who can
  `docker inspect` the container or read `/proc/<pid>/environ` holds it, and
  `--env-file` keeps it out of argv but not out of either of those. It
  authenticates the deployment, so one token is shared by every client that
  talks to this container; rotate by rewriting the file and restarting.
- **`0.0.0.0` is a container necessity, not a widening of trust.** The
  binary's own default is `127.0.0.1`; the image widens it only because a
  bind inside the container's network namespace is unreachable from
  anywhere else. It grants no `Host` authority — that is
  `MCP_ALLOWED_HOSTS` / `--allowed-hosts`, and without it any `Host` header
  is served:

  ```sh
  -e MCP_ALLOWED_HOSTS=mcp.example.org:8000
  ```
- **The Bugzilla key is a mounted file.** `BUGZILLA_API_KEY_FILE` reads it
  once at startup from a bind mount or a container secret, and nothing is
  baked into the image. (Do not also set `BUGZILLA_API_KEY` here: alone over
  http it is ignored with a warning — it never silently becomes a
  server-held key — but alongside `BUGZILLA_API_KEY_FILE` the two are
  mutually exclusive and the container exits at startup.) The mounted file
  has to be readable by uid 65532 — a host-side `0600` file owned by your
  account is not, so `chown 65532` it or run with `podman --userns=keep-id`.
- **The audit stream needs a persistent volume.** With
  `BUGWARDEN_AUDIT_CONFIG` pointing at a file, the guard writes JSONL
  itself, and the file is authoritative whether or not
  [OTLP export](#opentelemetry-export) is also on — so the directory in
  `path` must be a volume writable by uid 65532. Without one the records
  live in the container's writable layer, which `--rm` throws away; with
  one that uid 65532 cannot write, startup fails outright, and over HTTP
  the default fail mode is `closed_all`, so a directory that becomes
  unwritable later stops the server serving. `BUGWARDEN_AUDIT_CONFIG=none`
  with an OTLP endpoint writes no file and needs no volume.
- **Signals.** The process handles `SIGINT` and `SIGTERM`. Over HTTP both
  cancel the transport token and let axum drain. Over stdio both end the
  process immediately (status 0): rmcp reads stdin on a blocking thread
  that cannot be cancelled while a client still holds the pipe, so
  returning from `main` would hang the runtime the same way the missing
  handler did. As container PID 1 this is what makes `docker stop` /
  `podman stop` / a Kubernetes SIGTERM a clean exit instead of waiting
  out the runtime grace period and ending in SIGKILL (137). `--init` /
  `init: true` remains useful as defense in depth — it reaps any
  unexpected child — but it is no longer required for a timely stop.

There is no `HEALTHCHECK`: `/bin` and `/usr/bin` are empty in this base, so
there is no binary to run one with. Use a TCP check on the port, or an
authenticated `initialize` request from outside the container.

### MCP protocol revisions

bugwarden serves five revisions of the Model Context Protocol —
`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25` and `2026-07-28` — and
offers `2025-11-25` when a client asks for something outside that set. The
list is pinned rather than inherited from the SDK, so a dependency bump cannot
quietly widen or narrow what a deployment speaks. In the handshake the
server names itself and its version — `bugwarden` and the release it was
built from — never the SDK's.

Two lifecycles are served side by side, and a request is placed by the
revision it declares in its own `_meta`:

- **no declaration** — the ordinary case. The session negotiated its revision
  through the `initialize` handshake, and the client is the one that
  handshake named.
- **`2026-07-28`, or a later revision this build serves** — the
  handshake-free lifecycle that revision defines. The request carries its own
  revision and capabilities, and over HTTP there is no session at all: no
  `mcp-session-id`, and each request stands alone. It may also carry its own
  `clientInfo`, which is what an audit record then names; a request that
  declares none is served, and the record names nobody rather than guessing.
- **anything else** — refused. Below `2026-07-28` because those revisions
  negotiate through the handshake, so a per-request declaration mixes two
  contracts and a server that answered it could be talking to a client it
  never greeted with no way to say who that was. At or above it, because a
  revision is served only if it is on the list above — being newer is not
  enough, and a client naming one gets the served list back from the server
  before it ever reaches this decision.

`server/discover` is a probe, and it chooses neither lifecycle. Over stdio and
HTTP alike a client may follow it with `initialize` for a session, or with
`_meta`-carrying requests for the handshake-free lifecycle — and a probe the
server refuses, because it names a revision outside the list above or is
missing its required `_meta` keys, refuses that one request and nothing else.

The advertised capability set is tools only: bugwarden registers no MCP
prompts and no MCP resources. `summarize_bug` is a tool that returns prompt
text, not an MCP prompt.

## CLI reference

Command-line arguments take precedence over environment variables.

| Flag | Environment variable | Default | Description |
|------|---------------------|---------|-------------|
| `--bugzilla-server <URL>` | `BUGZILLA_SERVER` | *required* | Base URL of the Bugzilla server (e.g. `https://bugzilla.opensuse.org`) |
| `--transport <http\|stdio>` | `MCP_TRANSPORT` | `http` | MCP transport. `stdio` is for subprocess launches by an MCP client; `http` exposes a network endpoint at `/mcp` |
| `--host <ADDRESS>` | `MCP_HOST` | `127.0.0.1` | Listen address (http transport only) |
| `--port <PORT>` | `MCP_PORT` | `8000` | Listen port (http transport only) |
| `--allowed-hosts <HOST>` | `MCP_ALLOWED_HOSTS` | — | Hostname or `host:port` authority accepted in an inbound `Host` header (http transport only). Repeatable, and each value may list several hosts separated by commas (whitespace around commas is trimmed). An entry that is not a hostname or `host:port` is a startup error. Without any host no `Host` validation happens, so a client may address the server by any name |
| `--api-key-header <NAME>` | `MCP_API_KEY_HEADER` | `ApiKey` | HTTP header name in which clients send the Bugzilla API key (http transport only). Not consulted in server-held key mode |
| `--api-key <KEY>` | `BUGZILLA_API_KEY` | — | Bugzilla API key. **Required** for `--transport stdio` unless `--api-key-file` provides it; with `http` it is ignored with a warning (clients send the key per request — use `--api-key-file` for a server-held key) |
| `--api-key-file <PATH>` | `BUGZILLA_API_KEY_FILE` | — | Path to a file holding the Bugzilla API key (container secret, systemd `LoadCredential` path). Mutually exclusive with `--api-key`; an empty value counts as unset. Over `http` this selects server-held key mode: every request is served with this key and the per-request header is not consulted |
| `--use-auth-header` | `BUGZILLA_USE_AUTH_HEADER` | `false` | Authenticate to Bugzilla with `Authorization: Bearer <key>` instead of the `api_key` query parameter. As an environment variable it takes the literal `true` or `false`, exactly like `MCP_READ_ONLY` |
| `--insecure-no-auth` | — | `false` | Serve the http endpoint with no bearer authentication: every caller reaching the port gets the full write scope. Command line only — no environment variable can turn authentication off. Refuses to start if a token is also set |
| — | `BUGWARDEN_HTTP_TOKEN` | — | Bearer token granting the **write** scope over http: every tool the policy serves. Environment only (argv is world-readable); at least 32 printable non-space ASCII characters |
| — | `BUGWARDEN_HTTP_READ_TOKEN` | — | Bearer token granting the **read** scope over http: the read tools only. Same rules, and it must differ from the write token. Either token may be set alone |
| `--read-only` | `MCP_READ_ONLY` | `false` | Disable all write tools. Tighten-only: ORed with the policy's `global.read_only`; cannot re-enable writes a policy forbids. As an environment variable it takes the literal `true` or `false` — `1`, `yes` and an empty value are a usage error, not a synonym |
| `--policy <PATH>` | `BUGWARDEN_POLICY` | — | Path to the guard policy TOML. Without it, an allow-all policy applies (with private comments off and the 2 MiB attachment cap still in force) |
| `--audit-config <PATH>` | `BUGWARDEN_AUDIT_CONFIG` | — | Path to the audit stream configuration TOML (worked example in [`examples/audit.toml`](examples/audit.toml)), or the exact value `none` to disable the file (OTLP-only when an endpoint is set). Unset with no OTLP endpoint writes no stream; an endpoint with no file decision, or `none` with no endpoint, is a startup error. Records carry W3C trace ids when the client sends a `traceparent` in the request's `_meta`, enabling correlation with client-side traces |
| — | `OTEL_EXPORTER_OTLP_ENDPOINT` | — | Base URL of an OpenTelemetry collector, e.g. `http://127.0.0.1:4318`; bugwarden appends `/v1/logs` itself. Unset or empty means no export at all — no task, no thread, no request. See [OpenTelemetry export](#opentelemetry-export) |
| — | `OTEL_EXPORTER_OTLP_HEADERS` | — | Headers added to every export request, `key=value` separated by commas — typically the collector's own credential. Environment only, like the bearer tokens, and never logged (I12). Values are used verbatim: percent-encoding is **not** decoded |
| — | `OTEL_EXPORTER_OTLP_PROTOCOL` | `http/protobuf` | The OTLP transport. `http/protobuf` is the only value this build speaks; anything else is a startup error. Not consulted while export is off |
| — | `OTEL_SERVICE_NAME` | `bugwarden` | `service.name` on the exported records |
| — | `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` | — | Logs-specific endpoint. Overrides `OTEL_EXPORTER_OTLP_ENDPOINT` per the OTLP spec, and is used **as given** — write the whole URL including `/v1/logs`. Set alone it still turns export on |
| — | `OTEL_EXPORTER_OTLP_LOGS_HEADERS` | — | Logs-specific headers; overrides `OTEL_EXPORTER_OTLP_HEADERS`. Same secrecy rules |
| — | `OTEL_EXPORTER_OTLP_LOGS_PROTOCOL` | — | Logs-specific protocol; overrides `OTEL_EXPORTER_OTLP_PROTOCOL`. Same single accepted value |
| — | `RUST_LOG` | `info` | Tracing filter for the diagnostic log, which always goes to **stderr** — stdout belongs to the stdio transport. An unparsable value falls back to `info`. Whatever the filter, every FIELD of every line — the MCP library's own included — is cut at 1024 characters and has every control character and every mandatory line break escaped (U+0000–U+001F, U+007F, U+0080–U+009F, U+2028 and U+2029), so no single client string can fill the terminal, open an escape sequence in it, or end one line and start another. A value bugwarden logs from a client's own string is also QUOTED — `query="kernel"`, with `"` and `\` escaped inside it, and cut short enough that the closing quote always fits — so a reader that honours quotes cannot be handed a `key=value` pair the client wrote; grep these fields with the quotes. The same quoting covers `error=`, which carries Bugzilla's message text (client input at one remove); a refused bug-update write is reported on a WARN line carrying `bug_id`, `http_status` and `bugzilla_code` and no text, and Bugzilla's message goes on a DEBUG line beside it (`RUST_LOG=bugwarden=debug`). Three limits worth knowing. The bound is per field per line and says nothing about how many lines a client can cause. A reader that does NOT honour quotes is no better off: `grep 'status=HACKED'` still matches the line, and splitting it on spaces still yields the client's text as tokens. And two families of field are unquoted — the MCP library's `%`-formatted ones (its request id and the protocol version it echoes; its client-info field is quoted) and bugwarden's own `path`, `location` and `thread` — all bounded and escaped, none quoted. Panics are reported through this filter too, never straight to the descriptor: the first panic of a process is ERROR and every later one WARN, and neither carries the panic payload, so `RUST_LOG=error` reports only the first — use `RUST_LOG=error,bugwarden::panic_hook=warn` to keep every panic on stderr under an otherwise quiet filter. A stdio frame over the request cap is a WARN for the other half of the same rule — a refusal the server chose is not an operator's problem. The ERROR lines beside it are the MCP library's echo of the same reason and, before a completed handshake only, the server's own line reporting that the session is over. Removing the library's echo takes `rmcp::transport::async_rw=off` (a level here is a ceiling on verbosity, so `=warn` still lets ERROR through), and it is worth keeping: that is also where a genuine stdin read failure is reported, and after the handshake it is the only report of one |

An empty value counts as unset for `--api-key`, `--api-key-file`,
`--allowed-hosts`, `BUGWARDEN_HTTP_TOKEN` and `BUGWARDEN_HTTP_READ_TOKEN`, so
`BUGZILLA_API_KEY_FILE=` in a unit file leaves the two key modes unaffected
rather than erroring (under stdio it then leaves no key source at all, which
is a startup error of its own), `MCP_ALLOWED_HOSTS=` names no host, leaving
`Host` validation off as if it were never set, and an emptied token variable
is an unset one — which over http means the deny-by-default refusal, not an
open port. An empty `BUGWARDEN_POLICY` or `BUGWARDEN_AUDIT_CONFIG` is a usage
error. `OTEL_EXPORTER_OTLP_ENDPOINT=` follows the same "cleared variable"
reading, and there it is the off switch for the whole export.

Exit status: `0` on clean shutdown, `1` on a startup or runtime failure (a
missing or malformed http bearer token, an unreadable policy or audit
configuration, a key misconfiguration, an unparsable `--allowed-hosts` list,
a Bugzilla client or transport error), `2` on a command-line usage error.

## Policy file reference

The policy is strict TOML: **unknown keys anywhere are a startup error**, as
is a `restrict` rule without capabilities, an `allow`/`deny` rule *with*
capabilities, or `default_action = "restrict"`. On Unix, bugwarden logs a
warning at startup if the policy file is group- or other-writable.

**Upgrading with an existing policy:** rule names are now checked at startup
(see `name` below), so a policy file that started an older bugwarden can stop
this one from starting at all — if it names a rule `default`,
`min_bug_age_days` or `unavailable`, ends a name with `:unreadable-metadata`,
leaves a name blank, or uses one name twice. The error names the offending
rule; rename it and the file loads unchanged. A negative `min_bug_age_days`
or `younger_than_days` is refused the same way. For `min_bug_age_days` write
`0` or remove the key; a negative value was already inert. For
`younger_than_days` the two are not the same: `0` keeps the rule from
matching anything but a bug dated in the future, much as a small negative
count did, while removing the key makes the rule match on its other
criteria, or every bug if it has none.
Decide which was meant, or delete the rule. Nothing else about the file's
meaning changed.

A complete, commented example ships in
[`examples/policy.toml`](examples/policy.toml).

### Top level

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `default_action` | `"allow"` \| `"deny"` | `"allow"` | Applied when no rule matches a bug. Must not be `"restrict"` (a catch-all `restrict` rule expresses that instead) |

### `[global]`

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `min_bug_age_days` | integer | `0` (disabled) | Bugs created less than N days ago are **invisible** — treated exactly like nonexistent bugs, evaluated before any rule. A bug whose `creation_time` is missing or unparsable is denied (fail closed). A negative value is refused at startup |
| `allow_private_comments` | boolean | `false` | Master switch for **all** private content: comments, attachment metadata, and attachment downloads. Even when `true`, each call must also pass `include_private = true`. On an attachment download a *missing* privacy flag counts as private |
| `read_only` | boolean | `false` | Strip write capabilities from every grant and remove write tools from the tool listing. The `--read-only` flag ORs into this |
| `disabled_tools` | array of strings | `[]` | Tool names to remove from the tool listing entirely |
| `max_attachment_bytes` | integer | `2097152` (2 MiB) | Largest attachment `download_attachment` may return, and the same ceiling on what `add_attachment` may upload — both measured on the decoded size. `0` removes this cap. The transport's request limit is sized from this value on **both transports** — base64 expansion plus 1 MiB of headroom for the rest of the call, clamped to [4 MiB, 64 MiB] — so a canonical `add_attachment` at this cap fits through it (Bugzilla's own 65535-character comment limit keeps the other arguments well inside the headroom). It bounds the POST body over http, where an over-cap request is refused with a `413` and the server keeps serving, and one newline-delimited frame over stdio, where an over-cap frame closes the transport and the process exits `1` (nothing can answer it: the request id was inside the frame). The clamps mean two values are not honored by either transport: with `0` the transport keeps its 4 MiB bound, and a cap above ~47 MiB decoded is limited by the 64 MiB ceiling — "no policy cap" and "an enormous policy cap" must not become an unbounded request. Downloaded content is embedded base64 in the tool result and lands in the model's context — raise deliberately |
| `identity_source` | `"whoami"` \| `"declared"` | `"whoami"` | How `created_by_me` resolves the caller's login. `whoami` calls Bugzilla's `GET /rest/whoami` — a fork/BMO extension absent from stock Bugzilla Core v1. `declared` names an operator-configured login instead (see `identity_login`), verified once at startup against the *stock* `GET /rest/valid_login` endpoint and never looked up again per call — the portable path when the deployment has no identity endpoint at all. See the `created_by_me` row below and "Identity resolution" in `docs/DESIGN.md` |
| `identity_login` | string | none | Required (and must be non-blank) exactly when `identity_source = "declared"`; a hard startup error if set under `identity_source = "whoami"` (it would otherwise be silently ignored). Names the account that owns *this server's* API key, so it is only meaningful under a server-held key (stdio, or http server-held mode) — a startup error under http per-request key custody, where there is no server-held key for it to describe. Bugzilla compares logins case-sensitively (Perl `eq`); declare it exactly as Bugzilla stores it |
| `allow_discovery` | boolean | `false` | Exposes `bugzilla_products` and `bug_fields`, two read-only tools that return this Bugzilla instance's product and bug-field metadata **exactly as Bugzilla returns it to this server's key, never filtered by this guard policy** — filtering the catalog would itself be a way to probe the policy's rules. Leave this off (the default) if product or field names are themselves confidential; `disabled_tools` still works independently once discovery is on. Independently of this switch, the server looks up, by name (`GET /rest/field/bug?names=…`), the types of the custom fields it meets in a bug's history — cache-first, once per field per process while the lookups succeed; a failing lookup is retried on every such call — and on every `update_bug_fields` or `create_bug` call carrying a non-empty `custom_fields` (afresh, one lookup per call), for its own guard, and never serves what it learns — though a write's refusal, issued after the bug's own check, lets a caller holding `fields` on that bug learn per name that a custom field is link-typed or does not exist, which stock Bugzilla's `Bug.fields` tells any account anyway. Older bugwarden versions reject a policy using this key at startup (strict parsing fails closed) |

### `[[rule]]`

Rules are evaluated **top to bottom; the first rule whose matcher matches the
bug wins** and later rules are ignored. If no rule matches, `default_action`
applies. Put your most specific (usually most restrictive) rules first.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `name` | string | *required* | Rule identifier. It reaches the audit stream, where it names the rule that decided a call, and nothing a client can see. Must be non-blank and unique within the file, and may not be one of the names the guard decides under itself — `default`, `min_bug_age_days`, `unavailable`, or anything ending in `:unreadable-metadata` — otherwise an audit record could not say whether your rule or the guard decided. A reserved name, a blank name and a repeated name are each a startup error naming the offending rule. The *collision* checks compare exactly, so `Default`, ` default` and `unreadable-metadata` (no colon) are ordinary names; only the blank check ignores surrounding whitespace |
| `description` | string | `""` | Free-form operator documentation |
| `match` | table | `{}` (matches every bug) | Match criteria, see below |
| `action` | `"allow"` \| `"deny"` \| `"restrict"` | *required* | `allow` grants all capabilities, `deny` grants none, `restrict` grants exactly `capabilities` |
| `capabilities` | array of capability strings | `[]` | Only for `action = "restrict"`, where at least one is required. Must be empty/absent for `allow` and `deny` |
| `operations` | array of `"create"` \| `"access"` | absent (rule applies to every operation) | Scopes the rule to the named operations: `create` is the create gate judging a prospective `create_bug` request, `access` is every classification of an existing bug (retrieval, search filtering, comments, history, attachments, updates). The scope is checked **before** the matcher, so a scoped rule is completely invisible to the operations it does not cover — a create-scoped rule can never hide an existing bug. An explicitly empty list is a startup error, as is a `restrict` rule whose scope and `capabilities` disagree about `create`: a rule scoped to only `create` must grant exactly the `create` capability (the create gate consults nothing else), and a rule scoped away from `create` must not grant it (nothing else consults it). Older bugwarden versions reject a policy using this key at startup (strict parsing — the file fails closed rather than being misread) |

Note that a `restrict` rule's `capabilities` list is the **complete grant**
for every operation the rule covers, not an addition to what other rules or
`default_action` would have granted — that is why a rule granting only
`create` should carry `operations = ["create"]`, so it decides filing without
becoming the first-match rule for reads of the bugs it matches.

#### `match` criteria

All criteria present in a matcher must hold (**AND**). Within a single list,
any element may match (**OR**). An empty matcher matches every bug — a rule
with no `match` is a catch-all. To express "criterion A **or** criterion B",
write two consecutive rules.

| Key | Type | Matched against |
|-----|------|-----------------|
| `products` | array of globs | the bug's product |
| `components` | array of globs | any of the bug's components |
| `groups` | array of globs | any of the bug's group names |
| `keywords` | array of globs | any of the bug's keywords |
| `statuses` | array of globs | the bug's status |
| `severities` | array of globs | the bug's severity |
| `priorities` | array of globs | the bug's priority |
| `whiteboard_contains` | array of strings | case-insensitive substring search in the whiteboard |
| `summary_contains` | array of strings | case-insensitive substring search in the bug's one-line summary |
| `group_restricted` | boolean | `true` matches bugs readable only through at least one Bugzilla group, `false` matches world-readable bugs |
| `younger_than_days` | integer | matches bugs created within the last N days; a negative N is refused at startup |
| `created_by_me` | boolean | whether the caller's account authored the bug, compared case-insensitively to the bug's creator. `true` matches the caller's own reports, `false` everyone else's. How the caller's login is resolved depends on `global.identity_source` (default `whoami`): see the source × custody table below. Either source costs at most one lookup per tool call — `whoami` a fresh `GET /rest/whoami`, `declared` zero HTTP requests, since it was verified once at startup — and none at all under a policy without an access-covering `created_by_me` rule (a rule scoped to `operations = ["create"]` alone never triggers one). An unresolvable identity makes the criterion **unknown**, which denies (see Unreadable metadata); a policy that consults this criterion therefore denies everything it reaches while identity cannot be resolved. In the create gate the prospective bug always counts as created by the caller — no lookup happens there (a `create_bug` whose custom fields name Bug ID targets resolves the caller once, for those existing bugs only). Older bugwarden versions reject a policy using this key, or `global.identity_source`/`global.identity_login`, at startup (strict parsing fails closed) |

Identity resolution by source and API-key custody:

| `identity_source` | stdio / http server-held key | http per-request key |
|---|---|---|
| `whoami` (default) | verified at startup (`BugWarden::preflight`); one `GET /rest/whoami` per tool call | unverifiable at startup (warns instead); one `GET /rest/whoami` per tool call |
| `declared` | verified once at startup via `GET /rest/valid_login`; **zero** identity requests per tool call | **startup error** — there is no server-held key for the declared login to describe |

`whoami` is a fork/BMO extension absent from stock Bugzilla Core v1;
`valid_login` is documented there, which is what makes `declared` the
portable path on a deployment that has no identity endpoint at all.

#### Unreadable metadata

Every criterion needs a field the bug object may not carry — absent, `null`,
of an unexpected type, or a list with an element the parser cannot read. Such
a field is **unknown**, and a rule that consults one is undecidable: it neither
holds nor fails. One criterion needs more than the bug object:
`created_by_me` also needs the caller's identity, and if either half is
missing — an unreadable creator, or an identity lookup that failed (under
`identity_source = "whoami"`) or does not exist on the deployment — it is
just as undecidable and resolves the same way. A policy consulting identity
therefore denies everything its identity rules are consulted for while
identity is unavailable — including permanently, under `whoami` on a stock
Bugzilla Core v1 deployment that never exposes it; that is deliberate
(treating unknown identity as "does not match" would let a `created_by_me`
deny rule be defeated by breaking `whoami`). `identity_source = "declared"`
sidesteps this on such a deployment: the login is verified once at startup
(`BugWarden::preflight` fails to start rather than serve a blackout) and
never looked up again, so there is no per-call failure mode left. The criterion
cannot widen exposure beyond the credential: Bugzilla enforces its own
permissions on every fetch, so an authorship rule only surfaces bugs the API
key could already read.

bugwarden resolves an undecidable rule by **denying the bug**, whatever the
rule's action. A `deny` rule denies because the bug may well be what it was
written to catch. An `allow` or `restrict` rule denies too — it may not grant
access on data nobody could check, and it may not simply be skipped either,
because skipping would hand the bug to a later rule or to `default_action`. So
unreadable metadata never buys a bug more access than readable metadata would.

Two things this deliberately does *not* do. A criterion that already failed
definitively wins over an unknown one, so a rule ruled out by another criterion
stays ruled out. And only the fields a rule actually consults matter — a
missing whiteboard is irrelevant to a rule that never mentions the whiteboard.
Likewise, only the rules actually consulted matter: a rule scoped away from
the operation being decided (`operations`) is skipped before its matcher runs,
so its criteria cannot make anything undecidable for that operation.
A field that is present but empty (`""`, `[]`) is knowledge, not ignorance, and
is matched normally.

#### Glob syntax

Globs match the whole value, case-insensitively. `*` matches any (possibly
empty) substring; every other character is literal. There are no other
metacharacters. Examples: `embargo*`, `*security*`, `SUSE *`.

#### Capabilities

Thirteen capabilities exist. `read` implies `summary`; nothing else is
implied.

> **Upgrading from a version without `create`/`attach`:** the capability set
> grew from eleven to thirteen, and `allow` (rules and
> `default_action = "allow"` alike) always grants the **full** set. A policy
> written before these capabilities existed therefore starts permitting bug
> filing and attachment upload the moment the server is upgraded, with no
> change to the policy file. To keep the old behaviour, either add
> `disabled_tools = ["create_bug", "add_attachment"]` under `[global]`, or
> replace `allow` grants with `restrict` rules listing exactly the
> capabilities you mean. Read-only deployments are unaffected (both new
> capabilities are writes).

| Capability | Kind | Grants |
|------------|------|--------|
| `read` | read | full bug details (implies `summary`) |
| `summary` | read | redacted summary-only view (id, summary, status, resolution, product, component, severity, priority, creation/last-change time) |
| `comments` | read | reading comments (also needed by `summarize_bug`) |
| `history` | read | reading the bug's change history |
| `attachments` | read | listing attachment metadata and downloading attachment content |
| `comment` | write | adding a comment |
| `status` | write | changing status/resolution, marking duplicates |
| `fields` | write | changing priority, severity, resolution, summary, URL, whiteboard, version, target milestone, keywords, see-also links, `cf_*` custom fields |
| `assign` | write | changing the assignee |
| `cc` | write | modifying the CC list |
| `deps` | write | changing blocks/depends_on |
| `create` | write | filing a new bug, including `cf_*` custom fields — judged against the bug *as it will be filed*: every field a rule can read is first rewritten the way Bugzilla rewrites it (product, component, severity, priority and keyword names trimmed; in the summary each run of ASCII control characters becomes one space, and the result is trimmed), the rules judge that rewrite, and that rewrite is what is sent — so a rule that hides a product by name also refuses filing into it, and padding the name does not get past it. Which object Bugzilla then finds for a name is up to the *database*: its collation can treat characters as equivalent or ignore them, so a spelling no glob matched — an accented letter, or even a leading invisible format character before an ASCII name — can still resolve to the hidden product, and component, keyword, severity and priority names are looked up the same way. That limit is open and deferred (issue #330): a name-matching deny rule alone is not a boundary against it, so grant `create` through an allowlist placed ahead of a rule that refuses every other create request, and a spelling the allowlist does not match is refused. Separately, with Bugzilla's `letsubmitterchoosepriority` off the bug is filed with the default priority, whatever priority the rules judged. The request's `groups` claim is never trusted (Bugzilla adds mandatory groups server-side), so **a rule consulting `groups` or `group_restricted` refuses every create request that reaches it** — to accept new bugs under such a policy, grant `create` in a rule scoped with `operations = ["create"]` placed before the group-consulting rules; being create-scoped, the grant leaves reads of existing bugs untouched, and without such a grant the policy refuses all bug filing |
| `attach` | write | uploading an attachment to a bug |

When the server is read-only (policy or CLI), the eight write capabilities
are stripped from every grant, including from `allow` rules and the default
action.

## Audit stream

The guard hides things from the client by design: a denied bug looks like a
nonexistent one, filtered search results vanish without a trace, and no rule
is ever named in a response. The audit stream is the other half of that
bargain — the operator's own record of what was asked and what the guard
decided. It carries exactly the facts the client must never see, which is
why it goes only to the sinks the operator named — a local file, an OTLP
collector, both, or neither: no MCP surface can read it, and it is never
mixed into the diagnostic stderr stream.

Auditing is off until at least one sink is configured.
`--audit-config` / `BUGWARDEN_AUDIT_CONFIG` names a file configuration; the
exact value `none` disables the file so a collector can be the only sink.
An OTLP endpoint without a file decision is a startup error — say `none` or
point at a file — and so is `none` with no endpoint. A commented file
example ships in [`examples/audit.toml`](examples/audit.toml). Over the http
transport, starting with no sink at all logs a warning. Parsing is strict —
unknown keys are a startup error, so a typo cannot silently disable a
setting. Getting the records off the host — which is what makes them
tamper-evident — is covered under [OpenTelemetry export](#opentelemetry-export)
below.

### Audit configuration reference

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `path` | string | *required* | The JSONL file. Its parent directory is created mode `0700` if missing, the file mode `0600`, and it is only ever appended to. A symlink at this path is refused at startup |
| `fsync` | boolean | `false` | `sync_data` after every record. `false` already survives a killed process — each record reaches the kernel before the tool response is returned — but only `true` survives power loss, at a latency cost on every call |
| `fail_mode` | `"open"` \| `"closed_writes_denials"` \| `"closed_all"` | derived from the transport: `open` for stdio, `closed_all` for http | What happens to tool calls while records cannot be persisted, see below |
| `rotate_max_bytes` | integer | `67108864` (64 MiB) | Rotate before a record would push the live file past this size, so the bound is hard — with one exception: a single record larger than the limit is written into an empty live file as-is, because rotating an empty file would discard nothing and loop. `0` disables built-in rotation — do that when logrotate owns the file, and never let both rotate it |
| `rotate_keep` | integer | `8` | How many rotated `path.1` … `path.N` files to keep. At least `1` while `rotate_max_bytes` is non-zero, at most `10000`. Shrinking it between runs strands the existing higher-numbered files; bugwarden never deletes those |
| `suppressed_ids` | boolean | `true` | Whether records may name the bug ids the guard withheld. With `false` only the count survives. The ids are precisely the hidden-bug numbers the server exists to withhold, so with `true` the audit file is itself sensitive — anyone who can read it can enumerate hidden bugs |

### Fail modes

A record is written after its tool has run, so the modes govern what happens
*next*: once a write has failed, the sink is known to be failing and the
following calls are held back before they dispatch. The call that first meets
the outage has already reached Bugzilla, so a single write per outage can
land unrecorded — and its caller is told it failed. The `audit_gap` record
that follows recovery is what makes that loss visible.

- **`open`** — keep serving. Lost records surface later as an `audit_gap`
  record carrying the drop count, but what was asked during the outage is
  gone. Availability over accountability.
- **`closed_writes_denials`** — write tools and every tool that consults the
  guard are refused until records persist again, whatever the guard decided;
  only tools that never consult it (`bug_url`, `mcp_server_info`,
  `quicksearch_syntax`, `bugzilla_server_info`, `bugzilla_products`,
  `bug_fields`) keep serving unaudited. Which calls are refused depends on the
  tool alone, so a refusal never reveals what the guard hid.
- **`closed_all`** — every tool call is refused, and the `initialize`
  handshake with it, until its record can be persisted. Accountability over
  availability: an unmonitored full disk takes the deployment down, since no
  session can even open.

Refusals under the closed modes reuse each tool's ordinary failure wording,
so a refused call is not distinguishable from an ordinary failure, and a
protocol-level error from the router stands under every mode rather than
being reshaped into one. The one place an outage is legible to a client is
the `closed_all` handshake, which is declined with an explicit "audit
unavailable" — a session that cannot be recorded is not opened, and saying
so beats a mystery. With auditing off, on, or failing open, tool responses
are byte-identical.

### Records

One JSON object per line, schema version 2, in three kinds:

- **`initialize`** — a client sent an `initialize`; carries the client's
  self-declared name and version and the *negotiated* protocol revision.
  Written unconditionally, with no knob to suppress it. That opened a
  session on both transports (even a `2026-07-28` `initialize`);
  handshake-free tool/discover records over HTTP still carry no session
  id.
- **`tool_call`** — exactly one per tool invocation, including calls that
  were denied, refused, or aimed at a tool name that does not exist. The
  tool listing is deliberately not recorded. One per *attempt*, precisely:
  a client that loses a response and re-issues the call produces a second
  record under a new request id, and two records is the true account — the
  re-issued call did its upstream work again, so collapsing them would
  under-report real Bugzilla writes.
- **`audit_gap`** — records were lost; carries how many and whether the
  cause was a write or a rotation error. The gap is reported in the stream
  itself, so silent loss is impossible to miss.

Every record carries `v`, a millisecond-precision UTC `ts`, a per-process
monotonic `seq` (the ordering authority — file order equals `seq` order),
and a `session` naming the transport, the peer address over http, and the
session id where the transport opened a session at all — a call on the
handshake-free path over HTTP opened none, served or refused, and carries no
id; over stdio it keeps the process-scoped one. A `tool_call` adds the client, the request (tool name, request
id, parameters), the `outcome` — class, duration and, when there was a
result to measure, `response_bytes`: the serialized size of the content
the server produced — the compact JSON of the result's content array,
block framing included, so more than the length of the text inside it and
independent of the negotiated protocol revision. It is absent, never zero,
where no result exists (a protocol error, or a call the pre-dispatch audit
gate turned away before building its refusal), so an operator aggregating
payload size per tool does not average errors in. It measures the payload
and the verdict does not bound it: `denied` is the *worst* verdict of a
call, not a claim that nothing was served, so a multi-bug read with one
denied id records `denied` over an envelope holding the bugs it did serve.
Only where the whole response is a single uniform denial does the size
reduce to a function of the id the caller asked about. Produced, not
necessarily delivered: an audit failure after the record was written can
swap the response for a refusal, and the record keeps describing the call
rather than the wire — the same caveat `class` and `verdict` carry. And — for the
tools that consult the guard — a `guard` object:

| `guard` field | Meaning |
|---------------|---------|
| `verdict` | `served`, `served_filtered`, `denied` or `refused`; the worst verdict of the call wins |
| `rule` | What decided a per-bug assessment. Alongside the policy's own rule names the guard reports its own: `default` when no rule matched — a default-decided call records that literal, never an absent field — `min_bug_age_days` for the age quarantine, `<name>:unreadable-metadata` for a *granting* rule whose verdict hinged on metadata that could not be read (an undecidable deny rule keeps its plain name, having denied for its own reason), `unavailable` for a bug the classification fetch could not reach. A policy naming one of its own rules `default` — or any of the others — is a startup error, so this field says what decided *and* what kind of thing it was. Absent only where no single rule decided: a refusal, the pre-dispatch gate, a search, either arm of the create gate, an id the guard could not assess, a withheld attachment, and a serve that a rule-less note — a suppression, a guard redaction, a search scan that dropped rows — *upgraded* to `served_filtered`, since the worst verdict wins and none of those was any one rule's doing. Only an upgrade clears it: a rule-less note recorded alongside a verdict already that severe leaves the rule standing, which is why `bug_info`'s `summary_view` record still names its rule. A *client-requested* window (the three `*_window` names under `redacted_fields`) never touches the rule at all, upgrade or not, because the client asking for fewer lines decided nothing. A tool removed from the router (read-only mode, `disabled_tools`, discovery off) records no `guard` object at all |
| `policy_hash` | `sha256:` over the raw policy file bytes, so a record says which policy text judged the call. Absent when no policy file is loaded |
| `suppressed_ids_count` | How many withheld items had a bug id of their own: rows a search dropped, and bug ids scrubbed out of what was served — a hidden `depends_on`, `see_also`, Bug ID custom field or duplicate-marker reference — so a single-bug `bug_comments` or `summarize_bug` call can carry them too. Counted from the guard's own id set *before* the `suppressed_ids` switch can elide the list, so it survives that switch — never infer it from the id list, which may be empty while this is not |
| `suppressed_other_count` | How many withheld items had no bug id: the private comments and attachment metadata the private-content gate removed, counted but never named. Disjoint from the count above — a call reads its bug ids off the content that survived filtering, so nothing is in both — and no total is recorded, because a stored total beside its own parts can disagree with them. Add them yourself if you want one |
| `suppressed_ids` | The withheld bug ids, subject to the `suppressed_ids` switch |
| `redacted_fields` | Names of what a response dropped, never values, of two kinds: what the guard redacted — `summary_view` for a bug served through the redacted summary view — and what the client's own `head`/`tail`/length params cut, `comments_window`, `history_window` and `attachment_window`, present only when the window actually cut something. Only the first kind is a guard decision, which is why the second leaves `rule` standing |
| `scan` | Present on every served search, carrying how many rows the window scanned and how many it dropped, so `dropped: 0` is a statement and not an omission; absent on a search that failed and on tools that scan nothing. The counts are recorded whatever the `suppressed_ids` switch says: counts are not ids |

A `tool_call` also carries `trace` when the client sends a valid W3C
`traceparent` in the request's `_meta`, which makes the call correlatable
with the client's own trace. The parse is strict and silent: a malformed
value leaves the field absent, is never logged, and never influences the
guard or the response.

A `tool_call` that reached Bugzilla also carries `upstream`, the Bugzilla
side of the call: `requests`, how many requests the client issued (REST and
otherwise — `quicksearch_syntax` fetches `page.cgi`), counted whether they
succeeded or not; `status`, the HTTP status of the last request to
complete, absent where that request got no response at all rather than
reporting an earlier one's status as the outcome; and `latency_ms`, the
total time spent waiting on Bugzilla, each request measured until its body
has been read. The count is taken inside the client, so it includes the
work a tool does on your behalf and not just the obvious fetch — the
guard's per-bug classification, the identity lookup, a search window's
chunked scan, a custom field type lookup, and the deliberate padding
requests that keep a denial from being cheaper than a serve. It counts what the client sent, so a redirect
chain followed inside one of them is one request here and several on the
wire. It is three integers and nothing else: no URL, no header, no body.
The whole block is absent, never zeroed, when the call contacted Bugzilla
not at all — `bug_url`, an unknown tool, a refusal decided from the request
alone — so its absence is a statement.

Do not expect `requests` to be derivable from the other counts. The
`bugs_quicksearch` record further down spends three on fifty scanned rows:
the window scan reads whole 200-row chunks and only an empty page ends it,
so a fifty-row answer costs a second page to learn there is no more, and
the link-disclosure classify after it is issued even with no links to
disclose (skipping it would price "no links" below "links, all hidden").

Not every field in a record is worth the same, and the difference is a
property of the field rather than of the value it happens to hold.
`client.name` and `client.version` are *self-declared* — whatever the client
said about itself, verified by nothing, so they are labels and never
identities. `client.principal` and `client.work_context` are the opposite,
*server-verified*: only a validator this server trusts may ever fill them,
nothing self-declared may be promoted into either, and both are reserved —
no verifier exists, so neither appears in a record this build writes.
`session.id` is *server-minted*: records sharing one passed through a single
transport session — and where that session began with a handshake, they join
its `initialize` record. It proves grouping and says nothing about who was at
the other end. The anchor is not promised: a 2026-07-28 stdio client may open
with an ordinary request and never send `initialize`, leaving a whole
session's records sharing an id nothing anchors. They are still truthful — the
id is minted, not client-supplied, so an unanchored group cannot join the
wrong session, it simply has nothing to join. Everything else
that looks like an identifier — `trace`, `request.id`, `session.remote` — is
a *correlation hint*, client-chosen or path-dependent: useful for joining
records, evidence of nothing. The normative version of that list lives with
the schema, in the module documentation of `crates/bugwarden/src/audit.rs`.

### What can never appear in a record

The schema is closed — fixed structs, fixed vocabularies — and it has no
field for the Bugzilla API key, for request headers, or for free-text bug
content. No *content* fetched from Bugzilla is written: a tool result is
not a parameter. The one thing a record says about a result is its size —
`outcome.response_bytes`, a byte count and never a byte — which is the
same presence-and-size treatment `params` gives a blob. The one open field
is the request's `params`, and it is fed
through an allowlist of client-authored keys: allowlisted values are
recorded verbatim (strings truncated at 1024 characters), and every other
parameter — `comment`, `summary`, `description`, `url`, `whiteboard`,
`custom_fields`, attachment `data` — is recorded as `{"_len": N}`, its
presence and size but never its content. Key NAMES are bounded on the
same 1024-character boundary, but relocated rather than truncated: an
over-cap key never becomes a key in the record, it moves into its
object's server-reserved `_overlong_keys` array, whose shape is
`[{"prefix": <the first 1024 chars>, "key_chars": N, "value": …}]`. A
client key spelled `_overlong_keys` — or `_len`, the withheld-content
marker itself — is routed into that array too rather than passed through,
at any depth, so neither reserved name is ever client-written: a marker
meaning "content withheld" must not be forgeable by content.
`request.tool` carries client text too: a call naming a tool this server
does not serve is recorded before it is refused, so the name is truncated
on that same boundary; every served name is far shorter, so a served
record is unchanged. `request.id` is client text as well — a JSON-RPC id
the client picked: the record keeps its first 1024 characters while the
reply still echoes the full id — the cap is on the record, never on the
wire. Every client-chosen string a record carries is bounded: capped at
1024 characters — allowlisted `params` values, key prefixes,
`request.tool`, the self-declared `client.name` and `client.version`,
`request.id` — or, for `trace`, parsed into fixed-width hex ids.

```json
{"v":2,"ts":"2026-02-03T04:05:06.789Z","seq":7,"session":{"id":"sess-1","transport":"http","remote":"192.0.2.7:52611"},"event":"tool_call","client":{"name":"example-agent","version":"1.4.2"},"request":{"tool":"bugs_quicksearch","id":"3","params":{"limit":50,"offset":0,"query":"kernel panic","status":"ALL"}},"guard":{"verdict":"served_filtered","policy_hash":"sha256:58013baa090cf77630373ab50cc5eaf2d679ec5a06e8a336600fc89b23bb8604","suppressed_ids_count":2,"suppressed_other_count":0,"suppressed_ids":[1290040,1290041],"redacted_fields":[],"scan":{"scanned":50,"dropped":2}},"upstream":{"requests":3,"status":200,"latency_ms":48},"outcome":{"class":"ok","duration_ms":52,"response_bytes":6218}}
```

A reader of the file should skip empty lines and tolerate at most one
unparsable line per outage: a failed write can leave a partial line, and the
stream heals itself on the next successful record.

Version 2 broke one line shape, deliberately. A `tool_call` written by a
pre-2 bugwarden carries `guard.suppressed_count`, the single field the two
counts above replaced, and a version 2 reader rejects that line rather than
invent a split for a number that cannot be split after the fact. Nothing
else broke: older `initialize`, `audit_gap` and guard-less `tool_call` lines
still parse. Records are never rewritten, so a file spanning an upgrade
holds both versions and every line keeps the `v` it was written with — split
on that field before assuming what a field name means.

### OpenTelemetry export

A configured collector is a load-bearing audit sink, not a copy of the
file. Bugwarden exports every persisted record to it, and sends its own
diagnostics along the same connection. Off until
`OTEL_EXPORTER_OTLP_ENDPOINT` names one — and that endpoint must be paired
with a file decision (`--audit-config` / `BUGWARDEN_AUDIT_CONFIG` pointing
at a file, or set to `none` for collector-only):

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
export OTEL_EXPORTER_OTLP_HEADERS='authorization=Bearer <collector token>'
```

[`examples/otel-collector.yaml`](examples/otel-collector.yaml) is a working
collector configuration for this, with both receivers: `otlp` for the
native export and `filelog` tailing the JSONL file. Run both — they carry
the same records, and they answer different questions. The export is live
and correlated with the client's traces; the tail is what puts the log
beyond the reach of the host that wrote it, which is what makes it
tamper-evident — at the price of re-reading what it already read if the
collector restarts without a `file_storage` extension, so a consumer
collapses the two copies on `session` plus `seq`.

What goes over the wire:

- **One log record per audit record**, tagged `bugwarden.stream=audit`. The
  body is the audit line *verbatim* — the same bytes the file holds when
  there is one, or the line the file would have carried on an OTLP-only
  sink — so nothing extra is added.
  Attributes lift the fields worth querying on out of the body:
  `bugwarden.event`, `.seq`, `.transport`, `.session.id` and, on a tool
  call, `.tool`, `.verdict`, `.rule` and `.response_bytes` — the last
  absent, never zero, on a call that produced nothing to measure, so a
  size aggregation does not average errors in. The record's `trace_id` and
  `span_id` are the ones the client sent in its `traceparent`, so a guard
  decision joins the client trace that caused it. Severity follows the
  record *kind*: `audit_gap` is an error, everything else is info — the
  verdict is an attribute to filter on, not a severity.
- **The server's diagnostics**, tagged `bugwarden.stream=diagnostics`,
  under the same `RUST_LOG` filter stderr uses. Nearly the same events:
  stderr additionally keeps whatever is emitted before the exporter starts
  and everything from the export's own machinery — this module and the
  HTTP stack it posts through — which is never exported, because a flush
  that logs would otherwise be the reason for the next one.

What it costs when the collector is not there: the same as a full disk.
Delivery is probed at startup (the server refuses to start if the collector
will not take a record) and watched while serving. A collector that is
down, slow or refusing marks the audit sink failing and the configured
`fail_mode` decides what happens to tool calls — `open` keeps serving and
accounts the window with `audit_gap`; `closed_all` (the http default)
refuses with the tool's usual failure text. The record still reaches the
file first, when there is one, and the exporter only afterwards. Diagnostics
stay best-effort on a separate queue: a dropped log line is counted (a
warning at 1, 2, 4, 8 … drops) and never stops the guard. A served call's
response is byte-identical with export on, off or failing. The stream is
reachable through no MCP surface either way.

Two things to know before pointing this anywhere:

- **The exported stream is as sensitive as the file**, because it *is* the
  file: verdicts, rule names and withheld bug ids included. Its destination
  is a policy decision. `suppressed_ids = false` in the audit configuration
  drops the ids and keeps the counts if the collector cannot be trusted
  with them.
- **`OTEL_EXPORTER_OTLP_HEADERS` is a credential**, and it is handled like
  the bearer tokens: environment only — no command-line option exists, so
  it never reaches `ps` — and it is never logged, never in an error, never
  in a record. That one is absolute: nothing formats it, and reqwest's
  byte-level connection tracing, which would dump the header, stays off.
  The endpoint is a weaker promise and worth stating plainly: bugwarden
  never logs it — the drop warning carries a count and one of
  `queue_full`, `network`, `http_status` or `shutdown`, and nothing else —
  and it never reaches the exported stream or an audit record. But at
  `RUST_LOG=debug` the HTTP client underneath prints the collector's host
  and port as any HTTP client does. That is left alone deliberately: it is
  what you read when the collector will not answer.

`http/protobuf` is the only transport (`OTEL_EXPORTER_OTLP_PROTOCOL`); gRPC
is deliberately absent, which is what keeps the export on the same rustls
stack the Bugzilla client uses and adds no dependency to the binary. The
logs-specific `OTEL_EXPORTER_OTLP_LOGS_*` variables override their general
counterparts, as the OTLP specification requires — so a fleet that names
only `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` gets its logs exported rather than
silently nothing.

## Tool reference

Three rules cut across the tools that name bugs. A single call may reference at
most **25 distinct bug ids** — `bug_info`'s list, and for `update_bug_fields`
and `update_bug_dependencies` the bug being changed plus the local bugs its
see-also or dependency edits point at (a see-also entry on another tracker is
neither counted nor classified, since this policy has nothing to say about
it); a `cf_*` custom field value that could be a bug id counts too, for
`update_bug_fields` and `create_bug` alike. A tool that reaches a second
bug (`mark_as_duplicate`, `update_bug_fields`, `update_bug_dependencies`, or
`create_bug` through a Bug ID custom field) requires at least `summary` on
that second bug, so an edit cannot confirm the existence of a bug the policy
hides. The changes an update tool reports back name only the bugs that
call checked: any other bug Bugzilla reports, such as a reopened
duplicate's former target, is blanked (and a change left empty is dropped)
rather than risk naming a hidden bug. And when Bugzilla refuses one of the
seven bug-update tools
(`add_comment` through `mark_as_duplicate`), the reply is the tool's fixed
failure line plus at most one short hint chosen by Bugzilla's error code —
never Bugzilla's own message, which can say whether a bug exists or name the
bugs on a dependency loop; a request whose validation can make Bugzilla look
beyond the bugs this server assessed (a resolution, a dependency, a
duplicate target, a custom field) gets no hint beyond "the account may not
edit bugs in this product", and one carrying a see-also link gets none at
all.

`bug_url` and `mcp_server_info` answer from local state, and
`quicksearch_syntax` fetches a page Bugzilla serves without credentials;
none of the three needs an API key. Every other tool does, including
`bugzilla_server_info`, which requires no capability but still authenticates.

| Tool | What it does | Required capability |
|------|--------------|---------------------|
| `bug_info` | Details for up to 25 bug ids. Per id: full details with `read`, redacted summary with `summary`, otherwise a uniform "not accessible" entry. Optional size control: `include_fields` (comma-separated projection; `id` always included) or `detail=false` (drops the duplicated `*_detail` fields); mutually exclusive | `read` / `summary` |
| `bug_history` | Change history of a bug, optionally only entries newer than a timestamp; `head`/`tail` keep only the first/last N entries — with either set the response is an envelope with a truncation summary instead of the bare array | `history` |
| `bug_comments` | Comments on a bug; private comments only per the private-comment gate. Optional windowing for large threads: `head` (first N — comment 0 is the report), `tail` (last N), `max_comment_chars` (per-comment character cap); when any is set the response is an object with `comments` and a `truncation` block instead of a bare array | `comments` |
| `bugs_quicksearch` | Bugzilla [quicksearch](https://bugzilla.readthedocs.io/en/latest/using/finding.html#quicksearch) — the `status` filter (default `ALL`) is prefixed to the query, and under any non-empty status a number in the query is content-matched, so it also matches bugs that merely mention it; with an empty `status` the query goes to Bugzilla bare, where a query of nothing but numbers is an exact id lookup (use `bug_info` for an exact set of known ids; an all-ids query gets an advisory note saying so). Paginated by `limit` (default 50, honoured up to 1000 and silently clamped above) and `offset` (default 0) over the bugs the client may see; a page short of `limit` is not the end of results, only an empty page is — prefer one call with a large `limit` and a lean `include_fields` over an offset walk. Optional `changed_since` narrows to bugs changed since then (pass the previous poll's timestamp to watch cheaply: an unchanged watch is one request and an empty list). Optional `group_by` (comma-separated: `product`, `component`, `status`, `resolution`, `severity`, `priority`) buckets the results — the response becomes an object with `groups` instead of `bugs`, and each grouped field is reported once per group rather than once per bug. Results are silently policy-filtered (denied dropped, summary-only redacted) | per result: `read` / `summary` |
| `summarize_bug` | Returns a summarization prompt built from the bug's public comments. Private comments are excluded unconditionally — this tool has no opt-in | `comments` |
| `list_attachments` | Attachment metadata (never attachment content) | `attachments` |
| `download_attachment` | Content of one attachment, alongside a JSON summary of its metadata: raster images (PNG, JPEG, GIF, WebP, BMP) as image content, everything else as a base64 blob resource under `bugzilla://attachment/{id}`. Text-ish attachments (`text/*` plus a small `application/*` allowlist) can be windowed with optional `head_lines`/`tail_lines`/`max_chars` — first/last lines of the decoded text, the result capped in characters, returned as a plain text block with truncation counts in the summary; the params are ignored (with a summary note) on non-text payloads and on one whose base64 will not decode. Windowed text is capped at 200 000 characters even without `max_chars`, because JSON escaping can inflate a payload well past its byte size. Capped by `max_attachment_bytes` on the FULL payload regardless of windowing; private attachments need the private-content double opt-in and, on download, a *missing* privacy flag counts as private | `attachments` on the owning bug |
| `add_comment` | Add a comment to a bug, optionally private | `comment` |
| `update_bug_status` | Change status and, optionally, resolution — both instance-defined; use `bug_fields` to discover them. Bugzilla requires a resolution when the target status is closing and the bug has none, and clears any resolution itself when the target status is open | `status` |
| `assign_bug` | Set the assignee | `assign` |
| `update_bug_fields` | Update priority/severity/resolution, summary, URL, whiteboard, version, target milestone, keywords and see-also links (both add/remove, never replace-all), and `cf_*` custom fields; a custom field that holds a bug id takes a numeric bug id or an empty value, and a value the server cannot judge is refused | `fields` on the bug **and** at least `summary` on every see-also target on this instance and on every bug a Bug ID custom field names |
| `update_bug_dependencies` | Add/remove blocks and depends_on entries | `deps` |
| `add_cc_to_bug` | Add an email to the CC list (the tool only adds; removal is not exposed) | `cc` |
| `mark_as_duplicate` | Mark a bug as DUPLICATE of another, with an auto-generated comment when none is given; Bugzilla applies its configured duplicate status | `status` on the bug **and** at least `summary` on the duplicate target |
| `create_bug` | File a new bug, including `cf_*` custom fields; the request is policy-checked *as it will be filed* before anything is created — the product, component, severity, priority and keyword names the policy reads are trimmed, each run of ASCII control characters in the summary becomes one space and the summary is trimmed, and that rewritten request is both what the policy judged and what is sent upstream (limits: the `create` capability above). A policy refusal, a Bug ID custom field naming a bug the policy hides, and a Bugzilla-side failure return the same refusal text at the same cost, so a failed create never says which of them refused, or why | `create` on the bug as it will be filed, **and** at least `summary` on every bug a Bug ID custom field names |
| `add_attachment` | Upload a base64-encoded attachment to a bug, optionally private or flagged as a patch, capped by `max_attachment_bytes` (decoded size) | `attach` on the target bug |
| `bug_url` | Compute `{server}/show_bug.cgi?id={id}` locally | none (contacts nothing) |
| `bugzilla_server_info` | Bugzilla version, extensions, timezone, time, parameters | none |
| `bugzilla_products` | *(needs `global.allow_discovery = true`)* Lists enterable product names, or fetches components/versions/milestones for up to 5 named products — as Bugzilla reports it to this server's key, never filtered by this policy | none |
| `bug_fields` | *(needs `global.allow_discovery = true`)* Lists bug fields (without legal values), or fetches up to 5 named fields with their legal values — each carrying `is_open` and `can_change_to` when Bugzilla reports them (only `bug_status` does), so a client can learn the workflow instead of guessing it — as Bugzilla reports it to this server's key, never filtered by this policy | none |
| `quicksearch_syntax` | Bugzilla's quicksearch syntax documentation (HTML) | none |
| `mcp_server_info` | This server's name and version, the Bugzilla URL, the transport, and a coarse policy summary: rule count, default action, `min_bug_age_days`, read-only flag, disabled tool names. Never a rule name or a match criterion | none |

## License

Apache License 2.0. See [LICENSE](LICENSE) for details.
