# bugwarden — design contract

An MCP server exposing Bugzilla to LLM clients, hardened with
operator-controlled security guards. This document is the binding
contract between modules. If an implementation must deviate, note the deviation
explicitly in your report.

## Architecture

Cargo workspace, two crates:

- `crates/bugwarden-core` — guard policy engine + async Bugzilla REST client.
  MUST NOT depend on rmcp, axum, clap, or any MCP/transport crate.
- `crates/bugwarden` — the binary: clap CLI, rmcp 3.12 MCP server, stdio and
  streamable-HTTP transports. Depends on `bugwarden-core`. The crate also
  has a lib target (`lib.rs` re-exporting `config` and `server`) consumed by
  `main.rs` and by the integration tests under `crates/bugwarden/tests/`,
  which drive the MCP tools end to end; a binary-only crate would leave the
  tool gates untestable (a mutation deleting a guard call from a tool body
  survived every test while only the pure helpers were covered). The
  supported product remains the binary; the lib API carries no stability
  promise.

Dependency direction: `bugwarden -> bugwarden-core`, never the reverse.

## Security invariants (normative — reviewers verify these)

- **I1** The guard policy comes ONLY from a TOML file given at startup
  (`--policy` / `BUGWARDEN_POLICY`). It is immutable at runtime. No MCP tool may
  expose rule names or match criteria; `mcp_server_info` may expose only: rule
  count, `default_action`, `min_bug_age_days`, `read_only`, disabled tool names.
- **I2** Uniform denial: a policy-denied bug and a nonexistent bug produce the
  same response text: `Bug {id} is not accessible through this server`. No
  wording/detail difference may reveal existence. The seven bug-update tools
  (add_comment, update_bug_status, assign_bug, update_bug_fields,
  update_bug_dependencies, add_cc_to_bug, mark_as_duplicate) never return
  Bugzilla's error text either: it tells `bug_id_does_not_exist` (101) from
  `bug_access_denied` (102), and a dependency loop message names the bugs
  on the loop, hidden ones included (a duplicate loop is reported at all
  only because of a chain that may run through one) — see "Upstream
  failures of the write tools". The six read tools with an upstream leg —
  list_attachments, summarize_bug, quicksearch_syntax, bugzilla_server_info,
  bugzilla_products and bug_fields — answer their fixed line alone, no
  hint — see "Upstream failures of the read tools" (issue #338). The handshake instructions carry the client-facing form of this finality, widened to every call completing in its one reply with nothing to poll, no retry in a loop, and read-back-before-re-issuing on a write failure or client timeout (#315).
- **I3** Search filtering is silent: counts of dropped/filtered results are
  never returned to the client (server-side debug logging is fine).
- **I4** Fail closed: classification-fetch failure, bug absent from the
  response, or a CONSULTED rule that cannot be decided because the bug object
  did not carry a field that rule asks about (absent, null, wrongly typed, or
  only partially recoverable — including an unparsable `creation_time`) =>
  Denied. The identity criterion `created_by_me` extends "field the rule asks
  about" beyond the bug object: it is undecidable when the bug's `creator` is
  unreadable OR the caller's identity did not resolve (whoami failure), and
  it resolves through this same machinery with no special case (see
  "Identity resolution"). The consulted rules are those whose `operations` cover the
  operation being classified (see classify): a rule scoped away from the
  operation is skipped before its matcher runs and can neither grant nor
  deny there — scoping changes which rules are consulted, never how a
  consulted rule resolves. Unreadable metadata never yields more access than
  readable metadata would: it satisfies no granting rule, and it does not let
  a bug slip past a consulted rule that would otherwise have caught it.
- **I14** A bug id the policy would deny must not appear inside something the
  client IS shown: dependency/duplicate/see_also fields and Bug ID custom
  fields (`cf_*` of Bugzilla field type 6) of a served bug, history changes
  naming other bugs, the `changes` of a `Bug.update` result, or Bugzilla's
  auto-generated duplicate marker comments. A served BODY judges a custom
  field by JSON type, with no field
  lookup: stock Bugzilla 5.0, 5.2 and BMO render a Bug ID custom field as a
  JSON number and every other custom type — Integer included — as a string
  or a string list (`_bug_to_hash`, BMO's `_format_cf_value`), so a number
  under a `cf_` key is a link and a string is not, whatever it says. A
  HISTORY change carries text, so a `cf_` field there is judged by its
  KIND, learned by name (`FieldTypeCache`, see "Custom field types"): a
  Bug ID field is read strictly — one id at most, never comma-split; a
  hidden id is scrubbed, a value that is no id is blanked, empty and `0`
  are kept — a Bug List field (BMO type 22) as the comma lists of the core
  link fields, `url` as one opaque scalar that is never split (a comma
  inside a URL is data; only a URL pointing at this instance names a bug),
  a field of any other kind is left alone, and a field whose
  kind is unknown (the lookup failed, or Bugzilla did not name it) is read
  leniently: an all-digit value is judged as an id and anything else left
  alone, so an unanswered lookup narrows what is served and never widens
  it (I4). The core link fields are matched before any kind is consulted,
  so no custom field can shadow one. The
  bar is `Capability::Summary` — the same one the write
  paths apply before CREATING such a link (I8/I11: dependency targets,
  `duplicate_of`, the local-instance targets of `update_bug_fields`'
  `see_also_add`/`see_also_remove`, and the Bug ID custom field targets of
  `update_bug_fields.custom_fields` and `create_bug.custom_fields`), since
  a link read out and a link written in disclose the same fact. Candidate ids come from Bugzilla,
  not the client, so they are assessed in ONE batched request (Guard::
  disclosable) rather than per id; a failed fetch scrubs everything (I4).
  Applies to bug_info, bugs_quicksearch (the client picks the projection, so
  it can ask for link fields), bug_history, bug_comments and summarize_bug,
  and to the failure text of the seven bug-update tools, which carries no
  Bugzilla message (see "Upstream failures of the write tools").
  Only ids actually SERVED in the same response are exempt — a requested id
  that was DENIED must not be whitelisted, or asking about a hidden bug
  reveals it through the links of one the client may read.
  Known limits, deliberate: free-text comments naming a bug number are not
  touched (unfixable without destroying comments); a history change to a
  free-text field (summary, whiteboard) is not touched either, since
  `history_link_kind` decides what gets scrubbed; the
  duplicate-marker match covers both stock templates but not
  localised/customised ones; an instance reachable under a second
  hostname is not recognised in see_also (scheme and case are); a
  fork that renders a Bug ID custom field as a string or an `{"id": N}`
  object escapes the body rule, which judges by JSON type, while one
  that renders an Integer custom field as a JSON number gets those
  values blanked unless disclosable (closed, not open); an all-digit
  history value of a `cf_`
  field whose kind is unknown is judged as a bug id, so the audit record's
  `suppressed_ids` can carry such a number that is no bug (operator
  noise, never a client-visible difference); a field's kind is cached
  until restart, or until a write naming the field refreshes the cache —
  or drops it, when a fresh lookup covering the field settles nothing —
  so a custom field deleted and recreated under its own name with another
  type is misjudged in history until then; the first
  history naming a `cf_` field costs one type lookup (a fraction of a
  second), so a stopwatch may learn, once per field per process while
  lookups succeed, that a history held a `cf_` change the scrub then
  removed entirely — a lookup that settles nothing (a 5xx or a 404/51,
  each warn-logged; a fork whose 200 omits the name, which is not) is
  retried on every such call, up to the client's 30 s timeout each time
  (accepted: the alternative, a lookup
   on every granted history, would cost a request on every call to spare
   one bit once); the seven bug-update tools — add_comment,
   update_bug_status, assign_bug, update_bug_fields,
   update_bug_dependencies, add_cc_to_bug and mark_as_duplicate — serve
   Bugzilla's update envelope scrubbed (`Guard::scrub_update_changes`,
   over the history scrub's field set and the call's custom-field kinds):
   only `bugs[]` entries whose `id` the call assessed are served — one
   with no numeric `id` is dropped — and a `bugs` key that is present
   but not an array is removed, while a missing one is left alone, as
   some envelopes carry none; a change keeps only ids THIS call
   assessed and allowed — the bug itself (at its tool's capability)
   and the targets that passed at `summary` — and every other id is
   blanked with no request and no policy lookup, so the bytes are the
   same whether that bug is hidden or visible (issue #351). A `cf_`
   change of unknown kind is split like a list here, the most
   restrictive reading, unlike history's lenient scalar, while a
   cleared reading stays verbatim there too — empty or zeros with one
   `#` at most — as it does under the strict scalar. Not the read
   paths' batched `disclosable`: that adds a request to every write and
   makes the answer follow a verdict on a bug the client never named, for
   an old value bug_info serves, under the ordinary scrub, until the write
   clears it.
   The `url` change is judged as one scalar against the same assessed
   set, scanning for every embedded local URL: `show_bug.cgi` names a bug
   through its `id` query param in any position, and `rest/bug` through
   its path id or its `id` query param — only an `id` key ever names one,
   so a `q` param or another path holding `id=` does not; an `id` value
   holding a comma list names every piece, as Bugzilla's multi-bug
   search does; the host needs
   a left domain boundary, so a longer host ending in ours stays foreign;
   id 0 names nothing, as elsewhere. One hidden id blanks the whole
   value, and the history collector gathers each one; its `added` half is
   the client's own input echoed, but it is still blanked unless assessed
   — Bugzilla never resolves `bug_file_loc` (`_check_bug_file_loc` only
   trims), so echoing would be safe, but one rule for both halves keeps
   the blanking decision a function of request and schema alone (the
   envelope still carries upstream state). The blanked ids reach no
   verdict, so they are not guard suppressions and stay out of the audit
   record's `suppressed_ids`, which records only read-path scrubs against
   a verdict;
   and a write Bugzilla refuses because of a hidden bug — a dependency
  loop running through one, say — still fails where the same write would
  otherwise succeed, which is one bit per attempt, paid for with a real
  write on an assessed bug, and the fixed failure text adds nothing to it.
 - **I5** Private content (`is_private: true`) is returned only when policy
   `global.allow_private_comments = true` AND the call sets
   `include_private = true`. This one switch governs private comments,
   private attachment metadata, and private attachment content alike; on a
   content download a MISSING flag counts as private (I4). Default policy (no file) has
   `allow_private_comments = false` — private data is strictly opt-in.
   The BMO `comment_count` tally is always dropped (#340): it counts
   every comment with no privacy filter, so serving it beside the
   filtered comment list would disclose how many private comments a
   bug has.
- **I6** Capability implication: `read` implies `summary`. Nothing else is
  implied.
- **I7** `update_bug_fields.custom_fields` and `create_bug.custom_fields`:
  every key must start with `cf_`; otherwise the tool errors without calling
  Bugzilla (prevents smuggling `groups`/`cc`/`assigned_to` changes through
  the generic updater or the create payload). On `create_bug` the gate runs
  before `may_create` and before any upstream request; unlike the padded,
  uniform create refusal, this early error is safe to distinguish because
  its outcome is a pure function of the client's own key names, not of
  policy or upstream state. The 25-id cap (`too_many_ids`) is judged the
  same way, at zero requests: it counts an UPPER BOUND — the bug, the local
  see_also targets, and every custom field value that could name a bug
  (`custom_fields::candidate_ids`: a number, digits with one `#`, and the
  items or comma pieces of a list) — taken before the fields' kinds are
  known, so it too is a function of the request alone. The number of
  `custom_fields` keys is capped the same way, at `LOOKUP_CHUNK` (50, one
  lookup's worth) and refused at zero requests with `At most 50 custom
  fields may be set in one call, got <n>`, so a write costs at most one
  type lookup however many keys a client sends — without it a 4 MiB
  frame of `cf_` keys would buy thousands of authenticated GETs. Whether
  a `cf_` field CAN hold a bug id is upstream schema, looked up by name
  afresh for
  every write (see "Custom field types"), and a value in such a field that
  the guard cannot judge the way Bugzilla will (an alias, an `{"id": N}`
  object, a float, a bool, a list, non-ASCII digits or edges —
  `CustomLinkValue::Unassessable`) is refused: on `update_bug_fields` with
  the fixed text `Custom field '<name>' may hold a bug id: give a numeric
  bug id, or an empty value to clear it` after the lookup AND after the
  named bug's own `fields` check — its uniform denial comes first, so the
  refusal tells a field's kind only to a caller already holding `fields`
  on that bug, and the other fields' targets are classified all the same,
  which keeps the count a function of request and schema — the same text
  for a known and an unknown name, naming the first field, in key order,
  the guard could not judge (after a 404/51 that is every field of the
  write, so the named one may be a legitimate free-text field rather
  than the unknown name); on
  `create_bug` folded into the padded create refusal, because that verdict
  depends on upstream state and the create refusal must stay one refusal.
- **I8** Every tool that takes a bug id performs guard assessment BEFORE any
  side effect or data return. Exception: `bug_url` (computes a URL string
  locally, contacts nothing). A bug id a client names INSIDE a value counts:
  the Bug ID custom field targets of `update_bug_fields.custom_fields` and
  `create_bug.custom_fields` are assessed at the `Capability::Summary` bar,
  like dependency and see_also targets, before the PUT or the POST.
- **I9** CLI/env can only tighten policy: `--read-only` ORs into
  `global.read_only`.
- **I10** No tool may echo incoming request headers back to the client —
  that would leak the API-key header to the model.
- **I11** `mark_as_duplicate` requires capability `status` on `bug_id` AND at
  least `summary` on `duplicate_of`.
- **I12** The Bugzilla API key must never appear in logs, error messages, or
  tool results. Sanitize reqwest errors with `.without_url()` — the key may be
  a URL query parameter. The rule covers every secret the process holds, and
  since 2026-08-18 that includes the OTLP export credential
  (`OTEL_EXPORTER_OTLP_HEADERS`). The collector endpoint is held to a
  weaker bar (never in an error, audit record, or a line this crate
  writes; the HTTP stack may print the authority at `RUST_LOG=debug`):
  see "OTLP export".
- **I13** In read-only mode (policy or CLI) write tools are removed from the
  tool listing via `ToolRouter::remove_route`, not merely erroring. Same for
  `global.disabled_tools`.
- **I15** The audit stream is never reachable through any MCP surface.
  When auditing is enabled, every tool call produces exactly one audit
  record, accepted by every configured sink before the response is
  returned (a file write, an export-queue accept, or both). The API key
  and free-text bug content are unrepresentable in the audit event type.
  Client-visible responses are byte-identical with auditing on, off, or
  failing — except the scoped fail-closed refusals, which reuse the tools'
  existing uniform failure texts and never vary with the guard's verdict:
  neither the text nor WHETHER a call is refused depends on it, only on the
  fail mode and the tool name.
- **I16** `bugzilla_products` and `bug_fields` return Bugzilla instance
  metadata (products, components, versions, milestones, bug fields and
  their legal values) exactly as Bugzilla returned it to the caller's own
  key — NEVER filtered against the guard policy. A policy-filtered catalog
  would itself be a policy-enumeration oracle, exactly what `create_bug`'s
  padded uniform refusal exists to deny (cross-reference that row below).
  They return no bug data and no bug ids, so no capability applies and no
  classification runs (I8 does not apply — there is no bug id to assess).
  Both are removed from the tool listing (`ToolRouter::remove_route`,
  I13) unless the operator sets `global.allow_discovery = true`; the
  default is `false`. `components[].default_assigned_to` and
  `default_qa_contact` (account emails) are stripped by the SERVER's own
  projection, never merely omitted from an upstream `include_fields`
  request — the omission is enforced locally, not trusted upstream.

## bugwarden-core API (exact signatures)

```rust
// src/lib.rs
pub mod client;
pub mod custom_fields;
pub mod guard;
pub mod policy;
```

### src/policy.rs

All serde structs use `#[serde(deny_unknown_fields)]`; all types derive
`Debug + Clone` (plus what is listed).

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Read,        // full bug details (implies Summary)
    Summary,     // redacted summary-only view
    Comments,    // read comments
    History,     // read history
    Attachments, // list attachment metadata + download attachment content
    Comment,     // write: add comment
    Status,      // write: status/resolution/duplicate
    Fields,      // write: priority/severity/resolution/custom cf_* fields
    Assign,      // write: assignee
    Cc,          // write: CC list
    Deps,        // write: blocks/depends_on
    Create,      // write: file a NEW bug (judged as the request will be filed)
    Attach,      // write: upload an attachment (read side is Attachments)
}
impl Capability {
    pub const ALL: [Capability; 13];
    pub fn is_write(self) -> bool; // Comment|Status|Fields|Assign|Cc|Deps|Create|Attach
}
```

**Upgrade hazard — Capability::ALL grew from 11 to 13.** `create` and
`attach` joined `ALL`, and every `allow` rule and `default_action = "allow"`
grants ALL: an existing deployment that upgrades WITHOUT touching its policy
file silently starts permitting bug filing (`create_bug`) and attachment
upload (`add_attachment`) wherever it previously granted `allow`. An
operator who wants the pre-upgrade surface must either add
`disabled_tools = ["create_bug", "add_attachment"]` under `[global]`
(removes the tools from the listing outright, I13), or replace `allow`
grants with `restrict` rules enumerating exactly the old eleven
capabilities. `read_only` deployments are unaffected — both new
capabilities are writes and stay stripped. This trade (new capabilities
join `allow` automatically) is deliberate — `allow` means "everything this
server can do", and a frozen enumeration would silently exclude every
future capability instead — but it must be called out in release notes
whenever ALL grows.

```rust

/// Case-insensitive glob; '*' matches any (possibly empty) substring.
pub fn glob_match(pattern: &str, value: &str) -> bool;

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matcher {
    // All criteria present must hold (AND); within a list, any element (OR).
    // An empty matcher matches every bug (catch-all rule).
    #[serde(default)] pub products: Vec<String>,           // globs vs product
    #[serde(default)] pub components: Vec<String>,         // globs vs any component
    #[serde(default)] pub groups: Vec<String>,             // globs vs any group name
    #[serde(default)] pub keywords: Vec<String>,           // globs vs any keyword
    #[serde(default)] pub statuses: Vec<String>,           // globs vs status
    #[serde(default)] pub severities: Vec<String>,         // globs vs severity
    #[serde(default)] pub priorities: Vec<String>,         // globs vs priority
    #[serde(default)] pub whiteboard_contains: Vec<String>,// case-insensitive substrings
    #[serde(default)] pub summary_contains: Vec<String>,   // case-insensitive substrings in the one-line summary
    #[serde(default)] pub group_restricted: Option<bool>,  // true: readable only via >=1 Bugzilla group; false: world-readable
    #[serde(default)] pub younger_than_days: Option<i64>,  // creation_time newer than now-N days; N < 0 is refused at load
    // The one identity-relative criterion: true selects bugs AUTHORED by the
    // requesting account, false everyone else's (see "Identity resolution").
    // TOML spelling `created_by_me = true|false`; absent = not consulted.
    // Older bugwarden versions reject a policy carrying the key at startup
    // (strict parsing fails closed) — same story as `operations`.
    #[serde(default)] pub created_by_me: Option<bool>,
}
pub enum MatchOutcome { Yes, No, Unknown }

impl Matcher {
    // Yes: every criterion held. No: one definitively did not (it wins over
    // Unknown — the rule cannot apply either way). Unknown: nothing ruled the
    // bug out but a criterion consulted a None field. classify() maps
    // Unknown to Denied for EVERY action: a deny rule denies, and a granting
    // rule (allow, or restrict under a denying default) may neither grant nor
    // be skipped, since skipping would fall through to a later granting rule
    // or an allowing default. "Present but empty" is knowledge, not Unknown.
    pub fn evaluate(&self, bug: &BugMeta, now: jiff::Timestamp) -> MatchOutcome;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action { Allow, Deny, Restrict }

// TOML spellings "create" / "access". `create` is the classification of a
// PROSPECTIVE bug performed by Guard::may_create; `access` is every
// classification of an EXISTING bug (retrieval, list filtering, comments,
// history, attachments, link disclosure, updates).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation { Create, Access }

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    #[serde(default)] pub description: String,
    #[serde(rename = "match", default)] pub matcher: Matcher,
    pub action: Action,
    #[serde(default)] pub capabilities: Vec<Capability>, // only for action = "restrict"
    // Operations this rule is consulted for; an ABSENT key means every
    // operation (the behaviour of every pre-existing policy, unchanged).
    // An explicitly written empty list is a validation error.
    #[serde(default)] pub operations: Option<Vec<Operation>>,
}
impl Rule {
    // Absent list, or a list containing `op`. (A hand-constructed empty
    // list — unreachable via from_toml_str, which rejects it — counts as
    // unscoped, exactly like the absent field. No fallback for that invalid
    // state is uniformly fail-closed: honouring "applies nowhere" silently
    // skips a deny rule everywhere AND skips a restrict rule under an
    // allowing default — both fail open. The unscoped reading is canonical
    // because it never skips a rule the author wrote; rejection is
    // validation's job.)
    pub fn applies_to(&self, op: Operation) -> bool;
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalGuards {
    #[serde(default)] pub min_bug_age_days: i64,        // 0 = disabled; negative is refused at load
    #[serde(default)] pub allow_private_comments: bool, // default false
    #[serde(default)] pub read_only: bool,
    #[serde(default)] pub disabled_tools: Vec<String>,
    // Cap on download_attachment content (decoded bytes); 0 = no cap.
    // serde default AND the hand-written `Default` impl are BOTH 2 MiB — a
    // derived Default would zero it, silently removing the cap (fail open).
    #[serde(default = "default_max_attachment_bytes")] pub max_attachment_bytes: u64,
}
impl Default for GlobalGuards; // all fields as above, max_attachment_bytes = 2 MiB

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default = "...")] pub default_action: Action, // default Allow
    #[serde(default)] pub global: GlobalGuards,
    #[serde(default, rename = "rule")] pub rules: Vec<Rule>,
}
impl Default for Policy; // allow-all, no rules, defaults
impl Policy {
    pub fn from_toml_str(s: &str) -> anyhow::Result<Policy>; // strict parse + validate
    pub fn load(path: &std::path::Path) -> anyhow::Result<Policy>; // read + from_toml_str; on unix warn (tracing::warn) if file is group/other-writable
    // validate: every rule name is non-blank, unique, and not one the guard
    // decides under itself ("default", "min_bug_age_days", "unavailable",
    // or any name ending in ":unreadable-metadata") — the collision
    // comparisons are exact, so "Default" and " default" stay legal, while
    // the blank check trims; Restrict rules need >=1 capability; Allow/Deny
    // rules must have empty capabilities; default_action must not be
    // Restrict; neither day count (global.min_bug_age_days, a rule's
    // younger_than_days) may be negative; a written `operations = []` is
    // an error (a rule applying to no operation is dead configuration); a
    // Restrict rule scoped to ONLY
    // `create` must grant exactly the `create` capability (without it the
    // rule could grant nothing reachable, and any other capability it named
    // would be dead — the create gate consults only `create`); a Restrict
    // rule scoped away from `create` must not grant `create` (nothing
    // outside the create gate consults it, so a typoed scope would
    // otherwise silently lose both the intended filing grant and the reads
    // the capability list withholds). Unknown operation names are rejected
    // by serde.
    pub fn classify(&self, bug: &BugMeta, now: jiff::Timestamp, op: Operation) -> Access;
    // Whether any rule consulted for Operation::Access carries a
    // created_by_me criterion — the laziness gate for whoami (see
    // "Identity resolution"). A rule scoped to ONLY `create` does not
    // count: the create gate forces created_by_me without any lookup.
    pub fn needs_identity(&self) -> bool;
    // order: global min_bug_age_days first (missing creation_time => Denied, I4;
    // the gate is global, never operation-scoped — it deliberately refuses
    // creation too, since may_create dates the prospective bug NOW), then
    // rules first-match-wins CONSULTING ONLY the rules whose `operations`
    // cover `op`, then default_action. The operation scope is checked BEFORE
    // the rule's matcher is evaluated: a rule scoped away from `op` is fully
    // invisible to that classification — it can neither match nor fail
    // closed through the MatchOutcome::Unknown path (a create-only rule must
    // never deny a read over unreadable metadata; it is not consulted at
    // all). For the rules that ARE consulted, the Unknown => Denied
    // resolution (I4) is unchanged.
    // Every grant (rule or default) strips write caps when global.read_only.
}

// Every field is Option: None means UNKNOWN (absent, null, wrongly typed, or
// only partially recoverable), never "empty". A criterion consulting a None
// field is undecidable, which classify() resolves fail-closed (I4).
#[derive(Debug, Clone, Default)]
pub struct BugMeta {
    pub id: u64,
    pub summary: Option<String>,
    pub product: Option<String>,
    pub components: Option<Vec<String>>, // REST "component" may be string or array
    pub status: Option<String>,
    pub severity: Option<String>,
    pub priority: Option<String>,
    pub keywords: Option<Vec<String>>,
    pub groups: Option<Vec<String>>,     // group names; Some(vec![]) = world-readable
    pub whiteboard: Option<String>,      // "whiteboard", falling back to "status_whiteboard"
    pub creation_time: Option<jiff::Timestamp>,
    // Some(true/false) = established bug–caller relationship; None = it
    // cannot be known (creator unreadable OR caller identity unresolved).
    pub created_by_me: Option<bool>,
}
impl BugMeta {
    // Tolerant on SHAPE (component as string or array, group elements as
    // names or {name} objects, either whiteboard key) but never invents a
    // value: a list with an unreadable element is None, not a shorter list.
    // `caller` is the requesting account's login (Guard::resolve_caller);
    // created_by_me = Some(login ==(case-insensitively, to_lowercase — the
    // glob normalization) bug "creator") only when BOTH the caller and a
    // string-typed creator are known, else None.
    pub fn from_json(v: &serde_json::Value, caller: Option<&str>) -> BugMeta;
}

#[derive(Debug, Clone)]
pub enum Access {
    Denied { rule: String },
    Granted { caps: std::collections::BTreeSet<Capability>, rule: String },
}
impl Access {
    pub fn allows(&self, cap: Capability) -> bool; // Granted+contains, or cap==Summary && contains Read (I6)
}
```

### src/guard.rs

```rust
pub const SUMMARY_FIELDS: &[&str] = &[
    "id","summary","status","resolution","product","component",
    "severity","priority","creation_time","last_change_time",
];

pub struct Guard { pub policy: Policy }
impl Guard {
    /// Exact I2 text.
    pub fn denial(id: u64) -> String; // format!("Bug {id} is not accessible through this server")

    /// Fetch CLASSIFY_FIELDS with exactly ONE request per DISTINCT id,
    /// sequentially, whatever each answer turns out to be: the upstream
    /// request count is a function of the requested ids alone, never of the
    /// verdicts (I2). No batching — how a batch answers for an id it will not
    /// serve is deployment-dependent (stock /rest/bug?id=.. omits it, other
    /// versions and proxies fail the request), and the old retry-on-failure
    /// therefore spent different work on "no such bug" than on "hidden bug"
    /// wherever failure is the behaviour. Per-id also makes batch poisoning
    /// impossible, which is what the former retry existed to repair.
    /// A response is credited to an id only when the SERVER labels it with
    /// that id. Any id failing or absent from its own response =>
    /// (Access::Denied{rule:"unavailable".into()}, Value::Null).
    /// Every requested id has an entry in the returned map (fail closed, I4).
    /// Bounded by Guard::MAX_ASSESS_IDS (25): ids past the bound are denied
    /// without being fetched, so a caller that forgets to check cannot turn
    /// one call into an unbounded run of requests. Tools refuse over-long id
    /// lists outright (server::too_many_ids) rather than answering partially.
    pub const MAX_ASSESS_IDS: usize;

    // limit/offset address VISIBLE bugs: scan upstream from row 0 in chunks,
    // classify, fill the window from survivors. Bounded by MAX_SEARCH_WINDOW
    // (1000 addressable) and 2000 scanned rows; truncation looks like the end
    // of results. Returns the classified objects themselves, wrapped in a
    // SearchWindow together with the scan's accounting (issue #29) —
    // server-side only (I3), for the audit record; the client response is
    // built from `bugs` alone.
    pub struct SearchRequest<'a> { query, status, include_fields: &'a str, limit, offset: u32, changed_since: Option<jiff::Timestamp> }
    pub struct SearchWindow { bugs: Vec<serde_json::Value>, scanned: u32, dropped: Vec<u64> }
    pub const MAX_SEARCH_WINDOW: u32;

    // I14 link scrubbing. Candidate ids come from Bugzilla, not the client,
    // so ONE batched classify (bounded, and always issued — an empty set
    // still costs a request, or "no links" and "all links hidden" differ by
    // the clock). Summary bar, the same one the write paths use. Besides
    // the named fields, every JSON number under a `cf_` key of a body is a
    // link (a Bug ID custom field; strings are never ids), with no lookup.
    pub const LINKED_ID_FIELDS: &[&str];
    pub async fn disclosable(&self, bz: &BugzillaClient, key: &str,
        ids: &BTreeSet<u64>, caller: Option<&str>) -> BTreeSet<u64>;
    pub fn linked_bug_ids(bug: &Value, base_url: &str) -> BTreeSet<u64>;
    pub fn see_also_local_id(entry: &str, base_url: &str) -> Option<u64>; // write side reuses the read side's parse
    pub fn scrub_bug_links(bug: &mut Value, base_url: &str, ok: &BTreeSet<u64>);
    // History reads a `cf_` field by its kind (`kinds`, from FieldTypeCache;
    // a name absent from the map is Unknown and read leniently, I4): Bug ID
    // strict one-id scalar, Bug List comma list, Other untouched. The core
    // link fields and see_also are matched first, as comma lists; url is
    // one opaque scalar, never split.
    pub fn history_custom_fields(history: &Value) -> BTreeSet<String>; // the cf_ names a history changes
    pub fn history_bug_ids(history: &Value, base_url: &str,
        kinds: &BTreeMap<String, CustomFieldKind>) -> BTreeSet<u64>;
    pub fn scrub_history(history: Value, base_url: &str, ok: &BTreeSet<u64>,
        kinds: &BTreeMap<String, CustomFieldKind>) -> Value;
    // Bug.update `changes`: `ok` is what the write call assessed, never a
    // lookup; `kinds` judges `cf_` changes as the call learned them.
    pub fn scrub_update_changes(result: &mut Value, base_url: &str,
        ok: &BTreeSet<u64>, kinds: &BTreeMap<String, CustomFieldKind>);
    pub fn duplicate_marker_id(text: &str) -> Option<u64>;      // both stock templates
    pub fn duplicate_marker_ids(comments: &[Value]) -> BTreeSet<u64>;
    pub fn scrub_duplicate_markers(comments: Vec<Value>, ok: &BTreeSet<u64>) -> Vec<Value>;
    pub async fn quicksearch_window(&self, bz: &BugzillaClient, key: &str,
        req: &SearchRequest<'_>, caller: Option<&str>) -> anyhow::Result<SearchWindow>;

    // The `caller` parameter on assess/quicksearch_window/disclosable/
    // filter_bug_list is the identity resolved ONCE per tool call by
    // resolve_caller and threaded to every classification within that call
    // — none of these methods performs a lookup of its own (see "Identity
    // resolution").
    pub async fn assess(&self, bz: &crate::client::BugzillaClient, key: &str, ids: &[u64],
        caller: Option<&str>)
        -> std::collections::BTreeMap<u64, (Access, serde_json::Value)>;

    /// Lazy per-tool-call identity resolution: None WITHOUT any HTTP
    /// request when !policy.needs_identity(); otherwise exactly one
    /// GET /rest/whoami, with every failure mapped to None (sanitized
    /// error debug-logged only, I12). See "Identity resolution".
    pub async fn resolve_caller(&self, bz: &BugzillaClient, key: &str) -> Option<String>;

    /// SUMMARY_FIELDS projection of a bug object + "_redacted": true marker.
    pub fn summary_view(bug: &serde_json::Value) -> serde_json::Value;

    /// Classify each bug: full read kept as-is, summary-only replaced by
    /// summary_view, denied dropped. Returns (kept, dropped_ids) — the ids
    /// are for server-side logging and audit accounting ONLY, never sent to
    /// the client (I3).
    pub fn filter_bug_list(&self, bugs: Vec<serde_json::Value>, caller: Option<&str>) -> (Vec<serde_json::Value>, Vec<u64>);

    /// Drops is_private comments unless include_private && policy allows (I5).
    pub fn filter_comments(&self, comments: Vec<serde_json::Value>, include_private: bool) -> Vec<serde_json::Value>;

    /// Same I5 double opt-in for private attachment METADATA (listing).
    pub fn filter_attachments(&self, attachments: Vec<serde_json::Value>, include_private: bool) -> Vec<serde_json::Value>;

    /// Uniform denial text for attachments (I2 analogue): blocked and
    /// nonexistent attachment ids must be indistinguishable.
    pub fn attachment_denial(id: u64) -> String; // "Attachment {id} is not accessible through this server"

    /// Pre-download gate on attachment METADATA (run before the blob fetch,
    /// I8): private needs the I5 double opt-in and a MISSING is_private flag
    /// counts as private on download (stricter than listing; the blob is the
    /// payload, fail closed I4); reported size must fit
    /// global.max_attachment_bytes (0 = no cap; missing size under an active
    /// cap fails closed; the refusal names neither the size nor the cap —
    /// max_attachment_bytes is not I1-disclosable). Returns
    /// Some(refusal_text) when blocked.
    pub fn attachment_gate(&self, attachment: &serde_json::Value, include_private: bool) -> Option<String>;

    /// Create gate: classify the prospective bug AS IT WILL BE FILED
    /// (BugMeta::from_json over the create payload, rewritten first) and
    /// require Capability::Create. There is no bug to fetch yet, so the
    /// request is the only evidence — the same rules that hide a product BY
    /// NAME refuse filing into it, with no second vocabulary. A field the
    /// request does not carry is unknown, not empty, and fails closed (I4).
    /// Bugzilla REWRITES a request before resolving it, so `requested` is
    /// rewritten in place the same way first and create_bug POSTs that very
    /// object (see the create_bug tool row for the rewrite, the shapes that
    /// are not evidence, and the known limits); `groups` is not evidence at
    /// all — Bugzilla
    /// UNIONS the product's mandatory groups into whatever was claimed, so
    /// the claimed group list is forced to unknown (None) whatever the
    /// payload said. Taking `groups: []` as fact would make claiming a
    /// field strictly MORE permissive than omitting it and file straight
    /// past a group deny rule into a security-* embargo product.
    /// Consequence, deliberate and documented: a rule consulting `groups`
    /// or `group_restricted` refuses every create request that REACHES it —
    /// the answer cannot be known before the bug exists — so creation is
    /// possible only where an earlier rule covering the create operation
    /// grants `create` first, and a policy with no such earlier grant
    /// refuses all creation. The request is classified with Operation::Create: rules
    /// scoped to `operations = ["access"]` are not consulted here, and a
    /// rule scoped to `operations = ["create"]` exists only here, which is
    /// how an operator grants filing into a product ahead of the
    /// group-consulting rules WITHOUT that grant becoming the first-match
    /// rule for the product's existing bugs (issue #26). creation_time is
    /// forced to NOW, whatever the payload claims, so an age rule refuses
    /// creation wherever it would immediately hide the result.
    /// created_by_me is forced to Some(true) unconditionally — the creator
    /// of a bug being filed is definitionally the caller (Bugzilla assigns
    /// `creator` server-side; the typed create params cannot claim it), so
    /// NO whoami is ever performed for the create gate. Consequence: a
    /// create-covering rule with created_by_me = true matches every create
    /// request that reaches it; with created_by_me = false it can never
    /// match a create.
    pub fn may_create(&self, requested: &mut Value) -> bool;

    /// Uniform refusal for a bug that was not filed: one fixed text, naming
    /// no rule and no criterion (I1), whatever tripped it. Callers MUST
    /// return this same text for a policy refusal AND an upstream failure —
    /// two texts would let a client pair a guaranteed-invalid field with a
    /// probe payload and read the policy off which refusal came back, free
    /// and silent (see the create_bug tool row).
    pub fn create_denial() -> String; // "Filing this bug is not permitted through this server"
}
```

### src/custom_fields.rs

Bugzilla custom field types, learned BY NAME and cached for the process. A
"Bug ID" custom field (`cf_*`, field type 6) links to another bug exactly
as `depends_on` does, so a history change to one, or a write naming one,
needs the treatment the named link fields get (I14, I8); which `cf_`
names are of that type is instance schema. The whole field list is not
fetched: Bugzilla computes the legal values of every select and
product-specific field server-side and `include_fields` filters only the
output, so a large instance (measured on bugzilla.suse.com, Bugzilla 5.0:
~35 s) answers the full list slower than the client's 30 s timeout, while
`?names=a&names=b&include_fields=name,type` answers in a fraction of a
second. Bugzilla reads repeated `names` keys as a list — `Bugzilla::CGI`
overrides the tied-hash `FETCH` behind `$cgi->Vars` to return an arrayref
for a repeated parameter, and `Bug.fields`' `validate` wraps a lone value —
resolves each with `Bugzilla::Field->check`, and one unknown name fails the
whole request (HTTP 404, code 51).

```rust
pub enum CustomFieldKind { BugId /* 6 */, BugList /* 22 (BMO), and 7 */, Other /* audited stock non-link: 1-5, 8-10 */, Unknown }
impl CustomFieldKind {
    pub fn may_link(self) -> bool; // everything but Other: Unknown fails closed (I4)
}

/// Default = empty, no I/O. A std::sync::Mutex around a BTreeMap, never held
/// across an .await: concurrent lookups of one name both ask, harmlessly.
pub struct FieldTypeCache { /* known: Mutex<BTreeMap<String, CustomFieldKind>> */ }
impl FieldTypeCache {
    /// Cached names answered locally; the rest looked up with the caller's
    /// key in batches of at most 50 names (LOOKUP_CHUNK) per GET. Every
    /// name has an entry. A name the lookup could not settle — a failed
    /// or 404/51 batch, a name a 200 omits, an unreadable `type`, or a
    /// readable but unaudited code — is Unknown and NOT cached, so a later
    /// call asks again; a failed batch
    /// is warn-logged without its message (HTTP status, Bugzilla code, batch
    /// size — a 404/51 message echoes a client-chosen name), the message at
    /// debug through QuotedError. No request when all are cached.
    pub async fn kinds(&self, bz: &BugzillaClient, key: &str, names: &BTreeSet<String>)
        -> BTreeMap<String, CustomFieldKind>;
    /// Every name looked up afresh and the cache refreshed with the answer:
    /// a write judges the field as it is now, not as an earlier read saw it.
    /// A name the fresh answer does not settle — a failed batch, or a 200
    /// that omits it — drops its cached reading, so the next cached read
    /// asks again instead of reusing a stale kind.
    pub async fn kinds_fresh(&self, bz: &BugzillaClient, key: &str, names: &BTreeSet<String>)
        -> BTreeMap<String, CustomFieldKind>;
}

/// A custom field value a client wants to WRITE, read as Bugzilla's
/// _check_bugid_field will: Clear names no bug (null, "" and 0, which
/// Bugzilla clears on, and `00`, `#0` or blanks, which it rejects as no
/// bug); Target is a number, or ASCII digits with one leading `#` after an
/// ASCII trim; anything else — an alias, an {"id": N} object, a float, a
/// bool, a list, non-ASCII digits or edges — is Unassessable and refused.
pub enum CustomLinkValue { Clear, Target(u64), Unassessable }
impl CustomLinkValue { pub fn parse(value: &Value) -> Self; }
/// Every id the values of `fields` could name under ANY kind — scalars,
/// array items and comma pieces — the request-only upper bound the id cap
/// is judged on before the kinds are known.
pub fn candidate_ids(fields: &Map<String, Value>) -> BTreeSet<u64>;
/// `targets`: every bug id the write would link to; `unassessable`: the
/// first key, in key order, holding a value the guard cannot judge.
pub struct CustomLinks<'a> { pub targets: BTreeSet<u64>, pub unassessable: Option<&'a str> }
/// Judge by kind: BugId and Unknown hold one scalar (a list there is
/// unassessable), BugList its array items or comma pieces one by one, and
/// Other is skipped whatever it holds.
pub fn custom_links<'a>(fields: &'a Map<String, Value>, kinds: &BTreeMap<String, CustomFieldKind>)
    -> CustomLinks<'a>;
```

A `type` is read as an integer or a digit string; 6 is `BugId`, 22 (BMO)
and 7 are `BugList` — neither can be a working custom field: the stock
admin dropdown offers 1-6, 9 and 10, BMO's lists 7 and 22 too, but
`Field::create` adds a `bugs` column only for types in `SQL_DEFINITIONS`,
which omits both (BMO's type 22 backs core fields only), so the mapping
costs nothing — and only the audited stock non-link codes 1-5 and 8-10
are `Other`: 0 and any future-added code may link, so they settle nothing
(Unknown, uncached, re-asked). An entry the
caller did not ask for is ignored, and a name listed twice reads as a link
if any of its entries does.

### src/client.rs

```rust
pub const CLASSIFY_FIELDS: &str =
    "id,summary,product,component,status,resolution,severity,priority,keywords,groups,whiteboard,creation_time,last_change_time,creator";

pub struct BugzillaClient { /* base_url, api_url = base_url + "/rest", reqwest::Client (30s timeout + the caller's User-Agent), use_auth_header */ }
impl BugzillaClient {
    pub fn new(base_url: &str, use_auth_header: bool, user_agent: &str) -> anyhow::Result<Self>; // trims trailing '/'; blank or invalid user_agent = error
    pub fn base_url(&self) -> &str;
    pub async fn version(&self, key: &str) -> anyhow::Result<String>;
    pub async fn whoami(&self, key: &str) -> anyhow::Result<String>; // login; missing/non-string/blank "name" = failure
    pub async fn valid_login(&self, key: &str, login: &str) -> anyhow::Result<bool>; // {"result": bool} or bare bool; any other shape = error, never false
    pub async fn server_info(&self, key: &str) -> anyhow::Result<serde_json::Value>;
    pub async fn get_bugs(&self, key: &str, ids: &[u64], include_fields: Option<&str>) -> anyhow::Result<serde_json::Value>;
    pub async fn bug_history(&self, key: &str, id: u64, new_since: Option<jiff::Timestamp>) -> anyhow::Result<serde_json::Value>;
    pub async fn bug_comments(&self, key: &str, id: u64, new_since: Option<jiff::Timestamp>) -> anyhow::Result<Vec<serde_json::Value>>;
    pub async fn add_comment(&self, key: &str, id: u64, comment: &str, is_private: bool) -> anyhow::Result<serde_json::Value>;
    pub async fn create_bug(&self, key: &str, payload: serde_json::Value) -> anyhow::Result<serde_json::Value>;
    pub async fn add_attachment(&self, key: &str, id: u64, payload: serde_json::Value) -> anyhow::Result<serde_json::Value>;
    pub async fn quicksearch(&self, key: &str, query: &str, status: &str, include_fields: &str, limit: u32, offset: u32, changed_since: Option<jiff::Timestamp>) -> anyhow::Result<serde_json::Value>;
    pub async fn update_bug(&self, key: &str, id: u64, payload: serde_json::Value) -> anyhow::Result<serde_json::Value>;
    pub async fn attachments(&self, key: &str, id: u64) -> anyhow::Result<serde_json::Value>;
    pub async fn quicksearch_syntax_html(&self) -> anyhow::Result<String>;
    pub async fn attachment_meta(&self, key: &str, attachment_id: u64) -> anyhow::Result<Option<serde_json::Value>>; // exclude_fields=data
    pub async fn attachment_data(&self, key: &str, attachment_id: u64) -> anyhow::Result<Option<serde_json::Value>>; // includes base64 `data`
    pub async fn enterable_product_ids(&self, key: &str) -> anyhow::Result<Vec<u64>>; // .ids, string or number, both accepted
    pub async fn products(&self, key: &str, ids: &[u64], names: &[&str], include_fields: Option<&[&str]>) -> anyhow::Result<serde_json::Value>;
    pub async fn bug_fields(&self, key: &str, name: Option<&str>) -> anyhow::Result<serde_json::Value>; // name is percent-encoded as one path segment
    pub async fn bug_field_types(&self, key: &str, names: &[&str]) -> anyhow::Result<serde_json::Value>; // names as repeated query keys; empty = error, no request
}

/// A refusal Bugzilla returned over a completed exchange, carried inside anyhow: `err.downcast_ref::<BugzillaError>()`.
pub struct BugzillaError { /* http_status: u16, code: Option<i64>, message: String — all private, no message accessor */ }
impl BugzillaError {
    pub fn http_status(&self) -> u16;
    pub fn code(&self) -> Option<i64>; // the error envelope's integer `code`; None for a non-2xx without one, a non-JSON body, a string or float code
}
// Display: "bugzilla error (HTTP {status}): {message}"; Debug: status and code only, never the message; impl std::error::Error.
```

Endpoint mapping:

| method | request | returns |
|---|---|---|
| version | GET /rest/version | `.version` string |
| whoami | GET /rest/whoami | `.name` string (the account's login); missing/non-string/blank = error |
| valid_login | GET /rest/valid_login?login=\<login\> | boolean: `{"result": bool}` or a bare `bool`; any other shape = error, never read as `false` |
| server_info | sequential GET /rest/version, /rest/extensions, /rest/time, /rest/parameters | `{url, version, extensions, timezone: tz_name, time: web_time, parameters}` |
| get_bugs | GET /rest/bug?id=1,2,3[&include_fields=..] | whole envelope |
| bug_history | GET /rest/bug/{id}/history[?new_since=%Y-%m-%dT%H:%M:%SZ] | `bugs[0].history` array as Value |
| bug_comments | GET /rest/bug/{id}/comment[?new_since=..] | `bugs.{id}.comments` as Vec<Value> |
| add_comment | POST /rest/bug/{id}/comment `{comment, is_private}` | envelope |
| create_bug | POST /rest/bug with caller-built payload | envelope (`{"id": N}`) |
| add_attachment | POST /rest/bug/{id}/attachment with caller-built payload (`ids` names the bug) | envelope (`{"ids": [..]}`) |
| quicksearch | GET /rest/bug?quicksearch={status}+" "+{query}&include_fields=..&limit=..&offset=..&order=relevance[&last_change_time=%Y-%m-%dT%H:%M:%SZ] | envelope |
| update_bug | PUT /rest/bug/{id} with caller-built payload (caller adds `"comment": {"body": ..}` when set) | envelope |
| attachments | GET /rest/bug/{id}/attachment?exclude_fields=data | `envelope.bugs.{id}` array as Value |
| attachment_meta | GET /rest/bug/attachment/{attachment_id}?exclude_fields=data | `envelope.attachments.{id}` object, `None` when absent |
| attachment_data | GET /rest/bug/attachment/{attachment_id} | `envelope.attachments.{id}` object incl. base64 `data`, `None` when absent |
| quicksearch_syntax_html | GET {base_url}/page.cgi?id=quicksearch.html (no auth needed) | HTML string |
| enterable_product_ids | GET /rest/product_enterable | `.ids` as `Vec<u64>`; every element must parse as a numeric string or a JSON number, else error |
| products | GET /rest/product?ids=..&names=..[&include_fields=..] (any of the three may be empty/absent) | whole envelope (`{"products":[..]}`), raw — no local projection at this layer |
| bug_fields | GET /rest/field/bug, or /rest/field/bug/{name} with `name` percent-encoded as one path segment (`Url::path_segments_mut`, never string-interpolated); a `name` that is `.` or `..`, or holds a tab, CR or LF, is an error and sends nothing, because `path_segments_mut` drops or resolves a dot segment and strips those three characters rather than encoding them — `.` and `..` would address the whole catalog, `\t..` `/rest/field/`, `prod\tuct` the `product` field; an empty `name` is refused with them, though it only appends a trailing slash that matches neither Bugzilla 5.0 REST route (`^/field/bug$`, `^/field/bug/([^/]+)$`); a name of all ASCII digits is refused with them too, because that route table hands `^/field/bug/([^/]+)$` to `fields` as `ids` when the segment is all digits, so `12` would return field id 12 under an unasked name (issue #341) | whole envelope (`{"fields":[..]}`) |
| bug_field_types | GET /rest/field/bug?names=\<a\>&names=\<b\>&include_fields=name,type — one `names` key per field, percent-encoded by reqwest, which Bugzilla reads as a list; an empty `names` is refused before any request, since it would address the whole catalog (and on a large instance take longer than the client's timeout, see `custom_fields`); a name Bugzilla does not know fails the WHOLE request (HTTP 404, code 51) | whole envelope (`{"fields":[{"name","type"},..]}`), `type` the integer code |

Auth per request: `use_auth_header` ? header `Authorization: Bearer {key}` :
query param `api_key={key}`. Always `Accept: application/json`.

The two placements are not interchangeable dialects of one form: stock
Bugzilla honours the query parameter (under both the `api_key` and
`Bugzilla_api_key` names). BMO still accepts it, but documents it as
deprecated — a stopgap for old callers; the forms it supports are its
own `X-Bugzilla-API-Key` header and OAuth2 bearer tokens, so an API
key carried as a Bearer token lands anonymous there too. Red Hat
Bugzilla requires the Bearer header. Stock Bugzilla 5.0/5.2 has no
header form at all; BMO's own header form (`X-Bugzilla-API-Key`) is
not sent. Whichever form the path between the server and Bugzilla
strips — a proxy dropping headers, a gateway rewriting query strings —
every request lands anonymous, and Bugzilla's only signal is
`login_required` (envelope code 410, answered as HTTP 401): reads
silently narrow to the anonymous view and writes refuse. The client
cannot detect the strip, so the diagnosis lives where an operator
first meets a failure: the identity preflight names the anonymous
landing and the placement whenever a probe meets code 410, and the
`valid_login`-false bail names it as a possibility (see "Identity
preflight").

Errors: a non-2xx status, a body `{"error": true}` under any status, or a
2xx body that is not JSON => a `BugzillaError` inside anyhow. Its Display is
`bugzilla error (HTTP {status}): {message}` — the text the untyped error
carried before it was typed, so every pin on it stands; its `code()` is the
envelope's integer `code`, read only inside an `"error": true` body (a
proxy's non-2xx JSON, a string code and a float code give `None`); its Debug
omits the message, which echoes client input and can name hidden bugs — log
it through `QuotedError`, never put it in a tool result. A transport or
body-read failure is a reqwest error sanitized with `.without_url()` (I12)
and is never a `BugzillaError`, so a downcast separates "Bugzilla refused"
from "Bugzilla never answered".

**TLS stack and outbound network behavior.** `reqwest = { version = "0.13",
default-features = false, features = ["json", "query", "rustls",
"system-proxy"] }`. The `rustls` feature (renamed from 0.12's `rustls-tls`)
pulls `rustls-platform-verifier`, so trust anchors come from the **OS trust
store** rather than the bundled Mozilla `webpki-roots` set — deliberate for a
Bugzilla instance behind a corporate or internal CA, and an accepted,
operator-visible change from the previous release. The crypto provider is
`aws-lc-rs`, reqwest 0.13's default (0.12 used `ring`); `aws-lc-sys` needs a C
toolchain at build time, which the release workflow's `ubuntu-latest` and
`macos-latest` runners provide and which the `Dockerfile`'s alpine build stage
adds as `cmake` + `make` on top of the base image's own gcc. `system-proxy`
gates only the macOS and Windows OS proxy-settings lookups (`hyper-util`'s
`client-proxy-system`, `matcher.rs:242-246`); `HTTPS_PROXY` / `HTTP_PROXY` /
`NO_PROXY` are honored with or without it on every platform — reqwest sets
`auto_sys_proxy: true` unconditionally and `from_system()` always starts from
`from_env()`. It stays: on the Linux targets it pulls no crate and changes
nothing, and on `aarch64-apple-darwin` it costs `system-configuration` and
its `-sys` crate to give a macOS deployment its OS proxy settings on top of
the env vars. `query` is likewise required, not cosmetic:
`apply_auth`'s `?api_key=` mode and `quicksearch_syntax_html` both call
`.query(...)`, a compile error without the feature in 0.13.

The operator cost of that switch (issue #65): a deployment with no OS trust
store fails every HTTPS request at first contact with Bugzilla, where the
previous release succeeded from bundled `webpki-roots`, and the symptom is a
TLS handshake error that does not name the missing CA bundle — nothing in
the error points at `ca-certificates`. The fix is the operator's to make:
install `ca-certificates` in the image, or mount the host's bundle into it;
containerizing a tarball is a choice made downstream of this repo, without
the person making it necessarily knowing the trust-store dependency exists.
The rejected alternative is keeping the bundled Mozilla roots: rejected
because a distro-packaged tool has to follow the system CA bundle — an admin
adding or revoking a root must take effect without a bugwarden rebuild — and
because bundled roots cannot see the internal CA that the target Bugzilla
deployments sit behind. Re-evaluate only if this project ever ships its own
container image, where the bundle would be under our control instead of the
operator's. That trigger fired: **RE-EVALUATED 2026-08-18, when this
repository started shipping its own container image.** The answer is
unchanged. The `gcr.io/distroless/static-debian13` base carries the
`ca-certificates` bundle, so the image works unconfigured, and an operator
behind an internal CA can still mount over the bundle's path — roots baked
into the binary would take that away and make the image the one deployment
shape that cannot follow its own trust store.

**Caller identity on the wire (issue #55).** Every request carries a
`User-Agent`, set once on the shared `reqwest::Client` so it reaches the
authenticated REST calls and the unauthenticated `page.cgi` fetch alike.
The value is a *parameter*, deliberately: this crate is a library, and a
value built here from its own `CARGO_PKG_*` would name `bugwarden-core` in
the access log of every binary that embeds it — the shape of #53 one layer
down, and just as plausible-looking. The binary supplies
`server::USER_AGENT`, `{name}/{version} (+{repository})` from its own
manifest, and builds its client through `server::bugzilla_client(&cli)` so
the wiring is reachable from a test rather than checkable only by eye.
Consequences that are decisions, not accidents:

- A blank `user_agent` is a construction error, so an embedder cannot get
  an anonymous client back — the state this parameter exists to end —
  from a value that silently resolved to nothing. This binary cannot
  reach it: `USER_AGENT` is a `concat!` of literals and non-empty `env!`s.
- The value is public — it is sent to every configured Bugzilla and lands
  in its access log — so it carries name, version and the project's
  repository and nothing else: no key material, no policy path, no host.
  That is the discipline of **I12** applied to a surface I12 does not
  itself name; the invariant governs logs, error messages and tool
  results, and is not silently widened here.
- **Disclosing the version is accepted, and unlike #53's it is a choice.**
  `serverInfo` had to carry one — it is a required field of
  `InitializeResult` — but a `User-Agent` is optional and nothing was
  disclosed before, so this is a deliberate addition, not a replacement.
  It is accepted because the party learning it is not a passer-by: it is
  the Bugzilla this deployment authenticates to with an API key and sends
  every query. Naming a version tells that operator whether a reported
  misbehaviour is fixed in what is deployed and which builds to allowlist
  — the whole point of #55 — and tells them nothing they could not learn
  by asking the account holder. The exposure is that an operator, or
  anyone reading their access log, can match a fleet against a future
  advisory for this guard; that is the same trade #53 accepted against a
  wider audience.
- It is not operator-configurable. A per-deployment or per-caller identity
  is #32's job (bearer tokens per caller), and a free-text field an
  operator fills in is exactly where deployment detail, or a key, would
  end up.
- With a server-held key (#27) and no per-caller identity yet, one Bugzilla
  account carries a whole fleet's traffic: this header is all that
  distinguishes that traffic from a person with a browser (the value is a
  compile-time constant, identical in every deployment, so it attributes
  the program and never the caller). Hence the binary's wire identity and
  the name it gives in the MCP handshake are asserted to be one build.

## Identity resolution (the `created_by_me` matcher)

`created_by_me` is the one identity-relative matcher criterion: it describes
the bug–caller relationship (did the requesting account author this bug?)
where every other criterion describes bug content. Decisions, all deliberate:

- **Source.** `global.identity_source` (default `"whoami"`) picks how
  `Guard::resolve_caller` gets the caller's login:
  - `"whoami"` — `GET /rest/whoami` (the `name` field; a missing,
    non-string, or blank — empty or all-whitespace — value is a FAILED
    resolution, never an empty login: a blank identity must not compare
    equal to a blank `creator` and grant on no evidence), authenticated
    and error-sanitized exactly like every other client call (I12). "The
    requesting account" is whatever key custody says authenticates:
    per-request http custody gives each caller their own identity, while
    `Server` custody (stdio, or http server-held mode — see "Key custody")
    resolves EVERY caller to the one account that owns the server's key;
    under server-held http custody the collapse is warned about at
    startup.
  - `"declared"` — `global.identity_login` directly, with ZERO HTTP
    requests per call. It is verified once at startup, not per call
    (`BugWarden::preflight`, "Identity preflight" below), against
    `GET /rest/valid_login?login=<login>` — an endpoint Bugzilla Core v1
    DOES define — so it works on a stock deployment `whoami` cannot reach.
    A declared login names the account owning the *server's* key, so it is
    meaningful only under `Server` custody; `BugWarden::new` refuses to
    construct a `declared` + per-request-custody server at all (a hard
    startup error, not a warning — unlike `whoami`, which stays
    per-caller-correct under per-request custody).

  Either source's result is compared case-insensitively (`to_lowercase`,
  the same normalization the glob matcher applies) against the bug's
  `creator` field, which joined `CLASSIFY_FIELDS` for this purpose. A
  non-string `creator` leaves the relationship unknown.
  `Policy::validate` rejects `identity_source = "declared"` without a
  non-blank `identity_login`, and rejects `identity_login` set under
  `identity_source = "whoami"` (a silently-ignored key is exactly the class
  of typo `deny_unknown_fields` exists to catch elsewhere) — both hard
  startup errors. `valid_login` compares logins the way Bugzilla's own
  `Bugzilla->login` does: Perl `eq`, case-sensitively — a declared login
  differing only in case fails closed at startup, not at some later
  `created_by_me` evaluation.
- **Laziness.** `Policy::needs_identity()` = some rule whose `operations`
  cover `Operation::Access` carries a `created_by_me` criterion. When it is
  false, `Guard::resolve_caller` returns `None` without any HTTP request,
  under EITHER source — a policy that never consults identity costs ZERO
  lookups, so pre-identity deployments keep their exact upstream request
  pattern. A create-scoped-only identity rule does not trigger lookups
  either: the create gate forces the answer (below). `create_bug` resolves
  the caller once, and only when its `custom_fields` name Bug ID targets —
  existing bugs, which an access-scoped identity rule may show the caller
  as their own reports — never for the gate.
- **At most once per MCP tool call.** Each tool resolves the caller at most
  once, near its entry, and threads the result to EVERY classification in
  that call — `Guard::assess`, `quicksearch_window`, `disclosable`,
  `filter_bug_list`, including the synchronous re-check inside
  `assemble_bug_info`. The threading is load-bearing: if that re-check ran
  with `caller = None` under an identity policy, a bug the assessment
  granted on the caller's authorship would be dropped by the re-check.
  Nothing is cached across tool calls (uniform for stdio and http; a
  per-session cache is a possible future optimization, deliberately not
  done now). The whoami count is a function of the policy alone — never of
  verdicts or upstream answers — so it opens no timing oracle.
- **Failure => Unknown => I4, no special case.** A whoami failure maps the
  caller to `None`; a `created_by_me` criterion evaluated without a caller
  (or without a readable creator) yields `MatchOutcome::Unknown`, and the
  existing I4 machinery resolves it: a consulted rule that cannot be
  decided denies the bug, whatever its action. Consequence, INTENDED: if
  the policy consults identity and whoami fails, every classification
  consulting the rule denies — a policy that leads with an identity rule
  blacks out on whoami failure. This is the only uniformly fail-closed
  reading. The alternative — resolving identity-unknown as "criterion
  fails" — would let a `created_by_me = true` DENY rule be dodged by
  making whoami fail (fail open), exactly the asymmetry I4 exists to
  forbid. `identity_source = "declared"` has no equivalent per-call failure
  mode: the login was already verified at startup, so `resolve_caller`
  always returns `Some` there — the only way to blackout under `declared`
  is to never start (see "Identity preflight").
- **Create gate: forced true, no lookup.** `may_create` forces the
  prospective bug's `created_by_me` to `Some(true)` unconditionally: the
  creator of a bug being filed is definitionally the caller — Bugzilla
  assigns `creator` server-side from the authenticating account, and
  bugwarden's typed `create_bug` parameters cannot claim it. No whoami is
  ever performed for the create gate. So a create-covering rule with
  `created_by_me = true` matches every create request that reaches it, and
  one with `created_by_me = false` can never match a create. The one
  whoami `create_bug` can make is for its Bug ID custom field TARGETS
  (existing bugs, assessed at Summary under the access rules), and only
  when there are any — a create naming none costs no identity lookup.
- **Cannot widen exposure beyond the credential.** Bugzilla still enforces
  its own access control on every fetch, so an authorship rule only
  surfaces bugs the API key's account could already read — it narrows the
  guard-credential gap, never escapes it.
- **Deliberately not implemented.** `assigned_to_me` and `cc_me` are the
  natural extensions of this mechanism; they are intentionally absent, not
  forgotten.
- **Portability.** `GET /rest/whoami` is not in the current Bugzilla Core v1
  REST reference (`login`, `logout`, `valid_login`, `user`, `version`,
  `extensions`, `timezone`, `time`, `last_audit_time`, `parameters`) — it is
  a fork/BMO extension. On a stock deployment every lookup fails, every
  `created_by_me` criterion is `Unknown`, and I4 denies everything a
  `created_by_me` rule is consulted for: a blackout, not a narrower grant.
  `identity_source = "declared"` is the portable answer: it never calls
  `whoami` at all, verifying the operator's declared login once at startup
  against `valid_login` instead — an endpoint the same reference DOES
  document. The source × custody matrix:

  | `identity_source` | stdio / http server-held key | http per-request key |
  |---|---|---|
  | `whoami` (default) | verified at startup (`BugWarden::preflight`); one `GET /rest/whoami` per tool call | unverifiable at startup (warns instead); one `GET /rest/whoami` per tool call |
  | `declared` | verified once at startup via `GET /rest/valid_login`; **zero** identity requests per tool call | **startup error** (`BugWarden::new`) — no server-held key for the declared login to describe |

  Because of the `whoami` row's stock-deployment gap, `examples/policy.toml`
  ships its `created_by_me` rule ("my-own-reports") commented out —
  documented as an opt-in the operator enables only after either
  confirming their Bugzilla answers `whoami`, or declaring and verifying a
  login instead — rather than active by default. `BugWarden::preflight`
  (see "MCP tool surface") turns an unconfirmed `whoami` deployment into a
  loud startup failure instead of a silent per-call blackout, and verifies
  a declared login the same way.

## MCP tool surface (crates/bugwarden/src/server.rs)

Result convention: success => `CallToolResult::success` with ONE text block of
compact JSON (whitespace is not MCP API; pretty-printing costs the model
~15-25% of every payload for nothing). The sole exception is `download_attachment`, which
returns a JSON summary text block PLUS one payload block — an image block, a blob-resource block, or, when the caller windowed a text-ish payload, a second plain TEXT block. Guard refusals and input-validation failures =>
`CallToolResult::error` with a text block (NOT a protocol error). Protocol
issues (missing API key header in per-request custody) =>
`McpError::invalid_request`.

### Key custody

Who authenticates to Bugzilla is resolved exactly ONCE, at startup
(`Cli::resolve_key_custody` => `KeyCustody`, stored on the server; called
inside `BugWarden::new` so EVERY construction path fails at startup, never
at first request). The whole table:

| transport | `--api-key` | `--api-key-file` | custody |
|---|---|---|---|
| any | set | set | startup error — mutually exclusive, names both flags |
| stdio | set | — | `Server(key)` |
| stdio | — | set | `Server(key from file)` |
| stdio | — | — | startup error |
| http | — | set | `Server(key from file)` — server-held mode |
| http | set | — | `tracing::warn` + ignored => `PerRequest` |
| http | — | — | `PerRequest` |

An empty `--api-key` counts as absent; so does an empty `--api-key-file`
path (`BUGZILLA_API_KEY_FILE=` is the set-but-empty "unset" idiom of systemd
units and container specs). Decisions, all deliberate:

- **`Server` custody** (stdio, or http server-held mode): the running
  server owns the one key `String`; every request is served with it and the
  per-request key header is NEVER consulted — a request that carries one is
  SERVED (with the server's key), not rejected, and the header value is
  never read. The key file is read once at startup; rotation requires a
  restart (no per-request re-read, no SIGHUP reload).
- **Identity collapses under server-held http custody.** Every client
  authenticates — and therefore resolves identity — as the service account
  that owns the key, so `created_by_me` describes that ONE account's bug
  reports for all clients, never an individual caller's (see "Identity
  resolution"). A policy written for per-request custody changes meaning
  when redeployed with `--api-key-file`, so `BugWarden::new` emits a
  `tracing::warn` when server-held http custody meets a policy that
  consults identity (`Policy::needs_identity`).
- **`PerRequest` custody** (http without a key file): each request must
  carry the key header; a missing key is `McpError::invalid_request`.
- **A declared login is a hard error under `PerRequest` custody.**
  `identity_source = "declared"` names the account owning the SERVER's
  key (A5); `PerRequest` custody holds no server-side key at all, so
  `BugWarden::new` refuses to construct — `anyhow::bail!`, not a warning —
  when a `needs_identity()` policy pairs `declared` with `PerRequest`. This
  is stricter than the `whoami` row above precisely because `whoami` stays
  per-caller-correct under `PerRequest` (it just cannot be verified at
  startup); a declared login under `PerRequest` describes nobody.
- **No fallback between custodies, in either direction.** Server-held mode
  exists so fleet clients can hold NOTHING — a client holding the real key
  could bypass the guard by talking to Bugzilla directly — so falling back
  to a client-supplied header would defeat the mode's point. And http with
  `--api-key` alone stays per-request (warn + ignore, never a silent
  upgrade): `BUGZILLA_API_KEY` is a generic env name other Bugzilla tooling
  sets, and flipping it to server-held would change deployed custody
  semantics.
- **Key file handling**: `read_to_string` then `trim`; empty after trim or
  unreadable => startup error naming the PATH only, never file contents
  (I12). On unix, a file accessible by group or others draws a
  `tracing::warn` recommending 0600 (the read-bit analogue of the policy
  file's write-bit warning). The startup log line states mode and source
  only — never key material (I12).

### HTTP bearer authentication (crates/bugwarden/src/http_auth.rs)

Key custody above answers "who authenticates to Bugzilla". This answers the
other half — who authenticates to bugwarden — for the http transport only.
Partial delivery of issue #32, deliberately scoped: it authenticates a
DEPLOYMENT, not a caller, so `ClientInfo.principal` and
`ClientInfo.work_context` both stay `None` and #32 stays open until a verified
caller identity fills them.

Over stdio the client launched the process and is its only principal. Over http
the port was the whole access control, and under server-held key custody that
means anyone reaching the port is served with the deployment's Bugzilla
credential. So http is **deny-by-default**: two tokens, read from the
environment only.

The *contract* — the two variable names, the 32-character printable-ASCII
floor, the five startup refusals, the `Authorization: Bearer` wire shape and
the read/write scope split — is deliberately the one `ruoqa-mcp` serves, so a
fleet configures both from one set of variables (#32). That is an agreement
about the interface; the implementation is this repository's own.

| variable | scope | reaches |
|---|---|---|
| `BUGWARDEN_HTTP_TOKEN` | write | every tool the policy serves |
| `BUGWARDEN_HTTP_READ_TOKEN` | read | the non-`WRITE_TOOLS` tools only |

`main` calls `http_auth::resolve_for`, which delegates to `HttpAuth::resolve`
for the http transport and returns `None` for stdio. That call comes BEFORE
the policy load, the Bugzilla client, the identity preflight and the audit
sink — so a misconfiguration binds no port, opens no socket and neither
creates nor rotates an audit file, the same ordering rationale key custody
already has. It refuses to start on five conditions:

- http with neither token set and no `--insecure-no-auth` — including the bare
  `bugwarden --bugzilla-server …` that worked before this landed, since http is
  the DEFAULT transport. Breaking, and chosen: the alternative is a port that
  keeps serving a Bugzilla credential to anyone who can reach it;
- `--insecure-no-auth` together with either token (contradictory intent);
- a token shorter than 32 characters;
- a token containing anything but printable non-space ASCII (it has to survive
  an HTTP header, and whitespace hides transcription errors);
- the read token equal to the write token, which would make the scopes
  meaningless.

Decisions, all deliberate:

- **Environment only, no flag.** argv is world-readable through `ps`, so no CLI
  option carries token material. The value never enters `Cli` at all, so I12's
  "never in a log or error" is structural here rather than a redacting `Debug`
  impl: there is nothing to redact. `HttpEnv` and `HttpAuth` have no `Debug`
  impl for the same reason `KeyCustody` has none. An empty value counts as
  unset, matching `--api-key` / `--api-key-file`.
- **`--insecure-no-auth` has no environment variable**, and is the only flag
  that has none — every other one gained a fallback with #31/#32, and a unit
  test holds them to it with this single named exception. It is also the only
  flag that LOOSENS: I9 says CLI and env may only tighten, and an ambient
  `BUGWARDEN_*` able to switch authentication off is precisely the loosening
  default I9 exists to forbid. On the command line it stays a per-run decision
  someone typed. It warns at startup.
- **The gate is an axum layer wrapping the WHOLE router**, not the `/mcp`
  route, and it runs before rmcp sees the request. So an unauthenticated
  caller reaches no MCP handling at all, and an unrouted path is refused
  identically instead of answering `404` — the refusal discloses no path
  knowledge, no tool, no policy and no bug (I2). One response for every
  failure: empty `401` with `WWW-Authenticate: Bearer`, byte-identical whether
  the header was missing, wrong-schemed, or carried a wrong token.
- **Constant-time comparison** (`subtle::ConstantTimeEq`), and BOTH tokens are
  always compared: returning early on a write-token match would leak by timing
  which credential a guess matched.
- **The read scope is the complement of `WRITE_TOOLS`** — the same constant
  read-only mode removes from the router (I13) — so the per-caller split cannot
  drift from the per-deployment one. A unit test additionally pins
  `WRITE_TOOLS` against every tool's own `read_only_hint` annotation, so a tool
  added to one and forgotten in the other fails to build a passing test run.
- **A read-scope caller is served a FILTERED listing, not a listing plus
  errors** — I13's shape applied to the credential instead of the deployment.
  Calling a hidden write tool anyway is answered with `ToolRouter`'s own
  unknown-tool error, byte for byte, so a write tool is indistinguishable from
  a tool that does not exist: nothing tells a read credential whether the
  deployment even serves writes. No Bugzilla request is made, because the
  refusal is decided before dispatch.
- **Fail closed on a missing scope.** With enforcement on, a request carrying
  no scope reaches nothing — an empty listing and the same unknown-tool
  refusal for every name. Unreachable through `main` (the layer wraps the
  router), so it is defense in depth against a future rewiring, and it logs
  once per process rather than per request.
- **Refusals are logged, not audited.** Rejection happens in the layer, before
  `call_tool`, which is where audit records are written — so #32's "refusals
  must be recorded" cannot be met by the audit stream without a new event kind.
  #34 has since decided that: schema v2's growth rule allows a new record kind
  WITHIN a version — same compatibility profile as an optional field, and a
  consumer filtering `event == "tool_call"` is untouched — so adding one would
  not force a v3, and the choice is a design one rather than a schema one. What lands instead is a
  counter logged on the first refusal and then at every power of two: bounded,
  so an unauthenticated client cannot drive log volume, and carrying no token,
  header, path or peer, so it is no oracle. A read-scope caller's refused write
  call IS audited, as one ordinary `tool_call` record with no guard verdict and
  no upstream leg — the same shape an unknown tool name produces.
- **Pre-dispatch rmcp refusals are logged, not audited.** Independent of
  the bearer gate: a request whose `_meta` protocol revision is outside
  the served five (`"9999-01-01"` → `-32022`) or that names a served
  revision without `clientCapabilities` (`-32602`) dies in rmcp's blanket
  `Service` impl, before `call_tool` — the only place records are written.
  Both transports funnel the handler `Err` through
  `tracing::warn!(%id, ?error, "response error")`, so the distinction
  lives in the log, not the stream. There is no hook that works on both:
  a hand-written `Service` wrapper covers stdio, but
  `StreamableHttpService::new` requires `S: ServerHandler` and re-acquires
  the blanket impl — wrapping stdio alone would make coverage differ by
  transport. If a future rmcp stops refusing first, the two arms split:
  `"9999-01-01"` (`-32022`) fails `lifecycle_of`'s `contains` into
  `OutOfContract` and becomes a recorded refusal — that arm cannot
  silently become served. Missing `clientCapabilities` at served
  `2026-07-28` (`-32602`) is `PerRequest` and would run the tool; the
  pin still fails, because a `tool_call` appears.
- **Scope enforcement is a transport property, not a policy one.**
  `BugWarden::with_scope_enforcement` is switched on by `main` for an
  authenticated http listener only: stdio issues no per-request credential and
  `--insecure-no-auth` issues none by definition. It never widens what the
  guard policy allows — a write token reaches exactly the router the policy
  already pruned (I1, I9).
- **`server/discover` closes with everything else.** #32 listed it open —
  whether a mandatory *unauthenticated* pre-request surface should survive the
  arrival of auth. It does not: the gate wraps the whole router, so
  `server/discover` needs a token like any other request. Decided rather than
  inherited: opening a pre-request identity surface to strangers would hand
  out the deployed version for nothing, and the callers that need it are
  exactly the ones a deployment authenticates anyway. Unchanged by #34 stage
  2 adopting `2026-07-28`, the revision that makes the surface mandatory —
  a handshake-free caller presents its bearer token like any other.
  Reopening it is a one-line route exemption if one is ever needed.
- **What this deliberately does NOT do.** No caller identity: `principal` stays
  `None`, and a deployment credential must never fill it (#32). No per-caller
  policy: one operator policy per process (I1) is unchanged, and a token
  narrows the tool surface without touching a single guard decision. No RRID or
  work-context binding. No token rotation without a restart, and no revocation
  list. The wire shape — `Authorization: Bearer <token>` — is the one #32's end
  state uses, so what changes when per-caller tokens arrive is the validator,
  not the request shape, the refusal path or the audit fields.

### Custom field types (`FieldTypeCache`)

A Bug ID custom field is a bug link, and which `cf_` names are of that
type is instance schema the server learns BY NAME, lazily, and keeps for
the life of the process (`bugwarden_core::custom_fields`, which records
why the whole field list is never fetched). No request at startup:
`BugWarden::new` stays synchronous and request-free, and `preflight`
never looks a field up, so every construction site and the zero-request
preflight row below are unchanged. Three triggers. A GRANTED `bug_history`
whose history records a change to at least one `cf_` field: after the
history fetch and before the link-disclosure classify, the distinct `cf_`
names in `history[].changes[].field_name` are looked up CACHE-FIRST — one
batched GET per 50 uncached names, with the caller's key — and a history
naming no `cf_` field makes no lookup at all. `update_bug_fields` and
`create_bug` with a non-empty `custom_fields`: every key is looked up
AFRESH (`kinds_fresh`, which refreshes the cache but never answers from
it) in ONE GET — a write names at most 50 custom fields, the key-count
cap refusing more at zero requests (I7) — after the request-only
refusals (the I7 gate, the two caps) and the key, and before any
classification — a write must judge a field as it is now, not as some
earlier read saw it. A lookup that
fails (a timeout, a 5xx, or the 404/code-51 a batch holding one unknown
name draws — a bogus `cf_` name in a write is exactly that) leaves every
name of that batch Unknown — a possible bug link, read leniently in
history and judged on a write — and caches nothing, so the next call asks
again; each failed batch is one text-free `warn!` line (HTTP status,
Bugzilla code, batch size), its message at `debug!` through `QuotedError`,
since a 404/51 echoes a client-chosen name. The
lookup runs on the calling task through `BugzillaClient::send`, so it is
counted in the triggering call's `upstream.requests` like every other
request the call made (see "Upstream accounting"). The field list is instance-level,
so one caller's answer is valid for every caller — a field's kind cannot
differ per user, and the only per-user difference a non-stock deployment
could introduce is a field's absence, which maps to Unknown and fails
closed. It is read regardless of `global.allow_discovery` and never
served: a field's kind is schema, not bug data — though a write's fixed
refusal, issued after the named bug's own check, lets a caller holding
`fields` on it infer per name that a cf field is link-typed or does not
exist — schema stock Bugzilla's Bug.fields answers to any account,
discovery on or off here. The residual the cache
leaves — the first history naming a field costs one lookup, so a stopwatch
may learn once per field per process, while lookups succeed, that a `cf_`
change existed; a failing lookup is retried, and warn-logged, on every
such call — is recorded under I14's known limits.

### Identity preflight (`BugWarden::preflight`)

`Guard::resolve_caller` maps every `whoami` failure to `None`, and I4 then
denies every classification a `created_by_me` rule reaches (see "Identity
resolution") — correct, but silent: the server starts, looks healthy, and
blacks out every access classification those rules cover while the cause
sits at `tracing::warn!` on the first tool call. `preflight()` probes the
same endpoint once, BEFORE the server serves a tool call, so a deployment
that cannot answer it fails to start with a named reason instead.

Deliberately a separate `async fn`, not folded into the sync
`BugWarden::new`: `new` is the construction path every integration test in
`tools_wiremock.rs`/`http_transport_wiremock.rs` drives, and moving the
probe there would give each of those tests an unaccounted-for `whoami`
call. `main.rs` calls `server.preflight().await?` right after `new`, BEFORE
the audit sink is opened — the same ordering rationale as key custody
resolution: a failed preflight must not create or rotate an audit file.

Behaviour, by `Policy::needs_identity()`, `global.identity_source` and key
custody:

| `needs_identity()` | `identity_source` | custody | preflight does |
|---|---|---|---|
| false | any | any | `Ok(())`, ZERO upstream requests — the laziness contract now covers startup too |
| true | `whoami` | `Server(key)` | one `GET /rest/whoami`; success logs the resolved login at `info!` and returns `Ok(())`; failure `anyhow::bail!`s naming the endpoint, that stock Bugzilla Core v1 does not define it, and that starting anyway would deny every access classification the policy's identity rules reach (I4) |
| true | `whoami` | `PerRequest` | `tracing::warn!` the same compatibility statement and return `Ok(())` — there is no server-held key to probe with (A5); each caller still resolves identity correctly per call, an unreachable endpoint here only surfaces as a denial once a tool is called |
| true | `declared` | `Server(key)` | one `GET /rest/valid_login?login=<identity_login>`; `true` logs the verified login at `info!` and returns `Ok(())` — `resolve_caller` never looks it up again per call; `false` `anyhow::bail!`s naming the login the key does NOT authenticate as (distinct wording from a transport failure — a wrong login is not a broken key); a transport/parse error `anyhow::bail!`s naming the endpoint |
| true | `declared` | `PerRequest` | unreachable: `BugWarden::new` already refuses to construct this combination (A5) — the match arm still exists and fails closed rather than trusting that invariant silently |

The failure path attaches the sanitized client error (I12: `whoami` /
`valid_login` already strip the URL) as the `anyhow` error's source/context
— no key material reaches the bailed-out message either.

A probe refusal carrying envelope code 410 (`login_required`) is worded
separately in both server-custody arms: the request reached Bugzilla
anonymously, so the bail names the API key placement — the `api_key`
query parameter by default, an `Authorization: Bearer` header under
`--use-auth-header` — and the transit that can strip the chosen form,
instead of the endpoint-existence (`whoami`) or wrong-login
(`declared`) explanations a 410 is neither of. The `declared` arm's
`false` bail names the same possibility: an anonymous `valid_login`
answers `false`, so a placement the path strips reads exactly like a
wrong account.

Tool descriptions: concise and action-oriented; state the defaults and
constraints the model must know.

| tool | params (schemars struct) | guard capability | notes |
|---|---|---|---|
| bug_info | bug_ids: Vec<u64>, include_fields?: String (comma-separated; `id` is always included), detail?: bool — mutually exclusive | per-id: Read => full, else Summary => redacted, else restricted entry | envelope `{"bugs":[..], "restricted":[{"id":N,"note":denial(N)}]}`; full fetch only for Read-granted ids. Every fetched body is RE-CLASSIFIED before it is served (assemble_bug_info): the verdict came from the classification fetch and the body from a later request, so a bug embargoed in between must not be served on the stale verdict (TOCTOU; same reason download_attachment re-checks). Costs no request — the body is a superset of CLASSIFY_FIELDS — and a body that now earns only summary is served as the summary view, one that earns nothing becomes the uniform restricted entry. A failed body fetch is logged server-side ONLY and leaves those ids restricted: Bugzilla's message names the bug and says whether it exists, so forwarding it would undo I2. The optional projection (`include_fields` via project_fields, `_redacted`-preserving; or    `detail=false` dropping every `*_detail` key, which duplicate the plain account fields with real_name/id/email expanded — measured 44-48% of a full bug's serialized size — and `comment_count` dropped on every path, projected or full (I5)) is the LAST step before serving, applied to the re-checked bodies after the verdict (I4/I8) and before link scrubbing: a field not served is never assessed, and the `restricted` entries are never projected (I2) |
| bug_history | id, new_since?: jiff::Timestamp, head?: u32, tail?: u32 | history | a history recording a change to a `cf_` field first learns those fields' kinds (`FieldTypeCache::kinds`, cache-first, with no request when the history names no `cf_` field — see "Custom field types") so a Bug ID custom field change is scrubbed like a `depends_on` one and a free-text field's digits are left alone (I14; a failed lookup reads the field leniently, which only narrows what is served); head/tail window the SCRUBBED history (first/last N entries; head + tail >= the entry count keeps everything): with either set the response is an envelope `{"history": [...], "truncation": {"omitted_entries": N, "shown_entries": M}}` instead of the bare array; a window that actually omits entries is audited as a `history_window` redaction, which PRESERVES the granting rule (the client asked for less; no rule decided it — see "The `guard.rule` encoding"). The window runs on the post-scrub (I14) list — `omitted_entries` counts only entries the client may see, so a scrub-dropped entry cannot leak by arithmetic (I3). `head: 0` / `tail: 0` omit everything; a zero is a window of zero entries, never "no limit" (absent is the only "no limit"). Documented exception: a non-array `history` from upstream is served unchanged and WITHOUT the envelope — a presentation control must not drop an odd shape; `Guard::scrub_history` likewise early-returns on a non-array, so that shape is unscrubbed (pre-existing) |
| bug_comments | id, include_private: bool = false, new_since?, head?: u32, tail?: u32, max_comment_chars?: u32 | comments | filter_comments applied (I5). Optional windowing: with ANY of head/tail/max_comment_chars set the response is an envelope `{"comments":[..], "truncation":{"omitted_comments":N,"shown_comments":M}}`, else the bare array it always was. Windowing runs LAST, on the post-filter (I5), post-duplicate-marker-scrub (I14) list — `omitted_comments` counts only comments the client may see, so private-comment existence cannot leak by arithmetic. head keeps the first N (comment 0 is the report), tail the last N; overlap keeps everything and omits nothing. A comment capped by max_comment_chars carries a sibling `text_truncated: {"shown_chars","total_chars"}` — never an in-text marker, which free-form comment text would absorb. The name is max_comment_chars, not download_attachment's max_chars, on purpose: same unit, different scope — this caps EACH comment, that caps the WHOLE response — so do not converge the two into one name. summarize_bug is deliberately NOT windowed (its prompt needs every comment). Audit: `note_redacted_client_window("comments_window")` when omission or a cap actually fired — that note PRESERVES the granting rule, unlike the I5 suppression noted beside it (see "The `guard.rule` encoding") |
| bugs_quicksearch | query, status: String = "ALL", include_fields: String = "id,product,component,assigned_to,status,resolution,summary,last_change_time", limit: u32 = 50, offset: u32 = 0, changed_since?: jiff::Timestamp, group_by?: String | post-filter | fetch include_fields = requested ∪ CLASSIFY_FIELDS; optional `changed_since` narrows upstream rows to bugs changed since then (Bugzilla `last_change_time`), so an unchanged watch costs exactly one scan request and classifies zero rows while the guard still classifies every returned row with no counts leaving the server (#315);    after filter, project kept bugs to requested fields (keep `_redacted` marker; `comment_count` always dropped, I5); envelope `{"bugs":[..]}` — or `{"groups":[..]}` under `group_by`, see below — only (I3), except an advisory `note` when the query is nothing but bug ids (comma/whitespace-separated, optional `#` per id) steering exact id sets to bug_info — the note is a pure function of the CLIENT'S REQUEST (the query and status strings), never of results, verdicts, or anything upstream said (no new oracle), and the `bugs` array is byte-identical with or without it (the query is still searched, never rerouted); its wording tracks the request: a non-empty status is prefixed to the query so upstream content-matches the whole expression, while an empty status sends the query bare and Bugzilla routes a bare all-number query to an exact id lookup (bug_id + anyexact) — on that path the note drops the content-matching claim — and a query naming more distinct ids than MAX_ASSESS_IDS steers to batched bug_info calls (the cap is already public in the too_many_ids refusal text) instead of straight into that refusal | **limit/offset address the bugs the client may SEE, not upstream rows** (Guard::quicksearch_window): filtering an already-paginated page left a hole exactly where a hidden bug sat — a short page the next offset contradicted — and since quicksearch matches summary text that hole was a probe for the hidden title, one word at a time. The guard now scans upstream from row 0 in 200-row chunks, classifies each, and fills the window from the survivors; rows are deduped on the server-reported id (relevance order is not stable between calls) and an id-less row is dropped (I4). A short page is NOT read as end-of-results — Bugzilla is free to cap a page below the requested chunk size (an admin-configured `max_search_results`, for instance), and that cap looks identical to a short page at the genuine end of a result set; only an empty page ends the scan early. Bounds, independent of each other: MAX_SEARCH_WINDOW=1000 addressable, 2000 rows scanned, and 10 sequential requests; hitting any of the three truncates, which looks exactly like the end of results. `limit` is honoured up to MAX_SEARCH_WINDOW and silently clamped above; prefer one call with a large `limit` and a lean `include_fields` over an offset walk — the walk re-scans from row zero, so one large call costs the server no more than the last page of the walk and the client one turn instead of N+1; a page short of `limit` is not the end of results. The objects returned are the ones classified. The scan target is quantised to whole chunks so the stopping point does not track the client's `limit`; without that, `limit` could be binary-searched against the clock to recover each block's exact hidden count. Residual, accepted: filling a window of VISIBLE bugs needs more rows when bugs are hidden, so a stopwatch still learns one bit per scanned block ("not entirely visible"). Removing that would mean scanning the worst case on every search, or letting pages go short again. Search failure returns a bare "Search failed"; the upstream text is logged server-side only (it can name a bug and say whether it exists). The scan's accounting — rows examined, verdict-dropped ids — goes to the audit record only (`guard.scan` plus the suppressed-ids machinery, issue #29); the response is byte-identical with or without drops. Optional `group_by` (issue #143): a comma-separated subset of GROUP_BY_FIELDS = product, component, status, resolution, severity, priority, deduped, unknown name refused BEFORE the upstream call (a silently ungrouped typo looks like a broken feature; the text quotes only what the client sent, so it is no oracle) while a spec naming NOTHING (`""`, bare commas) means "no grouping" rather than an error — that is what a client filling in every declared param sends, and the sibling `include_fields` reads an empty segment the same way. The response becomes `{"groups":[{"bugs":[..], <field>:<value>, ..}]}` and each grouped field is reported once per group instead of once per bug. Header key order is NOT caller order and is not promised anywhere client-facing: serde_json is built without `preserve_order`, so its Map is a BTreeMap and a header serializes with keys sorted, `bugs` first — `group_by=status,product` and `product,status` return identical bytes. GROUP_BY_FIELDS is a HAND-PICKED subset of the CLASSIFY_FIELDS ∩ SUMMARY_FIELDS intersection (which is all ten SUMMARY_FIELDS), restricted to low-cardinality enum-ish values; that membership is what makes grouping free of policy consequences — no extra upstream field is pulled, and a summary-redacted row carries all six so it buckets like any other row instead of needing one of its own. Membership is NOT the I14 argument: the same intersection holds `summary`, which routinely reads "regression from bug 12345". What keeps a header clean is ORDERING — a grouped field is FORCED into `requested` the way `id` is, so grouping runs on the served, link-scrubbed projection, a value can only reach a header by the same path that would have put it on the bug, and grouping never surfaces a field the projection dropped. Group order and within-group order are first appearance in the served window, so grouping cannot reorder by verdict, and a group exists only where a served bug put it: no empty buckets, no header naming a hidden bug's product (I3). It runs LAST, after the audit block has read the flat projection, so a call's record is identical whether or not the client asked for groups; `group_by` is in PARAM_ALLOWLIST (a vocabulary field, not free text) so the record carries it verbatim. The envelope key is `groups`, deliberately the same word as Bugzilla's per-bug `groups` security-group list which a client may project into the bugs nested inside it — parallel to `bugs` at the same level, and depth disambiguates; do not rename one to "fix" the collision without also moving the other. Predicate gate (#337): after group_by validation and before any request the query and the status prefix are tokenized quote-aware (double quotes always, single quotes only at word boundaries, backslash escapes; unbalanced refuses; split on Perl whitespace including vertical tab and form feed): bare terms, quoted phrases, `#`-id lists with `#` optional per comma piece, `P`-shorthands and exact (never prefix) predicates over product, component, status, resolution, severity, priority, summary (`short_desc` spelling included) pass — a field name in parens groups rather than names, so surrounding parens trim before the allowlist — everything else is refused with a fixed per-class text at zero requests — link (`depends_on`/`blocked`/`dupe`/`see_also`/`cf_*`), content (`comment`/`description`/`longdesc`), attachment, visibility (`group`/`flag`/`requestee`/`setter`), `# : @ [ ! ?` shortcuts (one leading `-` negates one comma piece, judged after the strip), mapping aliases of refused targets, unknown names and unbalanced quotes. A pseudo-quoted predicate is not a phrase. Masking allocation rides the transport body cap, so no separate query length cap. A pure request function, so hidden rows cannot move it; assignee-ish fields, keywords and whiteboard stay out because summary rows do not carry them |
| create_bug | product, component, summary, version, description = "", severity?, priority?, op_sys?, platform?, keywords?: Vec<String>, groups?: Vec<String>, custom_fields?: JsonObject | create (write), judged on the prospective bug AS IT WILL BE FILED (Guard::may_create) | there is no bug id to assess, so the request itself is classified BEFORE any upstream call (I8): the rules that hide a product by name refuse filing into it, a field the request omits fails closed (I4), and a client-claimed `groups` list is never trusted — Bugzilla unions the product's mandatory groups in server-side, so may_create forces groups to unknown, which means a group-consulting rule refuses every create request that REACHES it — creation is possible only where an earlier rule covering the create operation grants it (a rule carrying `operations = ["create"]`, placed ahead of the group-consulting rules, is how an operator permits filing without that grant shadowing reads of existing bugs — issue #26), and a policy with no such grant refuses all creation. **Judged is filed.** Bugzilla rewrites a create request before it resolves anything: it trims names (Perl `\s`), turns every run of ASCII control characters in the summary into one space and trims it (`clean_text`), and skips a keyword that is `""` or `"0"` — testing that falsiness on the RAW element, before the trim it applies to the ones it goes on to resolve. Judged raw, `product: " Security Response"` walked past a `products = ["Security*"]` deny rule into the grant behind it and was filed into Security Response all the same. So `may_create` rewrites the payload the same way IN PLACE, classifies the rewrite, and create_bug POSTs that very object — the rewritten names are ones Bugzilla's own trim leaves alone, so the name Bugzilla looks up is the name that was judged; which object that lookup returns, and whether the priority survives, are the two limits below. The NAME trim is deliberately a SUPERSET of Bugzilla's: Unicode White_Space plus U+180E, which Perl counted as `\s` until 5.20 and Rust's `is_whitespace` does not — that arm is load-bearing, not decoration. A superset is safe only because the POST carries the trimmed value and a name resolves to its stored spelling anyway; trimming less is the bug. The SUMMARY is stored as sent, so it is trimmed with White_Space alone and nothing Bugzilla keeps is dropped: an edge U+180E stays in what is judged and POSTed, a Perl before 5.20 strips it itself and a later one keeps it, so on every Perl the stored summary is the one the raw request would have produced. The judged summary therefore contains the stored one, and `summary_contains` is a positive substring test, so every needle the filed summary carries the judged one carries too. WHICH fields are rewritten is a rule rather than a list: every field create_bug sends that a Matcher reads (product, component, summary, severity, priority, keywords). Bugzilla also trims version, op_sys and platform, which no criterion reads — rewriting them would decide nothing, and a new criterion over such a field must extend the rewrite with it or reopen this bug. Evidence also needs the SHAPE create_bug sends: BugMeta reads component and keywords leniently (a lone string, an array, `{"name": ..}` objects) where Bugzilla splits a keyword string, resolves such objects itself, and refuses a list where it wants a name — so a non-string component is unknown, a keyword element the trim would turn false stays exactly as it came for Bugzilla to resolve or refuse, and a list holding one is unknown as a whole (a partly rewritten list reads as a shorter one). A list Bugzilla would skip entirely is dropped, as create_bug drops an empty one. A rewritten field that came out empty is still POSTed, so the upstream refusal answers it — `require_summary`, `require_component`, and `object_not_specified` for product, severity and (with `letsubmitterchoosepriority` on; off, the second limit below applies) priority — behind the same refusal text at the same cost. The audit record keeps the client's RAW arguments while the POST carries the rewrite: audited is what was asked, filed is what was judged. Two known limits remain, both about what the filed bug ends up carrying. First, the lookup compares under the DATABASE's collation, which can treat two spellings as equal — or a character as weightless — where a glob cannot: measured on MariaDB 10.6, the stored `Security Response` is matched by `"Śecurity Response"` under `utf8mb3_general_ci`, and under the UCA `utf8mb4_unicode_ci` by its decomposed spelling and by a leading zero-width space, BOM, word joiner or RLO; this gate judges each of those as a different product and POSTs it verbatim. ASCII-only product names are therefore no protection either, and a name glob is not a boundary on such an instance. Components, keywords, severities and priorities are looked up by name through the same comparison (`Bugzilla::Object` via `sql_istrcmp`; a component by `name = ?`, which MySQL also compares under the collation), so by reading the code, not by measurement, the limit covers their criteria too. What narrows it is an allowlist-shaped create grant ahead of a rule refusing every other create request, as the shipped example does: a spelling the allowlist does not match is refused, which leaves only products whose names the database equates with a name the allowlist does match. A create-scoped grant on exact product names ahead of a default deny narrows it furthest: an equivalent spelling can then only be refused, never admitted — a denylist create rule, by contrast, stays bypassable by such a spelling. Issue #330 carried the measurements and the options; the steering rule above is its resolution: stripping or refusing such characters was rejected because it would change what the reporter filed, so nothing here closes the limit (PostgreSQL's `LOWER()` against Rust's `to_lowercase` is the same class, by reasoning, not measurement). Second, with `letsubmitterchoosepriority` off Bugzilla replaces the requested priority with `defaultpriority`, so a `priorities` criterion judges a priority the filed bug may not carry. **Every refusal is one refusal**: a policy refusal, a refused Bug ID custom field target, an unassessable custom field value and an upstream failure all return the same fixed create_denial text after the same upstream request count — the refused path burns one classify call against bug id 0 (never a valid id, creates nothing; download_attachment's padding precedent) instead of the POST. That count is a function of the request and the field kinds as learned (a failed lookup reads every field as Unknown, so a number anywhere becomes a target): `N = [one type lookup, when custom_fields is non-empty and the call reaches the kinds lookup — at most 50 keys, the cap refusing more at zero requests] + [one whoami, when there are Bug ID targets and the policy consults identity through whoami] + [one classify per distinct target] + [1, when the call reaches the POST-or-pad decision: the POST, or the pad]`. No term depends on `may_create`'s verdict, on a target's verdict or existence, or on the POST's outcome — the targets are assessed even when the gate already refused, and a hidden target answers with create_denial, never with that bug's own uniform denial. Two texts, or differing counts, would be a free policy-enumeration oracle: send a guaranteed-invalid `version` plus a probe product and read the policy off which refusal (or which latency) comes back, with nothing created. Residual, accepted: a SUCCESSFUL create still confirms the product is allowed — that is the tool doing its job, and it costs a real, attributable bug; and the padding equalizes request count, not the upstream handler's exact latency (GET classify vs rejected POST). Bugzilla's failure message is logged server-side only (it can say whether a product/component exists). `custom_fields` keys must start with `cf_` (I7): the gate runs before `may_create` and errors with ZERO upstream requests on a non-`cf_` key — distinguishable from the padded create refusal on purpose, since it decides nothing about policy or Bugzilla; the 25-id cap over the custom field values that could name a bug and the 50-key cap on `custom_fields` refuse at zero requests the same way (I7). The caller is resolved for the targets only, never for the gate (see "Identity resolution"). No Matcher criterion reads `cf_*`, so a custom field cannot move a prospective bug between rules the way `product`/`component` do, and `may_create`'s rewrite never touches a `cf_*` value. `custom_fields` is not in `PARAM_ALLOWLIST`, so the audit stream records it as `_len`, same as the updater |
| add_attachment | bug_id, data (base64), file_name, summary, content_type, comment = "", is_private = false, is_patch = false | attach (write) on bug_id | guard assessment before the upload (I8), uniform denial (I2); then global.max_attachment_bytes caps the DECODED size of `data` (0 = no cap) — the ceiling the operator set on downloads binds uploads through the same server too, measured after base64 expansion is stripped so encoding overhead cannot shrink it. The refusal names neither the payload's size nor the cap value (max_attachment_bytes is not I1-disclosable, exactly as on the download path). Over http that non-disclosure is partial and knowingly so: the transport's POST body cap is derived from this same value (#52), so its 413 boundary is probeable once the cap exceeds ~2.25 MiB decoded — accepted, with the reasoning, under "rmcp 3.12 usage notes" below. Nothing here changes: this refusal still names neither size nor cap. `comment` travels as a PLAIN string — Bug.add_attachment documents it so; the `{"comment": {"body": ..}}` shape belongs to Bug.update only |
| add_comment | bug_id, comment, is_private: bool = false | comment (write) | an upstream refusal is the fixed line plus at most one code-selected hint — see "Upstream failures of the write tools". Success serves the envelope with id-bearing `changes` scrubbed to the assessed bug (I14); the comment id itself names no bug |
| update_bug_status | bug_id, status, resolution?, comment: String = "" | status (write) | payload always carries `status`; `resolution` only when the caller gives a non-empty one — no local workflow assumption, no synthesised empty resolution. Bugzilla enforces `missing_resolution` on a closing status with none, and auto-clears any resolution when the target status is open; an upstream refusal is the fixed line plus at most one code-selected hint, and a request carrying `resolution` gets none but 109 — see "Upstream failures of the write tools". Success serves Bugzilla's update envelope with id-bearing `changes` scrubbed to the assessed bug (I14) |
| assign_bug | bug_id, assignee (email), comment = "" | assign (write) | payload `{"assigned_to": ..}`; an upstream refusal is the fixed line plus at most one code-selected hint — see "Upstream failures of the write tools". Success serves Bugzilla's update envelope with id-bearing `changes` scrubbed to the assessed bug (I14) |
| update_bug_fields | bug_id, priority?, severity?, resolution?, summary?, url?, whiteboard?, version?, target_milestone?, keywords_add?/keywords_remove?: Vec<String>, see_also_add?/see_also_remove?: Vec<String> (bug URLs), custom_fields?: JsonObject, comment = "" | fields (write) on bug_id + summary on every LOCAL see_also target and on every Bug ID custom field target (I8/I14) | a non-empty `custom_fields` — at most 50 keys, refused at zero requests past that (I7) — costs exactly one fresh type lookup (never the cache: a write judges the field as it is now) after the caps and the key and before the caller is resolved; a Bug ID, Bug List or unknown-kind field's value is read as Bugzilla will (`CustomLinkValue`: null/""/0 clear, a number or digits with one `#` name a target, anything else is unassessable and draws the fixed refusal `Custom field '<name>' may hold a bug id: give a numeric bug id, or an empty value to clear it` — issued only once the bug's own check has passed, so its uniform denial wins and a caller without `fields` learns no field's kind; the targets are classified all the same and nothing is PUT), a field of any other kind is forwarded unassessed whatever it holds, and the targets join the assessed set at the Summary bar with the uniform denial (I2); a failed lookup reads every field as unknown, so a number is assessed and text refused (I4); at least one field required — the named params all count, so a call touching only the newer fields is valid, and a call carrying nothing but empty strings/lists still errors without contacting Bugzilla; empty strings and empty lists in the NAMED params are ignored (clearing a named field is unsupported; a custom field clears on an empty value, above); keywords and see_also travel as `{"add": [..], "remove": [..]}`, NEVER the replace-all `set` variant; a see_also entry that points at THIS instance is a bug-id link, so its target is assessed like a dependency target — at least `summary`, uniform denial (I2), no PUT on refusal — while entries for other trackers carry no local id and pass through unassessed; custom_fields keys must start with `cf_` (I7) — `see_also` and `keywords` are named params now, and as custom_fields keys they still error before Bugzilla is contacted; free-text values (summary/whiteboard/url) never enter the server log — only which fields a call touched (see "Update-field surface"); an upstream refusal is the fixed line plus at most one code-selected hint — a request carrying `resolution` or a `cf_*` key gets none but 109, one carrying `see_also` none at all — see "Upstream failures of the write tools". Success serves Bugzilla's update envelope with id-bearing `changes` scrubbed to the bug plus the assessed see_also and custom-field targets, a `cf_` change judged by the kinds learned for the write (I14) |
| update_bug_dependencies | bug_id, blocks_add?/blocks_remove?/depends_on_add?/depends_on_remove?: Vec<u64>, comment = "" | deps (write) | at least one change required; payload uses `{"blocks": {"add": [..], "remove": [..]}}` shape; a bug naming itself in `blocks_add`/`depends_on_add` is refused before the PUT with the fixed text `A bug cannot depend on itself: remove {bug_id} from the dependency lists` — after the denials, so a hidden bug_id or target still takes the uniform denial, and identical for a visible bug (issue #339); a remove naming the bug itself only clears a link and passes through to the PUT; an upstream refusal is the fixed line, plus the 109 hint alone — see "Upstream failures of the write tools". Success serves Bugzilla's update envelope with id-bearing `changes` scrubbed to the bug plus the assessed dependency targets (I14) |
| add_cc_to_bug | bug_id, cc_email | cc (write) | payload `{"cc": {"add": [email]}}`; an upstream refusal is the fixed line plus at most one code-selected hint — see "Upstream failures of the write tools". Success serves Bugzilla's update envelope with id-bearing `changes` scrubbed to the assessed bug (I14); CC logins name no bug and pass through |
| mark_as_duplicate | bug_id, duplicate_of, comment = "" | status on bug_id + summary on duplicate_of (I11) | default comment "Marking as duplicate of bug {duplicate_of}"; payload carries only `dupe_of` (+ comment) — Bugzilla's `set_dup_id` applies the instance's `duplicate_or_move_bug_status` and resolution DUPLICATE itself, so the resulting status is instance-defined, not necessarily CLOSED; bug_id == duplicate_of is refused before the PUT with the fixed text `A bug cannot be a duplicate of itself` — after the denials, so a hidden bug still takes the uniform denial, and identical for a visible bug (issue #339); an upstream refusal is the fixed line, plus the 109 hint alone — see "Upstream failures of the write tools". Success serves Bugzilla's update envelope with id-bearing `changes` scrubbed to the bug plus the assessed duplicate target (I14) |
| list_attachments | bug_id | attachments | metadata only (`exclude_fields=data`); an upstream failure is the fixed line alone — see "Upstream failures of the read tools" |
| download_attachment | attachment_id, include_private: bool = false, head_lines?/tail_lines?/max_chars?: u32 | attachments (on the owning bug) | metadata fetched FIRST (no blob) for guard assessment + attachment_gate;   unknown id, metadata OR blob fetch failure, denied owning bug, missing bug_id, and private-without-opt-in all yield the uniform attachment denial. A public attachment on a denied owning bug gets that denial with the blob never fetched (the metadata gate's `&&`). A disabled cap serves any blob and an exact-cap blob is served (both bounds exclusive); an unknown id records a ruleless denial. Constant upstream request count on every path (a metadata miss still runs one classify call against bug id 0) so call latency is not an existence oracle. The gate AND the bug-id check re-run on the blob response (TOCTOU), then the actual base64 size is re-checked against the cap (a lying `size` cannot bypass it). Raster image types from a strict allowlist => ContentBlock::image; everything else (incl. image/svg+xml) => BlobResourceContents whose uri carries only the attachment id (uploader-chosen file_name never enters the uri). Optional head_lines/tail_lines/max_chars window TEXT-ish payloads only (text/* plus a fixed application/* allowlist, svg deliberately excluded): applied LAST, on the lossy-UTF-8 decode of a payload that passed both gates and the size re-check — head/tail select lines of the whole text, then a char cap that is the MIN of the caller's max_chars and `MAX_WINDOW_CHARS` (200k). That ceiling is unconditional — it binds with no max_chars and with no operator byte cap — because `max_attachment_bytes` bounds DECODED BYTES while the windowed serve is JSON text: JSON escapes every C0 byte to `\u00XX` (6 chars) and lossy UTF-8 maps every invalid byte to U+FFFD, and `content_type` is uploader-chosen, so 2 MiB of `0x01` labelled text/plain is ONE `lines()` line, takes the serve-whole branch on `head_lines: 1`, and would otherwise emit ~12 MiB — six times the cap it passed, and unbounded at `max_attachment_bytes = 0`. The windowed text rides as a plain text block and the summary gains a truncation object (total_lines/shown_lines/truncated_chars); `shown_lines` counts the lines of the SERVED text, recounted AFTER the char cap (a cap-shortened line still counts), so `total_lines - shown_lines` is never 0 over a mostly-dropped payload. Params on a non-text payload are ignored (summary: `windowing_ignored`), never an error, and so is a payload whose base64 will not decode (distinct reason string) — the whole blob then ships, and the caller is told why its window vanished. A window that cut content is audited as redacted_fields [attachment_window], one that cut nothing stays silent; either way the granting rule stays in the record, since the cut is the client's choice and not a guard decision (see "The `guard.rule` encoding"). The cap still measures the FULL payload, and every denial path is byte-identical with or without the params (I2). Two deliberate decisions: (a) windowing moves attacker-controlled attachment bytes into the model's TEXT channel instead of an opaque blob resource — the text-channel analogue of the image/svg+xml decision above, accepted because it is opt-in per call, bounded by MAX_WINDOW_CHARS, and never reached on a denial path; (b) the cut branch is `str::lines()` + `join("\n")`, which normalises CRLF to LF and drops a trailing newline, so a windowed text/x-patch is line-ending-normalised while the serve-whole branch stays byte-exact — windowing is a reading aid, not a fetch of the artifact |
| bug_url | bug_id | none (I8 exception) | `{base_url}/show_bug.cgi?id={id}` |
| bugzilla_server_info | — | none | client.server_info; an upstream failure is the fixed line alone, and a degraded endpoint leaves a fixed per-endpoint `unavailable` marker — see "Upstream failures of the read tools" |
| bugzilla_products | products?: Vec<String> (max 5) | none — present only when `global.allow_discovery = true` (I16) | no `products` named: `enterable_product_ids` then `products(ids, [], [id,name])`, projected to `{id, name}` catalog entries; `products` named: `products([], names, None)`, projected to `{name, description, is_active, default_milestone, has_unconfirmed, components[{name,description,is_active}], versions[{name,is_active}], milestones[{name,is_active}]}` — `default_assigned_to`/`default_qa_contact` are never selected. Over-cap (>5 names) refuses with a fixed text and makes ZERO upstream requests, since the refusal is a pure function of the request's own shape; exactly five still fetches; an upstream failure is the fixed line alone — see "Upstream failures of the read tools" |
| bug_fields | field_names?: Vec<String> (max 5), on_bug_entry_only: bool = false | none — present only when `global.allow_discovery = true` (I16) | no `field_names`: `bug_fields(None)`, projected per field to `{name, display_name, type, is_custom, is_mandatory, is_on_bug_entry, visibility_field, visibility_values, has_values}` — NEVER `values` — optionally filtered to `is_on_bug_entry` fields; `field_names` named: one `bug_fields(Some(name))` call per name (sequential, one `/rest/field/bug/{name}` path request per name; the `names=` query form `bug_field_types` uses would batch them, but discovery keeps the per-field path form), same projection plus `values` as `[{name, is_open?, can_change_to?}]` — `is_open` and `can_change_to: [{name, comment_required}]` present exactly when the upstream value carries them (only `bug_status` does today), omitted rather than `null` on every other field, reported exactly as Bugzilla gave it (I16). Over-cap (>5 names) refuses with a fixed text and makes ZERO upstream requests. Exactly five names still fetches. A named field Bugzilla does not recognise is a call-level failure (the generic `Failed to fetch bug fields` text), not a partial result; so is a name that cannot survive being resolved into a path segment (`.`, `..`, or holding a tab, CR or LF), and the empty name with them; a name of all ASCII digits is refused the same way, because Bugzilla routes that path form as a field id rather than a name — see `bug_fields` under the client's endpoint mapping — all refused by the client before any request for that name; an upstream failure is the fixed line alone — see "Upstream failures of the read tools" |
| quicksearch_syntax | — | none | HTML doc page; an upstream failure is the fixed line alone — see "Upstream failures of the read tools" |
| mcp_server_info | — | none | name (CARGO_PKG_NAME) and version (CARGO_PKG_VERSION), the same two the handshake sends; bugzilla server url, transport, and policy summary per I1 |
| summarize_bug | id | comments | fetches comments (private filtered with include_private=false), returns the summarization prompt text (fixed prompt template); an upstream failure is the fixed line alone — see "Upstream failures of the read tools" |

### Guard pipelines

One row per tool: its guard steps in the order the handler runs them, and
its upstream request-count formula. This table is the binding contract for
the pipelines: the shared guard functions and vetted types that implement
them must preserve both the step order and the count on every path. The
last step of each row is the serve step: where a row names
`serve(Vetted)`, the tool serves through a vetted pipeline;
`serve_unvetted_documented` marks the documented exceptions. `N` counts
upstream Bugzilla requests only. The caller identity is
threaded through a per-call `CallScope`: built once per tool call,
holding the API key, a lazily filled caller
(`tokio::sync::OnceCell`, filled by `Guard::resolve_caller` on the call's
first classification) and the request's audit cell, so a tool that
classifies nothing makes no identity lookup and a tool that classifies
many times still makes exactly one. The
create_bug refusal pad uses `assess_pad`, which classifies bug id 0 with
no caller and never touches the cell.

- `W` — one `GET /rest/whoami` per call that reaches a classification,
  issued exactly when the policy consults identity
  (`Policy::needs_identity()`) under `identity_source = "whoami"`; zero
  under `"declared"` (the login comes from configuration, verified once
  at startup), under a policy that never consults identity, or on any
  zero-request refusal path, where the scope is never classified. A
  whoami failure resolves the caller to `None` (I4); it never retries.
- `D` — one `GET /rest/bug` classify fetch per distinct id assessed
  (`Guard::assess`, bound 25 by `MAX_ASSESS_IDS`); ids beyond the bound
  are denied without being fetched.
- `S` — quicksearch scan requests: 1–10 sequential `GET /rest/bug`
  searches in 200-row chunks; 0 when `limit == 0`.
- A type lookup is one `GET /rest/field/bug?names=…` (at most 50 names
  per request). `kinds_fresh` always looks up; `kinds` answers cached
  names locally and looks up only the rest.
- A "zero-request refusal" decides on the request alone (or on nothing
  upstream) and issues no upstream request; it is distinguishable from a
  padded refusal on purpose (I7).

| tool | guard steps, in order | upstream request count |
|---|---|---|
| bug_info | key → zero-request refusals (empty ids; >25 distinct ids; include_fields + detail) → scope → assess(ids) → fetch bodies for Read-granted ids → assemble re-check (local) → project / strip detail → disclosable(linked ids) → scrub links → serve(Vetted) via serve_bugs | `N = W + D + [1, when ≥1 id is Read-granted: the body fetch] + 1 (disclosable; always, id-0 pad when no links)`. Refusals: `N = 0`. |
| bug_history | key → scope → deny_unless(id, history) → fetch history → learn kinds of named cf_ fields (cached) → disclosable(named ids) → scrub history → window → serve(Vetted) via serve_history; a non-array history goes through serve_unvetted_documented ("bug_history: non-array history served unscrubbed (documented exception)") | `N = W + 1 (classify) + [1, when granted: the history fetch] + [one type lookup per 50 uncached names, when the history names cf_ fields] + [1 disclosable, when the fetch succeeds]`. Denied: `N = W + 1`. |
| bug_comments | key → scope → deny_unless(id, comments) → fetch comments → filter private (local, I5) → disclosable(duplicate-marker ids) → scrub markers → window last → serve(Vetted) via serve_comments | `N = W + 1 + [1, when granted: the comments fetch] + [1 disclosable, when the fetch succeeds]`. Denied: `N = W + 1`. |
| bugs_quicksearch | zero-request refusals (bad group_by; refused query predicates) → key → scope → quicksearch_window (scan; classify locally) → project → disclosable(linked ids) → scrub links → group → serve(Vetted) via serve_quicksearch | `N = W + S + [1 disclosable, when the scan succeeds]`. `W` is paid even when `limit == 0` (the caller resolves before the scan's early return). Refusals: `N = 0`. |
| create_bug | zero-request refusal (>50 custom fields) → key → scope → non-cf_ key / >25 candidate-ids refusals (zero requests) → may_create on the rewritten payload (local) → kinds_fresh (type lookup, when custom_fields is non-empty) → assess(targets) → pad (assess id 0, no caller) on any refusal, else POST → serve_unvetted_documented ("create_bug: new bug id only, no bug data") | `N = [one type lookup, when custom_fields is non-empty and the call reaches the kinds lookup — at most 50 keys, the cap refusing more at zero requests] + [one whoami, when there are Bug ID targets and the policy consults identity through whoami] + [one classify per distinct target] + [1, when the call reaches the POST-or-pad decision: the POST, or the pad]`. |
| add_attachment | key → scope → deny_unless(id, attach) → size refusal (local; after the gate) → POST → serve_unvetted_documented ("add_attachment: attachment ids only, no bug data") | `N = W + 1 + [1, when granted and within the size cap: the POST]`. Denied or oversize: `N = W + 1`. |
| add_comment | key → scope → guarded_update(id, comment): deny_unless → POST comment → serve(Vetted) via update_response (local I14 scrub) or upstream_refusal | `N = W + 1 + [1, when granted: the POST]`. |
| update_bug_status | key → scope → guarded_update(id, status): deny_unless → PUT → serve(Vetted) via update_response or upstream_refusal | `N = W + 1 + [1, when granted: the PUT]`. |
| assign_bug | key → scope → guarded_update(id, assign): deny_unless → PUT → serve(Vetted) via update_response or upstream_refusal | `N = W + 1 + [1, when granted: the PUT]`. |
| update_bug_fields | zero-request refusals (>50 custom fields; non-cf_ key; empty payload; >25 ids in the upper bound) → key → kinds_fresh (when custom_fields is non-empty) → scope → guarded_update: assess(bug + local see_also targets + Bug ID custom-field targets) → Fields gate → unassessable refusal → per-target Summary checks → PUT → serve(Vetted) via update_response (kinds-aware scrub) or upstream_refusal | `N = [one type lookup, when custom_fields is non-empty and the call reaches the kinds lookup] + W + D + [1, when all gates pass: the PUT]`. `D` = the bug, its local see_also targets and its Bug ID custom-field targets (≤25). |
| update_bug_dependencies | empty-payload refusal (zero requests) → ids (bug + all dependency targets, deduped) → >25 refusal (zero requests) → key → scope → guarded_update: assess(ids) → Deps gate → per-target Summary checks → self-dependency refusal (local, after the denials) → PUT → serve(Vetted) via update_response or upstream_refusal | `N = W + D + [1, when all gates pass: the PUT]`. `D` = the bug plus its dependency targets (≤25). |
| add_cc_to_bug | key → scope → guarded_update(id, cc): deny_unless → PUT → serve(Vetted) via update_response or upstream_refusal | `N = W + 1 + [1, when granted: the PUT]`. |
| mark_as_duplicate | key → scope → guarded_update: assess([bug_id, duplicate_of]) → Status gate → Summary gate on duplicate_of → self-duplicate refusal (local, after the denials) → PUT → serve(Vetted) via update_response or upstream_refusal | `N = W + D + [1, when all gates pass: the PUT]`. `D` = 1 when bug_id == duplicate_of, else 2. |
| list_attachments | key → scope → deny_unless(id, attachments) → fetch metadata → filter private (local, I5) → serve(Vetted) via serve_attachments | `N = W + 1 + [1, when granted: the metadata fetch]`. |
| download_attachment | key → scope → fetch metadata → assess([owning bug id, or 0 when no metadata]) → attachment_gate on metadata → fetch blob → re-check bug id + gate on blob → size re-check (local) → window → serve(Vetted) via serve_attachment_download | `N = 1 (metadata; always) + W + 1 (classify; always, id 0 when no metadata) + [1, when the metadata gate passes: the blob fetch]`. |
| bug_url | no key, no guard, no scope: compute the URL locally → serve_unvetted_documented ("bug_url: URL computed locally, no bug data") | `N = 0`. |
| bugzilla_server_info | key → 4 sequential info endpoints (version, extensions, time, parameters) → serve_unvetted_documented ("bugzilla_server_info: instance metadata, no bug data"); no guard | `N = 4`. |
| bugzilla_products | key → >5-names refusal (zero requests) → no names: enterable ids, then products for those ids (skipped when the list is empty); names given: one products fetch → project → serve_unvetted_documented ("bugzilla_products: discovery catalog, never policy-filtered (I16)"); no guard | `N = 1 when names are given; 1 + [1, when the enterable-ids list is non-empty] when none are given`. |
| bug_fields | key → >5-names refusal (zero requests) → no names: one catalog fetch; names given: one fetch per name, in order, stopping at the first failure → project → serve_unvetted_documented ("bug_fields: discovery catalog, never policy-filtered (I16)"); no guard | `N = 1 when no names are given; k when names are given, where k is the names fetched up to and including the first failure (1 ≤ k ≤ 5; all names on success)`. |
| quicksearch_syntax | no key, no guard: fetch the HTML doc page → serve_unvetted_text_documented ("quicksearch_syntax: documentation page, no bug data") | `N = 1`. |
| mcp_server_info | no key, no guard, no scope: local JSON (policy summary per I1) → serve_unvetted_documented ("mcp_server_info: server and policy summary, no bug data") | `N = 0`. |
| summarize_bug | key → scope → deny_unless(id, comments) → fetch comments → filter private (local, include_private=false) → disclosable(duplicate-marker ids) → scrub markers → serve(Vetted) via serve_comment_summary as a summarization prompt (text block) | `N = W + 1 + [1, when granted: the comments fetch] + [1 disclosable, when the fetch succeeds]`. Denied: `N = W + 1`. |

### Upstream failures of the write tools (issue #323)

**The rule.** When Bugzilla refuses one of the seven bug-update tools
(add_comment, update_bug_status, assign_bug, update_bug_fields,
update_bug_dependencies, add_cc_to_bug, mark_as_duplicate), the result is
the tool's fixed first line — the text `audit_refusal_text` maps it to —
plus, at most, one bugwarden-authored hint selected by Bugzilla's numeric
error code from the table below (`UPSTREAM_HINTS`, `upstream_failure_text`
in server.rs). Bugzilla's own `message` never reaches the client: it tells
`bug_id_does_not_exist` (101) from `bug_access_denied` (102), the oracle
I2 forbids; `dependency_loop_multi` (116) lists the ids on the loop,
hidden ones included; and a `see_also` or `dupe_of` refusal names the bug
it could not resolve (I14). The raw code is not forwarded either — 101
against 102 is the same split in a number. create_bug and add_attachment
are untouched: create's refusal is padded to one uniform text (its row
above) and the attachment refusal was already bare.

**Reach.** Whether a code may carry a hint depends on whether every bug
Bugzilla consults while validating the request was assessed by the guard
(`UpstreamReach`). A code selects a hint only if its occurrence depends on
nothing but the client's input and the assessed bug; otherwise the hint's
presence or absence would answer, for free, a check that touched a hidden
bug. `payload_reach` reads it off the `Bug.update` payload as an
ALLOWLIST: `Assessed` only when EVERY key is one of status, assigned_to,
cc, comment, priority, severity, summary, url, whiteboard, version,
target_milestone, keywords — fields Bugzilla validates against the bug
itself and instance vocabulary. Any other key makes the request
`Unassessed` — `resolution` (its `still_unresolved_bugs` check walks the
open blockers), `dupe_of`, `blocks`/`depends_on`, every `cf_*` field (a
Bug-ID custom field resolves another bug) — and a key added later lands
on that side until it is argued in. So add_comment (whose payload
core builds), assign_bug and add_cc_to_bug are always Assessed;
update_bug_dependencies and mark_as_duplicate always Unassessed;
update_bug_status is Unassessed exactly when a resolution is sent (an
empty `resolution` is never sent and stays Assessed); update_bug_fields is
Unassessed with `resolution` or a `cf_*` key. A third state, `Unhintable`,
takes precedence whenever the payload carries `see_also`: BMO validates a
local see_also target inside `set_all` by resolving it and checking
`can_edit_product` on ITS product, throwing `product_edit_denied`
(`Bugzilla/BugUrl/Local.pm:93-104`, `_check_value`) — the one code hinted
at Unassessed reach — and a local target can reach Bugzilla in a form the
guard does not assess, so a 109 hint would say "exists, visible to the
service account, product not editable" about it. At `Unhintable` no
row applies, 109 included. `resolution` and `cf_*` stay `Unassessed`: a
Bug-ID custom field throws only 100/101/102/32000 for its target, none of
which is ever hinted, and the dependency checks in all three trees
(`_check_dependencies`; BMO's `_check_relationship`) throw
`illegal_change_deps` for a target's product, unhinted too.

**The tier.** Conservative: a row is hinted only at `Assessed`, except 109
(`product_edit_denied`), which 5.0 and 5.2 throw from `check_for_edit`
and BMO inline, ahead of every field check (in `Bug.add_comment` only
the comment's emptiness, code 50, precedes it, after the bug lookup
itself, 100/101/102) —
so it is hinted at `Unassessed` reach too, and withheld only at
`Unhintable`, where a later check can throw the same code for an
unassessed bug. The alternative, hinting at Unassessed reach wherever
Bugzilla's validation order puts a check before every hidden-dependent
one, was rejected: it relies on the stock order, the deployment runs a
fork, and every such row would need a re-audit per version. Each row
carries its tier as data (`any_reach`), so moving a row is a table edit
plus the `upstream_hint_table_invariants` pin that `any_reach` is exactly
109, never a code change.

| tool | codes | reach | hint |
|---|---|---|---|
| add_comment | 50 | Assessed | The comment is empty. |
| add_comment | 109 | any | The Bugzilla account in use may not edit bugs in this bug's product. |
| add_comment | 113 | Assessed | Private comments need Bugzilla's insider group, which the account in use lacks; retry with is_private false. |
| add_comment | 114 | Assessed | The comment is longer than Bugzilla accepts; shorten or split it. |
| update_bug_status | 50 | Assessed | The status is empty. |
| update_bug_status | 51 | Assessed | Bugzilla does not know this status; bug_fields lists the legal values where discovery is enabled. |
| update_bug_status | 109 | any | (the 109 text) |
| update_bug_status | 114 | Assessed | (the 114 text) |
| update_bug_status | 115 | Assessed | The Bugzilla account in use may not make this status change on this bug. |
| update_bug_status | 121 | Assessed | Closing this bug needs a resolution. |
| update_bug_status | 123 | Assessed | Bugzilla does not allow this status change from the bug's current status: its workflow forbids the transition, or the account in use may not make it. |
| assign_bug | 50 | Assessed | The assignee is empty. |
| assign_bug | 51, 504 | Assessed | Bugzilla did not accept this assignee: the login is unknown or may not be assigned bugs in this product. |
| assign_bug | 109 | any | (the 109 text) |
| assign_bug | 114 | Assessed | (the 114 text) |
| assign_bug | 115 | Assessed | The Bugzilla account in use may not reassign this bug. |
| update_bug_fields | 51 | Assessed | Bugzilla does not know one of the values given (priority, severity, version, target milestone or keyword); bug_fields and bugzilla_products list the legal values where discovery is enabled. |
| update_bug_fields | 104 | Assessed | The summary is longer than Bugzilla accepts. |
| update_bug_fields | 107 | Assessed | The summary is empty once Bugzilla trims it. |
| update_bug_fields | 109 | any | (the 109 text) |
| update_bug_fields | 114 | Assessed | (the 114 text) |
| update_bug_fields | 115 | Assessed | The Bugzilla account in use may not change one of these fields on this bug. |
| update_bug_dependencies | 109 | any | (the 109 text) |
| add_cc_to_bug | 50 | Assessed | The CC address is blank. |
| add_cc_to_bug | 51, 504 | Assessed | Bugzilla did not accept this CC address: the login is unknown or may not be added in this product. |
| add_cc_to_bug | 109 | any | (the 109 text) |
| mark_as_duplicate | 109 | any | (the 109 text) |

"any" means `Assessed` or `Unassessed`; at `Unhintable` reach (a payload
carrying `see_also`) no row applies.

Wordings the Bugzilla sources decided. 123: stock `statuses_available`
drops every transition `check_can_change_field` refuses (all three
trees), so a permission refusal on a status change arrives as 123
(`illegal_bug_status_transition`), not 115 — the hint names both causes
rather than blaming the workflow. The 115 row on update_bug_status stays,
though in stock 5.0, 5.2 and BMO a status-only request cannot raise it:
the status's own permission refusal is the 123 above, `clear_resolution`
assigns the resolution directly rather than through `set()`,
`everconfirmed` follows the transition's canconfirm check, and a
closed-to-closed change re-sets an unchanged resolution — so a 115 at
Assessed reach comes only from a `bug_check_can_change_field` hook or a
fork, and the hint is safe whatever raises it, because
`check_can_change_field` reads only the bug and the user. 104:
`illegal_field` shares the number, but nothing on the REST
update path throws it (`Field::check_field` has no caller there), and
without a `cf_*` key — which makes the request Unassessed — only
`_check_short_desc` throws `freetext_too_long`, so at Assessed reach 104
is the summary. add_cc_to_bug 50: `Bug::add_cc` returns silently on an
empty name, so `cc_email: ""` succeeds doing nothing and 50
(`object_not_specified`) comes only from a whitespace-only address, hence
"blank". 51 and 504 share one text on assign_bug and add_cc_to_bug
because the split — an unknown login against one that exists but
`strict_isolation` keeps out of the product — would enumerate accounts;
success already shows whether a login is usable.

**Dropped as unreachable under the tier:** update_bug_status 119 and
update_bug_fields 119/122 (each needs `resolution` in the payload, which
makes the request Unassessed), update_bug_dependencies 115,
mark_as_duplicate 114. **Never hinted on any tool:** 100/101/102 (the
existence oracle itself), 116 (`dependency_loop_single` shares the number
with `_multi`, whose loop may run through a hidden bug), 118 (a
self-duplicate shares the number with a loop through a hidden chain),
32000 and -32000 (the fallback for every error `WS_ERROR_CODE` does not
list; `comment_required` and `still_unresolved_bugs` land there), the
authentication codes 300–307 and 410, and any code the table does not
list. No shared "reason withheld" line for those: the allowlist fails
closed, a shared line would need a list of the dangerous codes, and the
largest group of indistinguishable failures is the one the audit refusal
already sits in.

**The HTTP status never selects a hint.** `upstream_hint(tool, code,
reach)` has no status parameter: Bugzilla's REST layer maps 51 and 101 to
404 and 102, 109, 113, 115 and 504 (among others) to 401, so a
status-keyed hint would carry the 101/102 split. A code-less failure — a
transport error, a non-JSON body, a non-2xx without an envelope — is the
first line alone.

**Limits.** An extension can remap a code through the
`webservice_error_codes` hook, or throw a hidden-bug-dependent error under
a listed number; the table then picks the wrong hint, which is a category
and never text. The one stock site that throws a hinted code for a bug the
guard may not have assessed — BMO's see_also target check,
`Bugzilla/BugUrl/Local.pm:93-104` — is what `Unhintable` covers; a fork
that adds another such site under a listed code needs the key that
reaches it moved to that side. The fork the deployment runs was not read;
 each row is data, so switching one off is a one-line change. Agents lose
 the feedback 116, 118, 32000 and 122 carried except for the first two:
 a self-dependency add and a self-duplicate are refused before the PUT
 with a fixed request-derived text (issue #339); a required comment and a
 resolution on an open bug stay bare. Hinted failures
 are still recorded as `error` (#325).

**Logging.** A refusal is two lines: `warn!` with `bug_id`, `http_status`
and `bugzilla_code` and no text, and `debug!` with
`error = ?QuotedError(&e)` carrying the message. Bugzilla's
`illegal_change` text prints a field's old and new values — for
update_bug_fields a summary or a whiteboard, the content the tool-entry
trace keeps out of the log (see "Update-field surface") — and
`object_does_not_exist` prints the value sent, so the text is a `debug`
line and not a `warn` one. create_bug keeps its single `warn` line: its texts
name products and components, not bug content.

**The audit fingerprint.** An unhinted upstream failure is byte-identical
to the audit gate's refusal (`audit_refusal`): both are the tool's
`audit_refusal_text`, so an audit outage still looks like the failure the
client already knows ("Refusals are not a fingerprint"). A hinted failure
is distinguishable from the gate refusal, but only arises when Bugzilla
answered, and the post-dispatch fail-mode swap replaces it with the bare
line under `closed_writes_denials` and `closed_all` (the swap test under
"Testing"). Hints depend on (tool, code, reach) alone, never on audit
state, so responses stay byte-identical with auditing off, on, or failing
open (I15).

### Upstream failures of the read tools (issue #338)

**The rule.** When Bugzilla fails one of the six read tools with an
upstream leg (list_attachments, summarize_bug, quicksearch_syntax,
bugzilla_server_info, bugzilla_products, bug_fields), the result is the
tool's fixed line — the text `audit_refusal_text` maps it to — and
nothing else: no hint, no code, no status. Bugzilla's own `message`
never reaches the client; on the two bug tools it tells "does not
exist" from "not authorized", the race the guard just assessed. The
line is identical for a 401, a 404, a 500 and a transport failure.
`bugzilla_server_info`'s `unavailable` entries are fixed per-endpoint
markers (`/version: unavailable`), never the failure's text.

**Logging.** The write-side split (`read_refusal` in server.rs):
`warn!` with `http_status` and `bugzilla_code` and no text
(`<tool>: upstream request failed`), `debug!` with
`error = ?QuotedError(&e)` carrying the message
(`<tool>: upstream failure text`). The `server_info` legs log the same
split per endpoint inside the client (`server-info endpoint failed` /
`server-info endpoint failure text`, with the endpoint as `path`), so
the tool's all-failed arm logs nothing further.

### Update-field surface (issue #38)

The full audit of Bugzilla's `PUT /rest/bug/<id>` parameter surface against
the guard model. The split is deliberate and permanent record: every REST
update parameter is either exposed through a named tool/param below or
withheld for the stated reason — nothing is exposed by accident, and
nothing may be smuggled through `custom_fields` (I7).

Exposed:

| REST param | tool / param | capability |
|---|---|---|
| `priority`, `severity`, `resolution`, `cf_*` | `update_bug_fields` (a `cf_*` field that holds a bug id — type 6, learned by name — takes a numeric bug id or an empty value; its target needs `summary`, and an unassessable value is refused with a fixed text) | `fields`, plus at least `summary` on every Bug ID custom field target (I8/I14) |
| `summary` | `update_bug_fields.summary` | `fields` |
| `url` | `update_bug_fields.url` | `fields` |
| `whiteboard` | `update_bug_fields.whiteboard` | `fields` |
| `version` | `update_bug_fields.version` (product-scoped vocabulary; Bugzilla validates the value) | `fields` |
| `target_milestone` | `update_bug_fields.target_milestone` (product-scoped vocabulary; Bugzilla validates the value) | `fields` |
| `keywords` (add/remove) | `update_bug_fields.keywords_add` / `keywords_remove` — parity with `create_bug`, which can already set them; the replace-all `set` variant stays withheld as a footgun | `fields` |
| `see_also` (add/remove) | `update_bug_fields.see_also_add` / `see_also_remove` (bug URLs) | `fields`, plus at least `summary` on every target the URL resolves to on THIS instance (I8/I14 — the same bar as dependency targets; foreign-tracker entries are unassessed) |
| `status` + `resolution` | `update_bug_status` | `status` |
| `dupe_of` | `mark_as_duplicate` | `status` |
| `assigned_to` | `assign_bug` | `assign` |
| `cc.add` | `add_cc_to_bug` | `cc` |
| `blocks` / `depends_on` (add/remove) | `update_bug_dependencies` | `deps` |
| `comment` | `add_comment`, plus the optional comment on the write tools that take one (update_bug_status, assign_bug, update_bug_fields, update_bug_dependencies, mark_as_duplicate, add_attachment — add_cc_to_bug does not) | `comment` (write tools: their own capability) |

Withheld, deliberately:

| REST param | why |
|---|---|
| `product`, `component` | the reclassification levers: they change which guard rules match *and* which Bugzilla groups apply server-side. If ever exposed, that wants its own design (and probably its own capability) — a follow-up issue, not this surface. |
| `groups` (add/remove) | directly edits the confidentiality boundary the guard exists to respect. |
| `is_cc_accessible`, `is_creator_accessible`, `comment_is_private` | confidentiality toggles, same reasoning. |
| `flags` | instance-specific approval workflows with high blast radius; own design if ever needed. |
| `alias` | global namespace, niche. |
| `deadline`, `estimated_time`, `remaining_time`, `work_time` | time tracking; no agent use case. |
| `qa_contact`, `reset_qa_contact`, `reset_assigned_to` | not requested; assignee handling stays with `assign_bug`. |
| `cc.remove` | not requested; CC handling stays additive via `add_cc_to_bug`. |
| `op_sys`, `platform` | not requested; trivially addable under `fields` later. |
| new-comment privacy (`comment.is_private` inside the `comment` object) | already handled (and pinned by tests) by `add_comment`'s `is_private` param; the privacy of EXISTING comments is the `comment_is_private` confidentiality toggle withheld above. |
| `ids` (batch update) | one bug per call, so the guard verdict stays exactly per-bug. |
| `keywords`/`see_also` `set` variant | replace-all from a possibly stale view silently wipes concurrent additions. |

On policy relevance: `keywords`, `summary` and `whiteboard` are
matcher-visible (rules can match on them), so writing them lets a caller
move a bug along matcher axes. That is not a new property — `severity`,
`priority` and `status` are matcher-visible and writable today. The bound,
stated precisely: it takes a `fields` grant on the bug's *current*
classification to touch it, so a write can never lift a bug out of a
`deny` — a deny grants nothing, and a denied bug cannot be written at
all. A `restrict` rule that grants `fields` is NOT bounded this way: if
its match criteria include a field `fields` can write
(`summary_contains`, `whiteboard_contains`, `keywords`, `severities`,
`priorities` — or `statuses` under a `status` grant), the rule is
self-defeating — one write rewrites the very field the rule matches on,
classification is never cached, and on the next call the bug falls
through to a later, more permissive rule or to `default_action`, opening
the capabilities the rule withheld. Operators must not grant `fields` in
a restrict rule whose match criteria are fields `fields` can write (the
warning is restated at the restrict examples in `examples/policy.toml`).
The opposite direction is reachable too, and one-way: a write CAN move a
bug INTO a rule that denies it (adding an embargo keyword under the
example policy, say), and because a denied bug is unwritable, that change
cannot be reverted through this server — only an operator with direct
Bugzilla access can undo it. Both directions are the price of `fields`
under a policy whose rules key on writable fields; grant it accordingly.

Semantics kept deliberately narrow: add/remove only, never replace-all;
empty strings are ignored, as for the pre-existing params — clearing a
field (e.g. blanking the whiteboard) stays unsupported until someone needs
it; one bug per call. The free-text values (`summary`, `whiteboard`,
`url`) never appear in the server log — only which fields a call touched
(presence/counts in the tool-entry trace; the audit stream's params
allowlist records them, and the see_also URL lists, as `_len`), and
Bugzilla's refusal text, which echoes them (`illegal_change` prints a
field's old and new values), is logged at `debug` only — see "Upstream
failures of the write tools".
`keywords_add`/`keywords_remove` and `target_milestone` are closed
instance vocabulary — the same class as the already-allowlisted
`keywords` and `version` — and are audit-recorded by value, so the
keyword that hid a bug is recoverable from the audit stream no matter
which tool wrote it.

## CLI (crates/bugwarden/src/config.rs)

clap derive `Cli`, with env fallbacks:

| flag | env | default | notes |
|---|---|---|---|
| --bugzilla-server | BUGZILLA_SERVER | required | base URL |
| --transport | MCP_TRANSPORT | http | http \| stdio (clap ValueEnum) |
| --host | MCP_HOST | 127.0.0.1 | http only |
| --port | MCP_PORT | 8000 | http only |
| --allowed-hosts | MCP_ALLOWED_HOSTS | — | http only; Host authorities served, comma-separated and repeatable (whitespace around commas trimmed), empty entries dropped so an empty value reads as unset; an unparsable entry is a startup error (see rmcp usage notes) |
| --api-key-header | MCP_API_KEY_HEADER | ApiKey | http per-request key header |
| --api-key | BUGZILLA_API_KEY | — | required for stdio unless --api-key-file provides it; warn-and-ignore for http (never a silent upgrade to server-held) |
| --api-key-file | BUGZILLA_API_KEY_FILE | — | file holding the key (container secret / systemd LoadCredential path); mutually exclusive with --api-key; over http selects server-held key mode (see Key custody) |
| --use-auth-header | BUGZILLA_USE_AUTH_HEADER | false | Bearer to Bugzilla instead of api_key query param |
| --read-only | MCP_READ_ONLY | false | tighten-only (I9) |
| --policy | BUGWARDEN_POLICY | — | path to guard policy TOML; the container image presets it to /etc/bugwarden/policy.toml, so that one artifact fails closed on a missing mount instead of defaulting to allow-all (tightening only, I9) |
| --audit-config | BUGWARDEN_AUDIT_CONFIG | — | path to audit configuration TOML, or the exact value `none` to disable the file (OTLP-only when an endpoint is set). Unset with no OTLP endpoint writes no stream; an endpoint with no file decision, or `none` with no endpoint, is a startup error |
| --insecure-no-auth | — (deliberately) | false | serve http with no bearer gate; refuses to start together with a token (see HTTP bearer authentication) |
| — | BUGWARDEN_HTTP_TOKEN | — | bearer token, write scope; environment only, never a flag |
| — | BUGWARDEN_HTTP_READ_TOKEN | — | bearer token, read scope; environment only, never a flag |

Startup validation: key custody is resolved by `Cli::resolve_key_custody`
inside `BugWarden::new` (see Key custody) — --api-key together with
--api-key-file, stdio without any key source, and an empty or unreadable
key file all exit with an error (the key-file errors name the path only,
I12); http with api_key => tracing::warn (ignored). `BugWarden::http_server_config`
(http only) refuses an `--allowed-hosts` / `MCP_ALLOWED_HOSTS` entry that
is not a hostname or `host:port` and emits one info line stating whether
Host validation is on or off (the list, when on — hosts only, I12).
main.rs adds: the http bearer gate, resolved FIRST of all (see HTTP
bearer authentication) so a token misconfiguration precedes every other
startup effect; for http, `Cli::checked_allowed_hosts` right after the
gate — `http_server_config` repeats it only after the identity preflight,
the OTLP probe and the audit sink, so this early call is what keeps an
unparsable Host entry from probing Bugzilla or creating the audit file
and its directory before it refuses; `select_sinks` (file path, `none`,
 OTLP endpoint) so the two ambiguous spellings refuse before any file or
 task exists; the audit document itself (`AuditConfig::load`) is parsed
 right after `select_sinks`, so a malformed file refuses before the
 identity preflight and the OTLP probe — opening the sink, which creates
 the directory and the file, stays where it is, after them (#329);
 a fileless sink that reaches wiring with no exporter attached
 refuses as well (#341) — unreachable through `select_sinks` today, which
 pairs OTLP-only with an exporter, so this is defense against a future wiring
 change rather than a reachable configuration; and http with no sink at all (`NoAudit`) => tracing::warn
 (remote tool calls leave no audit record).

## Audit stream (crates/bugwarden/src/audit.rs + the server.rs wrapper)

The operator-side record of what was asked and what the guard decided —
the counterpart of the client-side invisibility the invariants mandate.
Decisions, all deliberate:

- **One record per call (I15).** The hand-written `call_tool` owns the
  record; tools only enrich it through a per-request cell in the request
  extensions (verdict worst-wins merged, suppressed ids unioned). An
  unknown tool, a protocol error, or a missed enrichment that reaches
  the handler still yields exactly one record — a poorer record is
  possible, an audit gap is not. Since #319 that holds for a stdio call
  still running when the session ends as well: it is recorded with
  whatever verdict and upstream legs it had managed, `class: error`
  (its definition already covers abandonment, so no schema change),
  and no `response_bytes`. A drop guard in `call_tool` writes the
  record when the dispatch future is dropped before its own persist
  runs, and the signal path flushes the in-flight calls before
  exiting, since exiting never runs drops. The slot moves armed to
  writing to done on the normal path, or armed to flushed on an
  abandonment write; only the claim holder ever writes, so the
  three can never write twice. A flush that catches writing waits
  up to 2 s for done and then skips; past the deadline it writes
  nothing and counts one failure, surfaced by the shutdown warning
  — the normal persist (or its detached blocking write, which runs
  to completion after a drop mid-persist) still owns that record,
  and a steal that cannot unwrite would double it. A second flush
  finds nothing owed and writes nothing. File-best-effort,
  OTLP-lossy: guard and flush write synchronously to the file, while
  the export hand-off only queues into a collector already going
  away.
  A handler that PANICS is no exception since #253, and used to be one: the
  unwind is caught at the dispatch boundary, the request is answered with a
  JSON-RPC internal error carrying a fixed, content-free text, and the
  record is written like any other — `class: error` (its own definition
  already reads "upstream or internal error"), no `response_bytes` because
  there is no result to size, and whatever verdict the cell and whatever
  upstream legs the counters had collected before the panic. Those are kept,
  not cleared: the record describes what the call did, and a guard decision
  taken before the panic was taken. The process keeps serving; see "rmcp
  trap — a panicking handler answers nothing" below.
  The record is accepted by every configured sink before the response is
  returned (the file write is synchronous; the OTLP hand-off only queues).
  `initialize` is always recorded, with no configuration knob to turn it
  off; `list_tools` is not recorded in schema v2 — no event kind exists
  for a listing, deliberately, and the growth rule would permit adding one
  without a version bump. rmcp's pre-`call_tool` refusals (`-32022` /
  `-32602`) are another unrecorded class: they die in the blanket
  `Service` impl and never reach the handler (see "Pre-dispatch rmcp
  refusals are logged, not audited" under HTTP bearer authentication).
- **Boundary.** Records go to the sinks the operator named
  (`select_sinks`): the JSONL file (0600, parent 0700), an OTLP
  collector, both, or neither. Never stderr, never any MCP surface. When
  both run, the file write precedes the export, so the file never lacks a
  record the collector has. A configured collector is load-bearing, not a
  copy ("OTLP export", below). The schema has no field that could carry
  the API key or free-text bug content; client
  parameters pass a key allowlist (identifiers and routing/vocabulary
  fields by value, strings capped at 1024 chars) and every other key is
  recorded as `{"_len": N}` — presence and size, never content. KEY NAMES
  are bounded on that same 1024-char boundary at every depth (#220): an
  over-cap key never becomes a map key, it moves into the enclosing
  object's reserved `_overlong_keys` array as
  `{"prefix": <capped>, "key_chars": N, "value": …}`. An array, because as
  map keys two names sharing a 1024-char prefix collide last-wins, and a
  record that MISREPORTS which key was sent is worse for an audit trail
  than a large one — which is why #211 left keys uncapped rather than
  truncate them. The prefix, not a bare length, because which parameter
  was oversized is the diagnostic params are recorded for. A client key
  spelled `_overlong_keys` — or `_len`, the reduction marker itself
  (#241) — routes into the array too, at every depth, carrying its own
  true (short) `key_chars`, so neither reserved name is ever
  client-written: a marker meaning "content withheld" must not be
  forgeable by content. `request.tool` is bounded on that same boundary
  (#243), by plain truncation: a call the router will not serve is
  recorded before it is refused, so an unknown name is client text of any
  length, while routing, the fail-mode gate and `WRITE_TOOLS` keep
  matching the RAW name. Truncating is enough where a key needed
  relocating — one string cannot collide with a sibling the way two map
  keys sharing a prefix do — and no served name is near the cap, so no
  served record moves and the only names ever shortened are the ones that
  are not ours. `request.id` is truncated on that boundary too (#248):
  a JSON-RPC string id is client-chosen text of any length, and the cap
  is on the RECORD only — the reply still echoes the FULL id rmcp parsed
  off the frame. With it every client-chosen string a record carries is
  bounded: capped at 1024 characters, or, for `trace`, parsed to
  fixed-width hex ids.

  The server's own `tracing` lines answer to the same 1024-char bound
  (#240): every field formatting a client string goes through `Capped`,
  which shares one cut with `capped`, and `bug_info` and
  `update_bug_dependencies` log their id arrays as a count plus a head no
  longer than `MAX_ASSESS_IDS`. Same operator, same collector — a bound
  the record enforces and the handler's own `info!` line undoes is not a
  bound.

  Since #260 the bound no longer depends on the SITE. `tracing_fields`
  puts it where every line passes: the stderr layer's field formatter
  (`fmt::layer().fmt_fields(CappedFields)`) and `otel`'s diagnostics body
  visitor write each field's value through one character budget, so every
  field of every line is cut at `PARAM_VALUE_MAX_CHARS` — rmcp's own,
  which print the whole handshake, every client notification and a raw
  string request id, at whatever level and whatever `RUST_LOG` says. Each
  value is also escaped there (#266): tracing-subscriber 0.3 sanitizes
  `message` and `record_error` and nothing else, so a `%`-formatted field
  reached the terminal verbatim, and most of the client strings this
  codebase logged were `%` — a `query` of ESC `[2J` cleared the operator's
  screen. (The `?`-formatted ones — `group_by`, `resolution`, `priority`,
  `severity` — were already escaped by `str`'s own `Debug`, as rmcp's
  `?peer_info` is; its `%id` is not. Since #278 every field bugwarden
  NAMES for a client string is `?`, so `Capped` escapes those before the
  sink is reached. What still arrives raw is rmcp's `%id` and
  `%client_requested`, every `message`, and bugwarden's own `%` fields —
  `path`, `location`, `thread` and the startup `tool` — so the
  sink's escaping is load-bearing on `bugwarden::server` lines too, and
  not only on the library's.) The sink escapes every control character and
  every mandatory line break — the whole C0 range, DEL, the C1 range and
  U+2028/U+2029 — unconditionally, whatever the writer's ANSI-sanitization
  setting says: that setting exists so that TRUSTED sequences in a logged
  value pass through unchanged, and it is not a channel a client may
  inherit.

  That set is WIDER than `EscapeGuard`'s (#275), and the difference is a
  decision rather than a transcription slip. tracing-subscriber passes
  LF, CR, TAB, the C0 bytes outside its five, and U+2028/U+2029 through
  raw even in `message`, which is defensible for text a program wrote
  and not for text a client chose: a LINE is the unit an operator greps
  and a log shipper ships, so a `query` of `a` CR `b` TAB `c` LF
  followed by a hand-written timestamp put a second, well-formed
  `INFO bugwarden::server:` line on stderr that no reader could tell
  from one the server wrote. U+2028 and U+2029 forge that line for a
  consumer that splits the way Python's `str.splitlines`,
  `java.util.Scanner` and ECMA-262 do, which stderr itself does not:
  measured through the built binary before this arm widened, a `query`
  of `a` LS followed by that timestamp left stderr 11 LF-separated lines
  and 12 `splitlines` pieces, the forged one standing alone in the
  second count. A client field can no longer end a line, return a
  terminal to column zero, or open a column in a field-separated log.

  Where the set STOPS is a rule rather than the reach of the last defect
  reported. UAX #14 makes exactly seven characters mandatory breaks —
  LF, VT, FF, CR, NEL, LS and PS — and every one but LS and PS already
  sits inside C0 or C1. So "every control character, plus LS and PS"
  covers every mandatory break with room to spare, and — unlike a list
  grown one reported byte at a time — it is a set the next reader can
  restate from a standard instead of from this paragraph.

  Spellings. LF, CR and TAB are written `\n`, `\r` and `\t`, which is how
  `str`'s own `Debug` writes them, so for those three — and only those
  three — a `?` field and a `%` field carrying the same value put
  identical bytes on the line. `Debug` writes `\0` for NUL and `\u{..}`
  for the rest, so the two shapes disagree over the other 30 characters of
  C0 and DEL; that parity was never on offer and is not claimed anywhere.
  Since #278 the disagreement is legible rather than latent, and it marks
  the SIGIL rather than the writer: `\u{1b}` is what `Debug` wrote — on a
  client field of ours, on an `error=` field since #288, and equally on
  rmcp's `?peer_info` — while `\x1b` is what the sink wrote, on rmcp's
  `%id` and on bugwarden's own remaining `%` fields (`path`, `location`,
  `thread`) alike. Whoever owns the field, a reader that unescapes has to
  handle both families. Everything else is written the way
  `EscapeGuard` writes the part the two sets share: `\xNN` for the five
  single characters it covers (ESC, BEL, BS, FF and DEL), `\u{..}` for
  the whole C1 range, and that same `\u{..}` for LS and PS. One field's
  escapes stay one family.
  Both halves of the divergence are pinned by unit tests,
  tracing-subscriber's own rendering included, so a later "make it match
  tracing-subscriber" cleanup has to argue with a test rather than delete
  a comment.

  The rendering is NOT injective, and never was: a client that sends the
  two characters `\` and `n` renders byte for byte as an escaped LF
  does. A consumer that UNESCAPES a bugwarden line therefore hands the
  forgery back to itself. Nothing this repo ships unescapes one, and the
  property predates #275 — `\x1b` and everything `str`'s `Debug`
  writes have always had it — but a downstream tool that "renders
  escapes for readability" is the way to reopen this.

  The cap is also per FIELD of a line and says nothing about how many
  LINES a client can cause: rmcp logs every notification at `info`, so
  300 `notifications/progress` still produce 301 lines, each bounded.

  Where a value ENDS is a different bound, and the sink cannot state it:
  it sees rendered characters and cannot tell a space the client wrote
  from one a field separator put there. A `%` field states it nowhere
  either (#278). Twelve of this codebase's tracing fields were
  `%Capped(..)`, which writes the value bare, so a `query` of `evil
  status=HACKED limit=999` rendered as `query=evil status=HACKED limit=999
  status=ALL …` and every reader that splits the line into fields — a
  shipper's key/value extractor, a `grep 'status=HACKED'`,
  `binary_tracing_caps`' own field helper — read a `status` the client
  chose.

  So the SITES state it. Every client string bugwarden names a field for
  is `?Capped(..)`: `Debug`, quoted, with `"` and `\` escaped inside, so
  `query="evil status=HACKED limit=999"` is one field whose end a reader
  can find and `query="a\"b"` is still one field. `Capped` has no
  `Display` impl for that reason — `%Capped(..)` is how the defect is
  written, and it no longer compiles.

  A quote only marks a boundary if it SURVIVES, and the sink cuts a field
  at 1024 rendered characters without knowing one is open. Left there, the
  fix would have moved the defect rather than closed it: a `query` of 1023
  plain characters, or of 128 U+2028 (eight rendered characters each),
  rendered as `query="` plus its text and no terminator, and a
  quote-honouring reader then ran on to the next unescaped `"` — the
  OPENING quote of the next client field — swallowed the server's own
  field between the two and read the client's text back as unquoted line
  content. With `status` sent as `x admin=true`, a key scan of the line
  lost `status` altogether and gained `admin`. Field SUPPRESSION was new:
  a bare value at least ended at the first space.

  So `Capped` carries a second bound of its own, on the RENDERED
  characters between its quotes: `CAPPED_DEBUG_MAX_CHARS`, eight under the
  sink's. Eight is what the widest shape a site wraps a `Capped` in costs
  — `Some("` and `")` are six, the quotes two — so `Some("` + 1016 + `")`
  is 1024 exactly and a bare `?Capped` field is 1018. The site can do this
  because the site knows the shape; the sink never can. `Capped` writes
  its own opening quote, spends the budget on WHOLE escapes (a
  half-written `\u{20` is neither the client's text nor a legal escape,
  and carrying on past a character that did not fit would reorder the
  value), and writes the closing quote. Nothing a `Capped` renders reaches
  the sink's budget, so no field of ours is ever cut open — on stderr or
  in the OTLP diagnostics body, which the same `Debug` feeds through the
  same writer.

  That makes the call-site wrapper LOAD-BEARING, which it had not been
  since #260. Between #260 and #278 the sink cut every field at one
  constant, so `%Capped(&p.query)` and `%p.query` rendered alike and
  removing a wrapper left `binary_tracing_caps` green — measured then. Now
  `?Capped(&p.query)` and `?p.query` part on a long value: the bare one is
  cut open at 1024, the wrapped one closes at 1018. So that suite measures
  the site again as well as the sink, and the wrapper has three reasons
  rather than two. `capped()` shares `Capped::as_str` and is the AUDIT
  RECORD's cut, which `audit_wiremock` measures and no sink touches.
  `bug_ids` needs a count-plus-head shape a sink that sees only rendered
  characters cannot synthesise. And the balanced quote is the site's
  alone.

  The prices, each measured through the built binary. The rendering moved,
  so an operator's `grep 'query=kernel'` is now `grep 'query="kernel"'`,
  and a reader that does NOT honour quotes is no better off than before:
  `grep 'status=HACKED'` still matches the line and a space-split still
  yields `status=HACKED` as a token. The guarantee is for readers that
  honour quotes. Our control characters are spelled by `str`'s own `Debug`
  before the sink sees them, `\u{1b}` where the sink would have written
  `\x1b`, which is why the #266 rows changed spelling rather than
  assertion. And a client field carries 1016 rendered characters of its
  own where a bare one carried 1024 — fewer of its own CHARACTERS whenever
  they escape, since the budget counts what is WRITTEN: 508 when every one
  is a quote or an LF, 169 when every one is ESC (which leaves two
  characters of the budget unspendable, no escape being that narrow), 127
  when every one is U+2028. Every one of those fields closes. The RECORD's
  cap is untouched: `capped()` reads `Capped::as_str`, which no sigil and
  no budget of the tracing path reaches.

  One residual stays, outside what a site of ours can close. rmcp's
  own `%` fields are bare — `%id`, a client-chosen string request id on
  every `response error` line, and the `%client_requested` on rmcp's copy
  of the unsupported-version line, which puts the whole forgery on the
  very next line of the same session (`debug!` since rmcp 3.3, so under a
  raised filter only) — so either can still carry text
  shaped like a later key/value pair. Those are rmcp's call sites; a sink
  of ours cannot quote them without quoting its own decoration too, and
  the sink's 1024 is what bounds them.

  The `error=` field next door is quoted like the #278 client strings:
  `error = ?QuotedError(&e)`. The text is UPSTREAM-authored, but not
  upstream-authored alone. `bugwarden-core`'s `check_error` copies
  Bugzilla's `message` field into the error verbatim, and Bugzilla echoes
  what the client sent — this repo's own fixture is `There is no version
  named '1.0' in the 'openSUSE' product.` for a `create_bug` whose
  `version` and `product` the client chose. So a forged key/value pair
  can ride back into one of these fields. `QuotedError` prints the
  error's Display (never Debug: anyhow's Debug is the chain) through the
  same `Capped` budget, quoted, so a reader that honours quotes finds
  the end the writer marked. Readers that do not honour quotes are no
  better off than before: `grep 'status=HACKED'` still matches the line.
The seven bug-update tools write that field on a `debug` line of their
own (`<tool>: upstream refusal text`), beside a `warn` line
(`<tool>: upstream refused`) whose fields are exactly `bug_id`,
`http_status` and `bugzilla_code` and which carries no text at all, so
the default filter reports the refusal without the content
`update_bug_fields` keeps out of the log (#323; `binary_tracing_caps`
pins both lines — the key set of the `warn` one, with the whole
default-filter stderr carrying neither the text nor the `debug` line,
and the `debug` one's quoted `error=` equal to the Display with no
`status` key beside it). The six read tools split the same way without
the hint (`read_refusal`: `<tool>: upstream request failed` at `warn`
with `http_status` and `bugzilla_code`, `<tool>: upstream failure text`
at `debug`; the `server_info` legs log per endpoint inside the client),
pinned by the in-crate capture test under "Testing". create_bug's single `warn` line is unchanged.

  The two lines a failed stdio handshake writes are bounded by a
  different means, because the cut above is the wrong instrument for
  them (#261): one of the two is no tracing event, so no sink reaches
  it, and on the other a per-field cut would still leave 1024 characters
  of the client's own frame in front of the operator, where the right
  number is none.
  rmcp's `ServerInitializeError` carries the client's whole first frame
  in its `Debug` AND — through
  `ExpectedInitializeRequest`'s `#[error("…: {0:?}")]` — in its
  Display, so logging it and returning it from `main` put that frame on
  stderr twice: once on the `serving error` line and once on the
  `Error:` line Rust prints for a returned `anyhow::Error`. Neither
  formats the error now. `serve_failure` (main.rs) maps the variant, and
  for `ExpectedInitializeRequest` the frame's JSON-RPC kind, to one of
  its own `&'static str`s, and that is the whole of what either line
  says about the failure. The kind, because it comes from the enum and
  is the diagnostic an operator needs; NOT the method name, because
  `ClientRequest::CustomRequest` holds a free-form `method: String` and
  rmcp's untagged deserialization routes every unrecognised method
  there, which would put client bytes back into the line. The frame
  kinds are matched in a nested `match` carrying no wildcard of its own,
  so a fifth `JsonRpcMessage` kind fails the build rather than falling
  into the outer wildcard, which is there for `ServerInitializeError`'s
  `#[non_exhaustive]` alone.

  Two failures are named by the CALLER instead, because the classifier
  cannot see them: this build's own frame-cap refusal and a genuine stdin
  I/O error both reach rmcp as a read error, rmcp turns every read error
  into `receive() -> None`, and `None` before the handshake is
  `ConnectionClosed` — the same variant as the peer walking away. The
  arm's own text stays the hangup sentence, and the reader's flags pick
  the others out: `over_cap` selects `OVER_CAP_CLOSE` (the same constant
  the post-handshake refusal bails with, so one refusal keeps one
  description on either side of `initialize`); a non-cap read error
  selects "the input stream failed before initialize" (#285). Nothing
  client-authored enters either line — an `io::ErrorKind` name would be
  server text, and is not used. Exit status stays 1, and the
  `probed && !over_cap && !io_failed` hangup arm (#267) still returns 0
  ahead of both.
- **The params caps bound content, not record size — and a total cap is a
  decided no** (#220). Array element and map entry counts are uncapped, so
  an allowlisted value's SHAPE can still make a large record; what bounds
  one is the transport's request cap — the POST body over http, one frame
  over stdio (`BoundedLines`, #234), 4 MiB at the floor — not the
  allowlist. Capping the
  params map's total serialized size instead is DECIDED AGAINST on the
  `tracestate` terms below: it bounds one field of a record nothing else
  bounds, so it advertises a guarantee it does not give, and it buys even
  that by dropping the legitimate identifiers of exactly the oversized
  calls an operator most needs to read. A cap on the key COUNT proves
  less still: it touches neither content nor length, and one giant key
  passes it. Reopening either needs a new argument, not a number.
- **Fail modes** (`fail_mode` in audit.toml): `open` keeps serving and
  accounts for the outage with an `audit_gap` record; `closed_writes_denials`
  refuses writes and every tool that consults the guard, whatever the guard
  decided (`UNGUARDED_READ_TOOLS` keep serving); `closed_all` refuses every
  call. Unset, the mode derives
  from the transport: stdio → `open` (availability for a single local
  user), http → `closed_all` (accountability for a fleet). A sink
  already in failure also gates matching calls BEFORE dispatch, so an
  outage cannot be farmed for unaudited upstream work.
- **Gate liveness (#327).** The pre-dispatch gate reads a lock-free atomic mirror of loss state plus a peek at pending export losses; the mutex-guarded count stays authoritative for gap reporting.
- **Refusals are not a fingerprint.** A fail-closed refusal reuses the
  tool's existing uniform failure text, chosen by tool name alone; a
  protocol error from the router stands unchanged (swapping it would
  create an outage-only distinguisher). Every routed tool must have a
  refusal mapping (tested against the full router). The same first line
  is what a bug-update tool answers when Bugzilla refuses it: an unhinted
  upstream failure and the gate refusal are byte-identical, and the
  post-dispatch swap strips a code-selected hint along with everything
  else (see "Upstream failures of the write tools").
  WHEN a refusal happens is no more a fingerprint than its text: gating
  `closed_writes_denials` on the guard's verdict (refuse a read only if it
  was denied, filtered or scrubbed) was removed because a client could read
  "something is hidden" off whether the refusal appeared, through I5, I3,
  I14 and its own `head`/`tail` windows. The gate is a function of the fail
  mode and the tool name, applied identically before dispatch and on the
  response path. Every tool is gated unless it is listed in
  `UNGUARDED_READ_TOOLS` — tools with no guard verdict to leak — and a test
  fails for a routed tool that has no class. That a refusal appears at all
  still shows the outage, as under `closed_all`; it does not show the guard.
  Do not reintroduce a verdict-conditional arm.
- **Record provenance.** `guard.policy_hash` is `sha256:<hex>` over the
  policy file bytes, so a record ties to the exact policy that produced
  it (`None` under the built-in default policy). stdio sessions are
  anchored by `<pid>-<startup epoch>`; http sessions by the id the
  transport minted — stamped into the request extensions by the
  `SessionManager` wrapper in `http_session`, never read from the
  `mcp-session-id` request header (issue #180) — with the remote address
  when the listener provides connect-info. The `initialize` record carries
  it too, so where a handshake happened the anchor joins to what it anchors.
  It is not promised to exist: a 2026-07-28 STDIO client may open with an
  ordinary request and never send `initialize` (rmcp serves that first
  message and keeps the connection), while the process-scoped id is stamped
  on every record regardless — a run of records sharing an id nothing
  anchors. Truthful rather than misleading: no other session holds that id,
  so those records are never gathered under the wrong one — they simply have
  nothing to join to. A handshake-free http request opens no session and
  its record carries no id, served or refused — discover and per-request
  `_meta`, not `initialize`. An `initialize` always mints a session
  (rmcp #1228), even one that named `2026-07-28`, so that anchor carries
  the minted id; grouping a handshake-free record is `remote` and nothing
  else. Over stdio the same lifecycle keeps the process-scoped id, which is
  minted rather than read off a request. The client on a per-request record
  is the one the request itself declared in `_meta`, absent when it declared
  none, and capped at 1024 characters like an audited parameter value.
- **Trace enrichment (issue #28).** When a tool call's `params._meta`
  carries a `traceparent` (SEP-414), its trace and span ids are copied
  into the record's `trace` field — the pre-dispatch fail-closed gate
  record included. Validation is strict: exactly the W3C version-00
  layout (55 bytes, `00-<32 lowercase hex>-<16 lowercase hex>-<2
  lowercase hex>`) with non-zero trace and span ids; `ff` and every
  future version are rejected (no lenient forward parsing — ids from a
  format revision the parser cannot fully validate are not stored), and
  anything malformed records nothing rather than something wrong. The
  value is client-controlled bytes headed for operator logs, so it is
  never logged anywhere, valid or not, and it never influences a guard
  decision or a response (I15) — enrichment is unconditional when
  auditing is on, with no configuration knob. The stored ids are
  unauthenticated client claims: any client can stamp any call with any
  well-formed ids — its own probes with an innocent service's ids, or
  unrelated calls with an id an operator is pivoting on — so they are
  correlation hints, never evidence; attribution rests on the record's
  session and client anchoring, not on `trace`. `tracestate` and `baggage`
  are deliberately not stored, and as of schema v2 that is DECIDED and
  PERMANENT rather than pending (#34): skipped, not capped. The schema has
  no field for either, `tracestate` is client free text and `baggage` is
  unbounded client key/values, and a capped copy would still be a
  client-writable free-text channel into an append-only operator file —
  I15's no-secrets guarantee is structural, and a length limit does not
  make it one. Reopening this needs a new argument, not a cap.
- **Response size accounting (issue #145).** `outcome.response_bytes`
  carries the serialized size of the result's `content` array, so the
  operator stream can quantify a compression win — or a bloat
  regression — per tool without reading payloads it must never hold. The
  array, NOT the enclosing `CallToolResult`: the SDK clears `resultType`
  for peers on an older revision, so sizing the object would make the
  number move with the negotiated protocol version rather than with the
  payload, and comparing sizes across calls is the entire point.
  `Option<u64>`, absent rather than zero where nothing was produced — a
  protocol error, and the pre-dispatch audit gate, which records its
  refusal before building it and must not spend a serialization sizing a
  fixed text. "Not measured" and "measured as empty" are different facts
  and the reader must be able to tell them apart. Optional and
  absent-when-unset, so the schema stayed v1 (the #29 shape); pre-#145
  lines were pinned as `GOLDEN_TOOL_CALL_PRE_RESPONSE_BYTES` and kept
  deserializing. That promise HELD THROUGH v1 AND WAS REVOKED AT v2: the
  `suppressed_count` split means a v2 reader rejects any v1 `tool_call`
  line carrying a `guard` object, pre-#145 and post-#145 alike, so the
  pinned constant and its test are gone and `GOLDEN_TOOL_CALL_V1` pins the
  rejection instead ("Schema v2", below). Backward only, then and now:
  `deny_unknown_fields` means a reader built before #145 REJECTS a
  post-#145 line outright, so "the schema stays v1" bought old files new
  readers, not old readers new files — the issue's "older readers ignore
  it" is wrong about this codebase's own parser.
  THE ISSUE'S SAFETY PREMISE IS ALSO WRONG and the docs must not repeat
  it. It claims "denial responses have constant size by construction". They
  do not, on two counts. The uniform text interpolates the caller's id
  (`Bug {id} is not accessible through this server`), so its length tracks
  that id's decimal width — harmless, the id is the caller's own and
  `request.params` already records it verbatim. More importantly the
  verdict does not bound the payload at all: `denied` is the WORST verdict
  of the call (worst-wins merge), so a multi-bug `bug_info` naming one
  denied id records `denied` over an envelope holding the bugs it did
  serve, and that record's size tracks those bodies. `download_attachment`
  refuses in three different texts, whose lengths do not all agree. So the
  honest statement is the simple one: the field sizes whatever was served,
  and no verdict makes it constant. That is acceptable because it is a count and
  never a byte of content, because the stream already carries
  the two suppression counts, `scan` and the ids, and because it reaches no MCP
  surface (I15) — the response itself is byte-identical with the field on
  or off (I3). It is, though, the first payload-derived value in the
  stream, so a deployment shipping records to a lower-trust tier should
  treat a size as it treats a count. Exported as the OTLP attribute
  `bugwarden.response_bytes` beside the verdict, absent when unmeasured,
  so a collector aggregates size per tool without parsing every body.
- **Upstream accounting (issue #118).** `upstream = {requests, status,
  latency_ms, bugzilla_code?}` is populated from `BugzillaClient::send`, the single point
  every request the client makes passes through, collected into a
  `bugwarden_core::client::UpstreamStats` that `call_tool` scopes around
  the whole dispatch (`with_upstream_stats`) and drains into the cell just
  before `take_upstream`. Instrumenting the handlers instead would
  systematically undercount: a handler cannot see the guard's per-id
  classify fetches, `resolve_caller`'s whoami, the search window's chunk
  scan (up to ten requests), `disclosable`'s I2 link padding,
  `create_bug`'s padding classify, or the custom field type lookups of
  `bug_history` and the two custom-field writes — all of which are
  requests the call really made and an operator really pays for. The scope is a
  `tokio::task_local`, which is why `bugwarden-core` names tokio as a
  direct dependency; that is a runtime edge core already had through
  reqwest, and it was preferred over threading a stats handle through
  every client and guard signature, which would have put an audit-shaped
  out-parameter across the whole public API of the portable domain crate
  to buy a coverage guarantee the compiler cannot actually make (it
  forces a value to be passed, not the right one). The known limit: a
  handler that moved work onto its own task with `tokio::spawn` would
  leave the scope and go uncounted. No handler spawns today, and the
  router walk's per-tool equality against wiremock's request log fences
  only half of it. An AWAITED spawn is caught: the mock logs a request
  before its response resolves, so the uncounted request is inside that
  tool's snapshot window and the two numbers disagree. A DETACHED one is
  not — nothing orders a fire-and-forget task's request against the
  snapshot, so the miscount drifts into the next tool's window or, on the
  walk's last tool, off the end of it, and the equality passes over a
  wrong count. Detached upstream work is a review rule, not a tested one.
  `requests` counts client dispatches, not wire requests: nothing
  overrides reqwest's default redirect policy, so up to ten hops inside
  one `send` are one request here. Three integers plus an optional code
  and nothing else, so no URL, header, body, error text or API key can
  reach a record through this path (I12). Absent, never zero, when the call contacted Bugzilla
  not at all — a local tool like `bug_url`, an unrouted name, a refusal
  answered from the request alone, the pre-dispatch gate. Absence is a
  measurement here (zero requests), the opposite side from
  `outcome.response_bytes`, whose absence means there was nothing to
  measure. `status` is the last request to complete, absent where that
  request produced no response at all (transport failure, timeout) rather
  than reporting an earlier request's status as the outcome; `latency_ms`
  sums each request from hand-off to the transport until its body has
  been read, because reading the body is time spent waiting on Bugzilla.
  `bugzilla_code` (issue #325) is Bugzilla's numeric error code from the
  last failure noted on the call, never its message text — absent when
  that failure carried no code, or when no failure was noted at all;
  absent, never null. Handlers note it on the audit cell as the failure
  happens (last failure wins); the wrapper drains it into the block only
  when the call contacted Bugzilla at all.
  Optional and absent-when-unset, so the schema stayed v1 and no golden
  shape moved when the block arrived — a backward promise revoked at v2
  with the other two ("Schema v2", below): a v1 `tool_call` line carrying
  a `guard` object no longer parses, whether or not it also carried
  `upstream`. Startup preflight runs outside any scope and is counted
  nowhere: it is not a tool call. Pinned at both levels: the core suite
  proves the scope counts only its own requests, that a refused connect
  is counted with `status` cleared to absent, and that `latency_ms`
  tracks a mounted response delay rather than any constant, while the
  server suite measures every routed tool's count against wiremock's own
  request log.
- **Outcome classes (issue #325).** `Refused` is a client-side refusal
  without an upstream failure: invalid arguments, a disabled or unrouted
  tool, the audit gate, or a guard/policy refusal — including refusals
  padded with successful upstream reads (the create pad, an unassessable
  custom field, an oversized attachment). `Error` is a Bugzilla or
  internal failure after contact, plus the protocol and panic errors that
  never reached a tool. A guard denial stays `ok`. Alert on `refused`
  for policy and client behavior, on `error` for upstream health.
- **Search-window drop accounting (issue #29).** A `bugs_quicksearch`
  record carries `guard.scan = {scanned, dropped}`: how many upstream rows
  the window scan examined and how many it dropped by verdict — without
  it, a search that silently withheld many denied rows is
  indistinguishable in the stream from one that withheld none. Pinned
  semantics follow what the scan actually classified: overshoot-region
  denials (past the requested window but inside the quantised chunk) are
  counted, deduped repeats and id-less rows are not (they never reach a
  verdict). The field is present on every served `bugs_quicksearch`
  call — a zero-limit call touches no upstream rows and records
  `{scanned: 0, dropped: 0}`, and a failed search records no scan (the
  error discards its partial accounting along with the window) — so on
  a served search, `dropped: 0` is a statement, not an omission;
  records from before the field existed deserialized with no scan
  (optional field, schema still v1) — a promise that held through v1 and
  was revoked at v2 along with the pre-#145 one, for the same reason
  ("Schema v2", below). The dropped IDS ride the existing suppressed-ids machinery —
  unioned into `guard.suppressed_ids` under the same `suppressed_ids`
  config switch, no second knob — while the counts in `scan` are recorded
  regardless of that switch. DELIBERATE verdict change: a search whose
  scan dropped rows now records `served_filtered` (through the worst-wins
  merge; previously such a call recorded `served`), because a search that
  withheld rows IS a filtered serve; a clean scan leaves the verdict
  untouched. Client-invisible by construction (I3): the response is built
  from the window's bugs alone, byte-identical with or without drops.
- **The `guard.rule` encoding (issue #67).** `Access` carries
  `rule: String`, never an `Option`, so every assessment names what
  decided it — the policy default included, under the literal `"default"`.
  That is deliberate, and strictly more informative than absence: it
  separates "the default decided this call" from "no single rule decided
  it", which one absent field cannot express. Beside the operator's own
  names the guard emits three further synthetic ones —
  `"min_bug_age_days"` (the age quarantine, before any rule runs),
  `"<rule>:unreadable-metadata"` (a GRANTING rule whose verdict hinged on
  metadata nobody could read, I4; an undecidable deny rule keeps its plain
  name, having denied for its own reason), and `"unavailable"` (the
  classification fetch never reached the bug). For a policy loaded from
  TOML, validation reserves those spellings against an operator choosing
  the same rule name (issue #84, below), so `rule` names what decided AND
  which kind of thing it was. Absence therefore carries exactly one
  meaning — no single rule decided the call: a refusal answered from the
  request alone, the pre-dispatch gate (the guard never ran), a search
  (the verdict is the window's, not one bug's), the create gate on either
  arm (it judges the request as a whole), an id with no matching
  `Access`, the attachment withhold
  together with its constant-cost bug-0 padding assessment, and a SERVE
  a rule-less note later UPGRADED to `served_filtered` — a suppression, a
  GUARD redaction, a dropping scan — since that note outranks the grant
  and the worst-wins merge clears the rule with it (a `list_attachments`
  call that dropped private metadata is the plain case: the default
  granted the bug, and the record still names no rule). "Upgraded" is
  load-bearing: a rule-less note arriving at EQUAL rank may only fill an
  empty slot, so it clears nothing. `bug_info`'s `summary_view` is that
  case — the projected bug's `served_filtered` verdict and its rule are
  recorded together, then `summary_view` is named on top — and its record
  keeps `summaries-only`. A `redacted_fields` entry therefore does not by
  itself imply an absent rule; being the note that MOVED the verdict does.
  ONE carve-out on top of all that: the client-requested presentation
  windows (`comments_window`, `history_window`, `attachment_window`) ride
  `redacted_fields` beside the guard's own markers but are not guard
  decisions at all — the CLIENT asked for fewer lines — so
  `AuditCell::note_redacted_client_window` upgrades the verdict and never
  touches the rule, not even on the strict upgrade where the ordinary
  merge would clear it. Clearing it there reported a call a rule did
  grant as rule-less (an attachment served under `allow-desktop` with
  `head_lines: 3` recorded no rule), losing the attribution over a
  presentation choice. It is `merge`'s own body under a `keep_rule` flag,
  so the carve-out cannot drift from the merge it carves out of, and it is
  order-independent: a guard note landing after it merges by the ordinary
  rules. The guard-driven notes sitting right beside it — the I5 comment
  suppression in `bug_comments`, which DOES upgrade — still clear,
  deliberately: a suppression IS a decision, just not one a single rule
  made. Accepted cost, and the reason this is not a schema bump: the
  emitted bytes change inside `v: 1` for a scenario that already existed —
  a windowing `bug_history` / `bug_comments` / `download_attachment` call
  that wrote no `rule` now writes one. No field is added, removed or
  renamed and no discriminator exists (`v`, `policy_hash` and the
  `initialize` record are all unchanged), so a `v: 1` corpus spanning this
  build carries both encodings and a pre-upgrade rule-less
  `served_filtered` record may still have been granted by a named rule.
  Going forward the disambiguator is `redacted_fields` holding only
  `*_window` names. Same treatment as #68 below. A tool the router never
  carried (I13) is not any of this: it records no `guard` object.
  Re-encoding a default decision AS absence was considered under #34 and
  DECIDED AGAINST, permanently: absence already means "no single rule
  decided" — the enumerated cases above — so the default-as-absence
  encoding would load a second, incompatible meaning onto the same
  silence, and no reader could separate them. Schema v2 records
  `"default"`, and this is not deferred to any later version.
- **The two suppression tallies (issue #68).** The cell keeps two tallies:
  a `BTreeSet` of bug ids the guard withheld (`note_suppressed` — read-path
  I14-scrubbed links judged against a verdict, scrubbed duplicate markers,
  verdict-dropped search rows; write-response blanks reach no verdict and
  stay out) and a plain counter of suppressed content that HAS no bug id
  (`note_suppressed_count` — private comments in `bug_comments` and
  `summarize_bug`, private attachment metadata in `list_attachments`).
  **Schema v2 ships each as its own field**, `suppressed_ids_count` and
  `suppressed_other_count`, and ships no total ("Schema v2", below).
  `suppressed_ids_count` is taken from the id SET, before the
  `suppressed_ids` config switch empties the emitted vector — deriving it
  from that vector would zero it exactly where it is the only signal left.
  v1 shipped their SUM in one `suppressed_count`, and before that their
  maximum, which is not a count of anything: a `summarize_bug` call that
  dropped three private comments while scrubbing two duplicate-marker ids
  recorded `3` beside a two-element id list, under-reporting by two and
  still validating. Both readings rest on the same property, which the
  split does not retire: the populations are disjoint by construction — both comment sites derive their marker ids from the
  comments that SURVIVED the private filter, so a dropped comment can
  never also contribute an id, and the attachment site names no ids at
  all; within the id set itself a `BTreeSet` dedupes the overlap between
  the search scan's dropped ids and the link ids scrubbed beside them.
  Disjointness is what makes the sum sound, so it is load-bearing rather
  than incidental: both harvest sites in `server.rs` carry a comment
  saying so, and the fixture behind the record tests plants a duplicate
  marker inside a PRIVATE comment — harvesting pre-filter would count
  that one comment in both tallies and over-report, which is strictly
  worse than the under-report being fixed.
  This matters because I3 forbids telling the CLIENT anything was
  withheld, so the audit stream is the only place the fact surfaces, and
  `suppressed_ids` is gated behind the `suppressed_ids` config switch
  while the counts always ship — a maximum could not be the authoritative
  number the field claimed to be.
  The max→sum correction was an ACCEPTED COST inside v1: no field was
  added or removed and the wire shape was unchanged, so it stayed schema
  v1 — but parseable is not comparable, and that change of MEANING inside
  v1 was undetectable from a record. That invisibility is precisely the
  argument for making the distinction STRUCTURAL at v2, and the paragraph
  below is now the history of a corpus, not a live hazard for new
  records. There is no discriminator: an event carries `v`, `ts`, `seq`
  and `session` only, `initialize` records the CLIENT's version and never
  bugwarden's build, `policy_hash` is unchanged unless the operator
  edited policy, and `suppressed_count >= len(suppressed_ids)` holds
  under both readings, so there is no structural tell either. A `v: 1`
  corpus spanning the upgrade therefore carries both readings under one
  version stamp, with the deployed BUILD as the boundary:
  `{suppressed_count: 3, suppressed_ids: [666, 667]}` reads as "3
  withheld" after and "at least 5 withheld" before. The safe reading of a
  pre-upgrade record is "at least `max(suppressed_count,
  len(suppressed_ids))`, possibly more"; a consumer that asserted
  equality between the two, or alerted on the inequality, changes
  behaviour on mixed calls — observable only where `suppressed_ids =
  true`, since with ids elided the two readings are indistinguishable. A
  version bump was considered and rejected: it would fork every reader
  over a record whose fields, names and types are identical, for a field
  already documented as authoritative — which a maximum never satisfied,
  making this a correction to the stated contract rather than a new one.
  The rule this relies on is that `v` tracks structure, not meaning; it
  is stated on `SCHEMA_VERSION` itself. Splitting the tallies into two
  fields was the cleaner end state all along, and it LANDED at schema v2
  (#34): the split is self-announcing where the sum was silent, because a
  v1 consumer reading `suppressed_count` now fails instead of quietly
  reading a number that means something else.

- **Schema v2 (issue #34).** `SCHEMA_VERSION = 2`. The number is a
  compatibility commitment, so what a shipped version may still grow is
  stated on `SCHEMA_VERSION` itself rather than argued per change.
  - **The growth rule.** Within one version a record may gain an OPTIONAL
    field that is absent when unset, AND the stream may gain a new RECORD
    KIND. Neither MAY redefine a field already shipping — an optional
    flag that changes what an existing field means is structurally
    additive and still forbidden, being #68's invisible meaning-shift
    again, and it moves the number. Past that the two are permitted
    together because they break in one direction: new readers read old
    files, old readers reject both alike (`deny_unknown_fields` for a
    field, an unknown `event` tag for a kind), and a consumer selecting
    `event == "tool_call"` is untouched by a kind it never asked for. Removing, renaming,
    REORDERING or retyping a field moves the number — reordering included,
    because serde_json emits declaration order, so the struct edit IS the
    wire-order decision. Widening a CLOSED VOCABULARY (`GapReason`,
    `Verdict`, …) moves it too and is not the additive case: an added
    field or kind is something a reader can decline to look at, while a
    new variant lands inside a field every reader of that kind already
    reads. Recorded consequence: a new kind does not force a v3, so #32's
    refusal record could be added without one.
  - **What v2 changed, and nothing else.** `guard.suppressed_count` split
    into `suppressed_ids_count` and `suppressed_other_count` (#68, above),
    and `client.work_context` reserved beside `client.principal`. No
    recording behaviour moved with it beyond the `into_guard_info`
    projection: no cap on a recorded field, no new source for one, no new
    kind implemented.
  - **No total field.** The parts ship, the sum does not. A stored total
    beside its own parts can desync, the total is addition a reader can
    do, and losing the shared field NAME is what makes the break loud
    rather than silent.
  - **`principal` and `work_context` are CONTRACTS, not values.** Both are
    documented by who may fill them — only a validator this server trusts,
    never anything self-declared, including anything a request carries in
    `_meta` — rather than as the `None` they hold, so authentication
    arriving is a value change and not a v3 over a slot already reserved
    for exactly it. They are two facts and one field cannot carry both:
    WHO called, and WHAT WORK the call was authorized under.
    `work_context` stays optional even once a verifier exists, because a
    fleet-level agent belongs to no work item; its absence therefore reads
    "reserved" today and "no work item" then, with the deployed build as
    the boundary, exactly as #68's correction did inside v1. Its format is
    deliberately unpinned — an RRID syntax written into the contract is
    one #32's validator would owe.
  - **Trust tiers are normative and live with the schema.** The table is
    in `audit.rs`'s module rustdoc, versioned with the schema and covered
    by the rustdoc gate. It rules on the fields that name a caller or
    join records to one, not on the server's own account of what it did
    (verdicts, counts, timings), which claims nothing about anybody; README carries a PROSE rendering and this file
    records the decision, because three copies of one table is how they
    drift. FOUR tiers, deliberately extending the three #34 asks for:
    `session.id` fits none of them cleanly. This server mints it, so it is
    not a client claim; it proves grouping and nothing about who was on
    the other end, so it is not a verified identity; and a caller cannot
    choose it (#180 stopped reading the `mcp-session-id` header), so it is
    stronger than a correlation hint. Calling it any of the three would
    have overstated or understated it.
  - **The v1 corpus break, scoped exactly.** A v2 reader REJECTS every v1
    `tool_call` line carrying a `guard` object: `deny_unknown_fields`
    refuses `suppressed_count`. Accepted, and load-bearing — a reader that
    took the line would have to invent a split for a number that cannot be
    split after the fact. It rejects NOTHING ELSE: v1 `initialize`,
    `audit_gap` and guard-less `tool_call` lines still parse, and parse
    carrying `v: 1`, because the reader does not dispatch on `v`. So "v1
    files are unreadable" is over-broad and "mostly compatible" is
    under-broad; a consumer holding a mixed corpus must split on `v`
    itself before assuming either version's semantics. Both halves are
    tested, so widening the break is a deliberate edit.
  - **Goldens across a bump.** Within a version the discipline is
    unchanged: an added field updates the golden and pins the prior bytes
    with a still-deserializes test, while an added kind has no prior
    bytes to pin and simply gains a golden of its own. Across a bump it INVERTS — the
    prior version's line stays pinned (`GOLDEN_TOOL_CALL_V1`) with a test
    proving it is REJECTED, and v1's two pre-change constants and their
    tests are deleted, their promise having expired with v1. New golden
    bytes are derived BY HAND from the old ones BEFORE the structs change,
    so a failure indicts the code; pasting serializer output into a golden
    can only enshrine whatever the code does, bug included.
  - **Retry duplicates: a documented property, no mechanism** (#34 §3(e)).
    A client that loses a response and re-issues the call does so under a
    new request id, and the re-issued call performs its upstream work
    again — so two records is the true account of what reached Bugzilla.
    Deduplicating would under-report real mutations, the one direction
    this stream must not err in. Recorded on `RequestInfo::id`: records
    are per-ATTEMPT, and `request.id` is a client-chosen correlation hint
    and never an identity.
- **Day counts must not be negative.** `Policy::validate` rejects a negative
  `global.min_bug_age_days`, and a negative `younger_than_days` on any rule,
  which the error names. A negative `younger_than_days` asks for a cutoff in
  the future, so the rule matched nothing, until the count was large enough
  for the subtraction to overflow: the matcher read an unrepresentable
  cutoff as "every bug is young", and the rule then matched every bug. Where
  that happened was set by the date library's range. A negative
  `min_bug_age_days` was inert, because the gate only runs for a positive
  count, and is refused so that one sign rule covers both. Refusing the sign
  at load leaves no such value to interpret.
- **Instants are `jiff::Timestamp` (#432).** chrono, which this replaced, is
  unmaintained (RUSTSEC-2026-0543) and stays in the dependency tree only
  through rmcp. These properties are relied on. Parsing: `creation_time` and
  the `new_since` / `changed_since` parameters go through jiff's ISO 8601
  parser, which requires an offset. Against chrono it is laxer in places (a
  missing seconds field, `+02`, a bracketed zone name) and stricter in
  others (more than nine fractional digits; on the parameters also
  surrounding whitespace and unpadded fields), and it reads second 60 as
  59. Bugzilla's `2014-09-23T19:12:17Z` is the shape that matters, and a
  `creation_time` that does not parse is unknown (I4). Range: years -9999
  to 9999, so `age_cutoff` is `None` for a cutoff outside it. Before the
  range the age quarantine denies and the matcher counts every bug as
  young; after it, which takes a negative count the loader refuses, the
  matcher matches nothing. Formats: the audit `ts` is `{:.3}` of the
  timestamp, which truncates to milliseconds and always prints three
  digits, and the query string sent to Bugzilla is unchanged from year 0000
  on (before it jiff's `%Y` writes `-001` where chrono wrote `-0001`).
- **Rule names the operator may not take (issue #84).** `Policy::validate`
  rejects a rule named `"default"`, `"min_bug_age_days"` or
  `"unavailable"`, a rule whose name ends in `":unreadable-metadata"`, a
  blank name, and two rules sharing one name. Those four spellings are
  exactly what the guard decides under on its own behalf — the first two
  and the suffix form from `Policy::classify`, `"unavailable"` from
  `Guard::assess` — and an audit record must identify what decided it.
  Without the reservation a log consumer counting default-decided calls by
  `rule == "default"` over-counted silently, a duplicate name said nothing
  about which of two rules decided, and a blank name identified nothing at
  all; I3 keeps that fact from the client, so the stream is the only place
  it can hold. This is the same startup-error class `validate` already
  applies to dead configuration (`operations = []`, a capability list on an
  allow/deny rule, a create-scoped restrict rule whose capabilities
  disagree with its scope). BOOT-BREAKING and accepted: a policy that
  started before now fails at startup with an error naming the rule — the
  correct direction, because the server refusing to run beats it writing
  ambiguous audit records. The comparison is EXACT, byte equality on the
  string that reaches the record: `"Default"`, `" default"` and
  `"unreadable-metadata"` (no colon) collide with nothing and stay legal,
  and over-rejecting them would break policies that never had the problem.
  Blank is the one check that is not about collision — `trim().is_empty()`,
  the same reading `global.identity_login` gets in the same function —
  because a name that identifies nothing is the one thing the field exists
  to prevent; its error is POSITIONAL (`rule #3 (name = "")`) since the
  name is exactly what cannot identify the rule there. Blankness is still
  judged bytewise, so `"embargo"` and `"embargo\u{200B}"` are two accepted
  names that any log viewer renders identically — the guarantee is
  byte-level, not human-reader-level, and nothing normalizes a name
  anywhere between `Rule::name` and the JSON record. That is deliberate:
  normalizing would break the exactness the collision checks rest on, and
  the policy file is the trust root, so a name only its author can
  distinguish is operator self-harm across no privilege boundary. The
  reservation is SINGLE-SOURCED rather than restated: `RULE_DEFAULT`,
  `RULE_MIN_BUG_AGE_DAYS`, `RULE_UNAVAILABLE` and
  `UNREADABLE_METADATA_SUFFIX` are consumed both by the emit sites
  (`Policy::classify`, and `Guard::assess` across the module boundary) and
  by `RESERVED_RULE_NAMES`, so renaming a decision renames what is
  reserved with it and the reservation cannot drift from what the engine
  writes into a record. The set is also CLOSED: no accepted name may end
  in the suffix and names are unique, so no generated
  `"<rule>:unreadable-metadata"` can ever equal a bare reserved name. The
  alternative, namespacing the synthetics in the record (a `rule_kind`
  field, or a prefix), was carried to #34 and REJECTED there, permanently:
  the SINGLE-SOURCED reservation above already disambiguates — the emit
  sites and `RESERVED_RULE_NAMES` read the same constants, so no operator
  name can collide with a synthetic one — and a second discriminator would
  be a separate thing that can drift from the reservation it duplicates.
  Schema v2 adds no `rule_kind`.

## OTLP export (crates/bugwarden/src/otel.rs)

Added 2026-08-18 (issue #31). Revised the same day: a configured collector
is a load-bearing audit sink, not a best-effort copy. Until then the audit
boundary read "the guard does not speak OTLP, does not export anything
itself"; that sentence is SUPERSEDED. The operator chooses the sinks
(`select_sinks`): the JSONL file, an OTLP collector, both, or neither.
Every configured sink is load-bearing — a failed export puts the sink into
failure exactly as a failed file write does, and the operator's
`fail_mode` decides what the server then does about tool calls. Only the
diagnostics stream stays best-effort. Off entirely unless an operator
names an endpoint.

- **Decision: export natively, do not only document it.** The original
  issue proposed a collector example alone, on the reasoning that shipping
  the file off-host is what makes it tamper-evident and that shipping is an
  operator task. Tailing still ships (`examples/otel-collector.yaml` carries
  both receivers) and is still the tamper-evidence path; native export
  answers the other half, which tailing cannot: a live stream, correlated
  with the client's trace ids (#28), from a process that already knows the
  verdict, the rule and the session. The two are complementary and the
  example runs both — the exported body IS the file line (or the line the
  file would have carried), so a consumer deduplicates on `session` plus
  `seq`.
- **Sink selection.** Turning the FILE off is an explicit act
  (`BUGWARDEN_AUDIT_CONFIG=none`, compared by exact bytes so `./none` is
  still a path), never an inference from absence. The four deployments
  are: both knobs unset → no audit trail and no audit gate; a file path
  alone → every pre-#31 deployment; a file path and an endpoint → both
  sinks, file first; `none` and an endpoint → OTLP-only, no filesystem
  touch. The two cells that could confuse absence with a choice are
  startup errors: an endpoint with no file decision, and `none` with no
  endpoint. An OTLP-only sink has no document, so `fail_mode` always
  derives from the transport.
- **What is exported.** One OTel log record per `AuditEvent` the sink
  persisted, plus the server's own `tracing` diagnostics; the two are told
  apart by the `bugwarden.stream` attribute (`audit` / `diagnostics`). A
  DIAGNOSTICS record's body is the event's message followed by its
  fields, built by `BodyVisitor`, and every value in it goes through the
  same character budget and the same escaping the stderr formatter
  applies (`tracing_fields`, #260/#266/#275): the collector is the same
  operator's stream, reached by the same uncapped rmcp lines, and a bound
  only the terminal has is not a bound. That budget touches the
  diagnostics body and nothing else. An
  audit record's body is the audit line VERBATIM — when a file is
  configured, the same bytes it holds, without the terminating newline and
  without the leading one a torn-line repair may have prefixed; a fileless
  sink exports the line it would have written — and its attributes are
  `bugwarden.event`, `.seq`, `.transport`, `.session.id`, and, on a
  `tool_call`, `.tool`, `.verdict` and `.rule`. Severity follows the KIND,
  not the verdict: `tool_call` and `initialize` are INFO, `audit_gap` is
  ERROR, because a gap is a loss of the record stream itself while a denial
  is the guard working. The verdict rides an attribute, where a consumer
  can filter on it. `trace_id`/`span_id` come from the record's `trace`
  field when the client sent a valid `traceparent`, so a guard decision
  joins the client trace that caused it; they are the same unauthenticated
  client claims the audit schema documents, correlation hints and never
  evidence. A DIAGNOSTICS body may carry client text the audit record's
  own allowlist (`RequestInfo::params`, see the audit schema) would have
  redacted — that allowlist is a property of the RECORD, not of the stream
  — so the collector is audit-sensitive and gets the handling the file
  gets, not the handling of an indifferent log sink.
- **Byte equality (I12).** `AuditSink::write_event` hands the exporter the
  exact slice it wrote (or would have written), after the file write and
  `sync_data` (when a file is configured) and while the sink lock is still
  held. That ordering is the whole design: when a file exists it is
  authoritative, so a record it never took exists nowhere else; export
  order equals `seq` order; the exported payload cannot drift from the
  file's because it is not re-serialized. `AuditExport` implementors must
  not block — the call is under the sink lock — and the OTLP one only
  queues. A record the queue will not take is REFUSED, never dropped.
- **Failure semantics: every configured sink is load-bearing.** A
  collector that is down, slow, or answering 503 marks
  `AuditExport::delivery_failing`, which `AuditSink::failing()` feeds into
  the same `FailMode` gate a failed file write does. Records accepted and
  then not delivered are counted in `take_lost` and surface as an
  `audit_gap` (reason `write_error`); a full queue or a shut-down pipeline
  refuses `accept` and the request path treats that as `AuditError::Export`.
  Delivery health is a latch — false from the first failed request until
  a successful AUDIT flush; a successful diagnostics flush does not
  reopen it — so the gate does not flap once per batch for the whole
  outage, and a log line getting through is not proof the audit sink
  works. Two queues keep the streams apart (2048 each): a log storm must
  not fill the audit queue and take the server down, and a dropped
  diagnostic must not stop the guard. The batch is bounded by count and
  by encoded bytes (512 records or 4 MiB of `encode_request` output,
  whichever closes first, 500 ms, a 10 s request timeout); the byte
  bound is checked first and the count-full batch splits by bytes the
  same way, in the live loops and in both shutdown tails, so a
  count-full batch averaging over 8KB still posts as several small
  posts; the byte bound is measured on the exact POST body, envelope
  and all, so a busy window of large records becomes several small
  posts and a single record larger than the bound still posts alone,
  losing at most what caused it (#326). A diagnostics byte split
  flushes pending audit first, keeping audit first, and an inner byte
  split breaks to the outer flush so one window stays bounded. A 413
  for a batch counts as delivered:
  the collector answered and refused this body, which is permanent
  for the body rather than an outage, so there is no `audit_gap`,
  no retry, and no health flip -- only a `debug!` line naming the
  count, never the body. A failed AUDIT batch is otherwise lost
  rather than retried (a retry queue is a second unbounded buffer
  in front of a collector that is already not answering) but never
  silently. The 4 MiB bound sits well under the collector default
  of 20 MiB, leaving 16 MiB of headroom; the example keeps the
  collector above it. Diagnostic
  drops are counted and the counter is logged when the total crosses a
  power of two — the diagnostic has to survive an outage that lasts, and
  one line per lost record would be its own denial of service. On a
  fileless sink the persist bar is acceptance onto the audit queue, not a
  durable write: a crash before the next flush, or a shutdown that hits
  the 5 s bound, loses the tail. That is the cost of turning the file
  off. A served call's response is still byte-identical with export on,
  off, or failing (I15); the refusals a closed fail mode produces are the
  audit machinery's own, uniform per tool. I9 is untouched: nothing here
  reaches the guard or loosens policy.
- **The queue bound is a COUNT, and what that costs in bytes (#235).**
  `QUEUE_CAPACITY` is 2048 RECORDS per stream, never a byte budget, and
  the in-flight batch is up to `MAX_BATCH` (512) more records outside
  the queue: the drain task holds the batch in a vector while
  `post_batch` awaits, for up to the 10 s timeout, alongside the encoded
  body the request holds — and `encode_request`'s nested
  length-prefixing holds two further copies of that batch's encoded bytes
  while it builds the body. A record is as large as the call it
  describes — `truncated()` caps each audited string at 1024 chars but
  caps neither array length nor map entry count, so one allowlisted
  parameter of legal SHAPE carries a whole request into one record. Over
  http the ceiling on that is `max_request_body_bytes` (4 MiB floor,
  64 MiB ceiling). At the floor that is ≈12 GiB per stream sustained
  (2048 queued + 512 batched + 512 encoded) and ≈16 GiB at the encoder's
  peak (three copies of the batch's bytes); at the ceiling, ≈192 GiB and
  ≈256 GiB. Over stdio the same `max_request_body_bytes` bounds a frame
  (`BoundedLines`, #234), so the per-stream figures are identical. The
  diagnostics queue is the same shape and not smaller, but since #260 it
  is no longer unsized by record, and the figures above are the AUDIT
  queue's alone. Every field of every diagnostic line is cut at 1024
  characters at the sink — rmcp's handshake, notification, request and
  parse-failure lines included — so a diagnostic record is at
  most its callsite's field count × 1024 characters plus its field names,
  `message` being one of those fields, and a character costs at most
  eight bytes once an escape expands it (`\u{2028}`, the widest the sink
  writes). A callsite's field count is fixed by
  the code that logs, so count × cap is a real byte bound there. The diagnostics queue still DROPS what
  it cannot hold, where the audit queue refuses and closes the fail-mode
  gate.
- **Decided-no: byte-bounding the queue (#235).** A byte budget (a
  `Semaphore` acquired per record in `accept`, released when the batch
  drops) would refuse audit records — and so close the gate for the whole
  server — after budget ÷ record size calls: sixteen 4 MiB records
  against a 64 MiB budget, where the count bound refuses only at a real
  backlog of 2048. That trades a memory bound for an availability one on
  a HEALTHY collector, and it would not even be exact — the encoded body
  an in-flight request holds is outside anything acquired per record. The
  count bound stays and the numbers above are its price; an operator
  whose collector stalls long enough to reach them has the larger
  problem, and the stream says so, through `audit_gap` for the audit
  records and the power-of-two drop line for the diagnostics. The
  numbers are large because a record is unbounded, and #220 decided
  against bounding one (a params-total cap) on the same terms —
  the large records are the calls an operator most needs. This bullet is
  about the AUDIT queue and the AUDIT record; the diagnostics record got
  its own size cap in #260 and reopens nothing here. It reopens if a cap
  on the audit record ever lands: count × cap is then a real byte bound
  for this queue too, and the availability trade above stops being the
  whole argument. Until then the decision stands as written.
- **The drop line carries a count and a reason and nothing else.** The
  reason is a closed vocabulary (`queue_full`, `network`, `http_status`,
  `shutdown`) for the same purpose `GapReason` is one: a free-text reason
  built from a transport error is exactly how an endpoint reaches a log
  line. The `reqwest::Error` of a failed export is discarded rather than
  logged, since it carries the request URL — the same rule
  `.without_url()` exists for. Nothing that holds the endpoint or the
  headers derives `Debug`; `Pipeline`'s is hand-written and content-free
  because `AuditSink`'s derived one would otherwise print it.
- **What secrecy this actually buys, stated exactly.** The two claims are
  not the same and were once written as if they were.
  - The HEADERS never reach anything but the wire. No code path formats
    them, no type prints them, no error names them (a malformed entry is
    refused by position), and reqwest's byte-level tracing — the one thing
    that would dump an `authorization:` header — is behind
    `ClientBuilder::connection_verbose`, which defaults to false and which
    this module never sets.
  - The ENDPOINT is not secret to stderr, and claiming otherwise was
    false. bugwarden itself never logs it, but at `RUST_LOG=debug` the
    HTTP stack does: `hyper_util`'s pool logs "pooling idle connection for
    <authority>" and `reqwest::connect` logs "starting new connection",
    each carrying scheme, host and port. Suppressing those from stderr was
    rejected — an operator debugging a collector that will not answer
    needs exactly those lines, and the Bugzilla endpoint is already
    printed at startup, so the authority is not the kind of thing this
    project hides. What IS guaranteed is that the endpoint never reaches
    the EXPORT, an audit record, or any line bugwarden writes itself.
- **Nothing the export emits is exported (the loop).** The diagnostics
  layer drops events whose target begins with `bugwarden::otel`,
  `reqwest`, `hyper` (which covers `hyper_util`), `rustls`, `h2` or
  `tower`. Without this, at debug level, one flush's pool and connect
  lines become records in the next batch, whose flush logs again: an idle
  server exports forever at the batch interval, and the authority above
  goes on the wire with it. Measured, not theorised — the test asserts
  that an idle server's export count stops moving.
  Two subtleties make this more than a target list. First, `reqwest` and
  `hyper` log through the `log` crate, and `tracing-log`'s bridge (which
  `SubscriberInitExt::init` installs) gives those events the literal
  target `"log"` and demotes the real one to a `log.target` FIELD — so the
  check reads that field where it exists, and a check on metadata alone
  silently catches nothing. Second, the cost is accepted rather than
  avoided: those same targets carry the BUGZILLA client's HTTP
  diagnostics, which therefore stop being exported too. They still reach
  stderr, and no filter available at the layer can tell one client's
  events from the other's — they are the same crates on the same targets.
- **Configuration: the standard variables, and only those.** Endpoint,
  headers, protocol and service name come from
  `OTEL_EXPORTER_OTLP_ENDPOINT`, `_HEADERS`, `_PROTOCOL` and
  `OTEL_SERVICE_NAME`. No command-line option exists, which matches the
  container env-first convention (#104/#32) and, for `_HEADERS`, is the
  same reasoning as the http bearer tokens: an option would publish the
  credential through `ps` (I12). An unset OR EMPTY endpoint turns the
  feature off completely — no task, no thread, no layer, no request — and
  the protocol is therefore validated only once an endpoint exists, so a
  fleet-wide `OTEL_*` environment cannot refuse to start a deployment that
  exports nothing. `http/protobuf` is the one accepted protocol and every
  other value is a startup error naming the variable; gRPC is deliberately
  absent, which is what keeps the export on the rustls/reqwest stack the
  Bugzilla client already resolves. The export client follows no HTTP
  redirects: a 3xx would forward the audit body and any non-Authorization
  collector credential to a host the operator did not name. `_HEADERS`
  values are taken VERBATIM:
  the OTLP specification describes them as percent-encoded, and decoding
  would silently rewrite any credential containing a `%`, which is worse
  than not implementing an encoding no collector requires. A malformed
  entry is refused by POSITION, never by content, because a mispasted
  credential is precisely what lands in the wrong position.
- **Startup and shutdown ordering.** The environment is resolved before the
  subscriber is installed (parsing starts nothing, and an unusable protocol
  must abort before records exist). `select_sinks` runs next, still before
  any network or filesystem work, so the two ambiguous spellings refuse
  without opening a file or spawning a task. The exporter task and its
  delivery probe run AFTER the identity preflight and BEFORE the audit
  file is created: a collector that will not take records refuses to start
  without leaving a file behind (five attempts, `n × 500 ms` backoff,
  posting one real diagnostics record — not an empty request some
  collectors accept blindly, and not a fake audit event the schema does
  not have; a 413 to that probe fails fast on the first attempt with a
  limit message, since the limit sits below one small record). The
  diagnostics layer is installed at subscriber time but
  reads an empty slot until the pipeline starts, so events emitted during
  startup reach stderr and not the collector. At shutdown the queue is
  flushed best-effort under a 5 s bound; over http that runs after
  graceful shutdown, i.e. after the SIGINT/SIGTERM that triggered it, and
  the flush is reached even when the transport returned an error. Over
  stdio a signal cannot return from `main` (the stdin read is
  uncancellable, issue #114), so those arms flush and then
  `process::exit(0)` rather than skipping a load-bearing collector.
- **Dependency decision: hand-written encoder over the OpenTelemetry SDK.**
  The SDK route (`opentelemetry` + `opentelemetry_sdk` +
  `opentelemetry-otlp` + `opentelemetry-appender-tracing`, 0.32) was
  resolved, built and run before being rejected. Three findings, in order
  of weight. (1) Its `BatchLogProcessor` drives the export from a dedicated
  OS thread with `futures_executor::block_on`, so the async reqwest client
  panics on the first export with "there is no reactor running, must be
  called from the context of a Tokio 1.x runtime" and the processor is dead
  for the process lifetime; the supported combination is
  `reqwest-blocking-client`, i.e. a SECOND internal Tokio runtime and
  thread inside a process that already has one. (2)
  `opentelemetry-appender-tracing` 0.32 does not honour the telemetry
  suppression the SDK sets around its own export path, so the SDK's
  internal `otel_error!` diagnostics — emitted through `tracing` on every
  failed batch — are picked up by the appender and queued for export,
  making a failing exporter its own source of records to export. (3) It
  cannot produce the drop accounting this design asks for: `on_emit`
  returns nothing, so a full queue is invisible to the caller, and the
  processor logs the transport error itself, with the endpoint URL at debug
  level. Against that, the whole OTLP logs schema this module needs is one
  request message, four nested messages and a varint writer, and going
  without adds ZERO crates to the SHIPPED BINARY for a security-guard
  product — the SDK route added 17 (`prost` and `prost-derive`,
  `opentelemetry-proto`, and their own transitive tail), proc macros among
  them. The runtime dependency graph is unchanged by this feature.
  `Cargo.lock` and `cargo deny`'s scope are NOT: the tests take `prost` as a
  DEV-dependency (issue #201), four lock entries — `prost`, `prost-derive`,
  `itertools`, `either` — under already-allowed licenses, adding no new
  duplicate and no normal edge. The cost is owned protobuf encoding, which
  the unit tests pin field by field and the integration tests decode off the
  wire. That dev-dependency is what makes those unit tests an oracle rather
  than a mirror: their hand-written extractor shares its author's reading of
  the encoding spec with the encoder, and selects fields by number alone, so
  it cannot see a wrong wire type, a duplicated or undeclared field, or a
  non-canonical varint — and a wrong length prefix is not an error at the
  collector, it is a record dropped in silence. No `.proto`, build script or
  protoc: the messages are transcribed as `prost::Message` derives in the
  test module.
- **Invariants.** I15 is untouched: the pipeline is reachable through no
  MCP tool, resource or prompt, and no client can turn it on, off, or
  inspect it. I9 is untouched: nothing here reaches the guard or loosens
  policy. A served call's response is byte-identical with export on, off,
  or failing (I15); the refusals a closed fail mode produces are the audit
  gate's, uniform per tool. I12 gains the export headers as secret material
  of the kind the invariant already names; the endpoint is the weaker bar
  stated under "What secrecy this actually buys".

## rmcp 3.12 usage notes

Reference source is the rmcp this workspace pins, unpacked in the local
registry: `~/.cargo/registry/src/*/rmcp-3.12.0/` — today's version, and the
directory holding the `rmcp` package's `manifest_path` in `cargo metadata
--format-version 1` on any day, so it follows `Cargo.lock` rather than a copy
of it and is by construction the source this build compiles against. Every rmcp
path cited below is relative to that tree's `src/`. The modules these notes rest
on: `transport/streamable_http_server/tower.rs` (the transport config and both
routing traps), `handler/server/router/tool.rs` (`ToolRouter`, incl.
`remove_route` / `has_route` — I13), `model.rs` and `model/serde_impl.rs`
(`InitializeResult`, the `_meta` strip), `service.rs` (the serve loop); the
`#[tool_router]` / `#[tool_handler]` expansions are in the sibling
`rmcp-macros-3.12.0` tree. The published crate carries no `examples/` — those
live upstream at the `rmcp-v3.12.0` tag — but for how this server is actually
wired, `server.rs` and `main.rs` are the reference.

- `rmcp = { version = "3.6", features = ["server", "macros", "transport-io", "transport-streamable-http-server"] }`
  — `3.6` because `DiscoverAnswering::framed` calls
  `AsyncRwTransport::with_max_line_length`, which 3.6 (#1049) introduced,
  and nothing 3.7 or 3.8 added over 3.6 is compiled into this crate: 3.7
  touched only the OAuth client (`auth`, GHSA-5p52-q7pq-9fq2) and the
  reqwest client's 401/403 handling (#1341), 3.8 only the streamable HTTP
  client's 429/5xx status errors (#1386) and SSE reconnect stop (#1363),
  none of which this crate's features build. 3.9 is the RUSTSEC-2026-0462
  fix (unbounded Streamable HTTP client response buffering, now 16 MiB /
  64 KiB caps): the client, auth and child-process parts it changes are
  not built here either; of the server parts it does build, discover-session
  rejection, the serialize-contract `outputSchema` generator, media-type
  matching and `Mcp-Param` rejection change no served shape (full suite
  green on a 3.9 lock with no test touched), the skills extension stays
  undeclared, and of the stamped notes below only the inline-version
  flag's mechanism moved. Built here as well: stateful session workers now
  follow `config.cancellation_token` (#1427,
  `transport/streamable_http_server/tower.rs`), which does change what a
  client is served around a shutdown and which that suite cannot see, its
  http shutdown rows asserting a clean exit and bugwarden's own log line;
  the note on the token below has the measurements. The in-band `-32600`
  for a protocol-error frame is queued, so a cancelled `receive` no longer
  loses it (#1370, `transport/async_rw.rs`), a case no test here forces.
  And two `Deserialize` fixes in `model.rs` (#1405, #1383) touch types
  this server never deserializes. 3.10 changes no code the shipped binary
  builds:
  its doc comments aside, it adds a `skills-fs` catalog behind a feature
  left off and fixes the client's `x-mcp-header` validation (#1428,
  `client-side-sse` — built into this crate's test targets by the
  dev-dependency's `transport-streamable-http-client-reqwest`, never into
  a release build).
- Protocol revisions: `SUPPORTED_PROTOCOL_VERSIONS` (server.rs) lists what
  this build serves and `supported_protocol_versions()` returns it, narrowing
  the SDK default of every revision it knows. What that override bounds is
  precisely which **declared** revisions `initialize`, per-request `_meta` and
  `server/discover` may agree to; it does not decide which request *lifecycle*
  the transport routes to (see the `_meta`-shape trap below). Over stdio since
  #267 the probe is answered by `DiscoverAnswering`, which reads the constant
  itself — `the_wrapper_reads_the_list_the_handler_advertises` pins the two
  equal. `2026-07-28` is SERVED as of issue #34 stage 2: its handshake-free
  requests carry the calling client in their own `_meta`, which `client_of`
  reads, so a record on that path names the caller or names nobody. Adoption
  ADDED it — `2024-11-05` through `2025-11-25` keep their handshakes and their
  sessions — so the two lifecycles are served side by side and
  `DEFAULT_PROTOCOL_VERSION` stays `2025-11-25`, the revision rmcp names
  `LATEST_WITH_INITIALIZE` (since 3.5). What rmcp's own negotiation
  substitutes for a fallback that has no handshake is the newest
  handshake-era entry of `supported_protocol_versions()` — this build's
  list, equal to
  `KNOWN_VERSIONS` today, with nothing enforcing that.
  `advertised_protocol_versions_are_the_ones_this_build_serves` pins the
  constant to the newest handshake-era revision in `KNOWN_VERSIONS`: a
  deliberate choice, not an SDK requirement (it honours any handshake-era
  fallback), so a bump that teaches the SDK a newer one fails the test
  instead of leaving the pin silently behind.
  **An `initialize` request selects legacy semantics whatever version it
  names** (rmcp #1228): the handshake exists only in the revisions before
  `2026-07-28`, so a client naming that revision or later is answered with
  this build's newest handshake-era version (`DEFAULT_PROTOCOL_VERSION`).
  Modern clients reach `2026-07-28` through `server/discover` / per-request
  `_meta`, not through `initialize`.
  One consequence worth stating because nothing enforces it: rmcp's
  `KNOWN_VERSIONS` now equals this list, so there is no known-but-unserved
  revision left to test the fallback with, and the negotiation tests use a
  fabricated `"9999-01-01"` instead.
  The hand-written `initialize` echoes a requested handshake-era revision
  this build serves and keeps the server default otherwise — matching the
  SDK's `negotiate_protocol_version` (`service/server.rs`), which rmcp 3.3
  wraps as `ServerHandler::negotiate_initialize`. The override does not
  call it and agrees with it only while `DEFAULT_PROTOCOL_VERSION` is
  itself handshake-era, so re-read both on an rmcp bump (on 3.10 the
  SDK's predicate is `ProtocolVersion::has_initialize`, lexically
  `< 2026-07-28` — the comparison the override spells out — and a
  fallback without a handshake is replaced by the newest handshake-era
  entry of `supported_protocol_versions()`). It records
  the negotiated revision, never the requested one. The SDK then
  negotiates again on the FIRST handshake using the handler's answer as
  its fallback (`service/server.rs`; `NegotiatingStatelessHttpService` in
  `tower.rs` for the stateless path, which `initialize` no longer takes).
  It also **stores** the negotiated revision in `peer_info`, which is not
  the same statement: that second negotiation still runs only on the
  first handshake, while a second `initialize` mid-session reaches this
  handler through `serve_inner` with no correction after it and no
  re-init gate before it — so storing the request verbatim would let a
  client set its own session's `RequestContext::protocol_version()` to a
  revision this build refuses, to a string no revision has ever had
  (`ProtocolVersion` deserializes unknown values through, and every rmcp
  version comparison is lexical, so `"9999-01-01"` outranks all of them),
  or to `2026-07-28` itself, which this build serves but not over a
  session. Both transports now mint a session for every `initialize`, so
  that store is reachable over http too. The handler is gate-agnostic
  about a future re-init gate: if a future rmcp refuses or drops a second
  `initialize`, it is simply never reached and stores nothing. Its TEST
  is not — that test asserts the second `initialize` is answered, so a
  bump gating re-init fails it loudly, and it should then be re-scoped or
  retired rather than taught to accept a refusal. `get_info` pins
  `DEFAULT_PROTOCOL_VERSION` rather than inheriting `ProtocolVersion::default()`,
  which moves with the SDK — and did, in rmcp 3.5 (#1105), to `2026-07-28`,
  a revision with no handshake. The first handshake's wire answer would
  survive inheriting it, because the SDK re-runs `negotiate_protocol_version`
  over the handler's result (`service/server.rs:699`; over http too, through
  `serve_server`). What the pin alone keeps handshake-era is this handler's
  OWN answer — the revision the `initialize` record names, and the reply to
  a second mid-session `initialize`, which nothing corrects. From that
  release the test pinning `get_info`'s answer stopped being vacuous.
- **rmcp trap — `Implementation::from_build_env()` names the SDK, not this
  crate.** It expands `env!("CARGO_CRATE_NAME")` / `env!("CARGO_PKG_VERSION")`
  *inside rmcp*, so a server built on it introduces itself as `rmcp` at the
  SDK's version. It is not opt-in: `ServerConfig::new()` (i.e.
  `InitializeResult::new`, model.rs) seeds `server_info` with it, and
  `Implementation::default()` is that same constructor — so `get_info`
  starts from the SDK's identity every time and only the explicit
  `.with_server_info(server_identity())` displaces it. Dropping that one
  call silently restores the SDK's answer, which is why a test asserts the
  identity rather than a review. bugwarden builds `server_identity()` from
  its own `CARGO_PKG_*` (`SERVER_NAME` / `SERVER_VERSION`, server.rs) via
  `Implementation::new`; the struct-literal form is unavailable anyway, the
  type being `#[non_exhaustive]`. `mcp_server_info` reports those same two
  constants — the handshake and the tool must never name two different
  servers — and the identity is also read back off a served session, which
  pins that it survives serialization into `ServerPeerInfo.server_info`, a
  field that is `Option` on the client side. Same constructor as the
  placeholder `client_info` in the `_meta`-shape trap below, in the other
  direction: the SDK's build environment is not this build's identity
  (issue #53). `server/discover` is the second place a peer reads it, and
  it is answered with no handshake — so anything that gets past the http
  bearer gate learns the exact deployed version without a handshake and
  without an audit record, and over stdio or behind `--insecure-no-auth`
  anything that reaches the process at all does. Accepted deliberately:
  `serverInfo` is a required field of `InitializeResult`, so withholding it
  is not protocol-legal, and the
  value being replaced was rmcp's own exact release — a dependency
  fingerprint, which is not the smaller disclosure. The same trap has a
  non-MCP twin, and it is not rmcp's: the `User-Agent` sent to Bugzilla
  must likewise be built in this crate rather than in the library that
  holds the HTTP client (issue #55, "Caller identity on the wire" above).
- **rmcp trap — the handshake-free lifecycle is chosen by `_meta` shape, not
  by `SUPPORTED_PROTOCOL_VERSIONS`.** In rmcp 3.12.0 `is_legacy_request`
  (`transport/streamable_http_server/tower.rs`) returns true — the session
  path — for **every** `initialize`, whatever `protocolVersion` it names
  and whatever `_meta` it carries (rmcp #1228: an initialize request
  selects legacy semantics; the version in its params never routes it
  stateless, and the handshake answers with a legacy version the server
  supports). For every other POST it calls `uses_legacy_lifecycle`
  (`service.rs`): false — the stateless path — when
  `uses_discover_lifecycle` is true **or** the request's revision is
  `2026-07-28` or newer. `uses_discover_lifecycle` is BOTH `_meta` keys
  present — `io.modelcontextprotocol/protocolVersion` and
  `…/clientCapabilities`
  (`missing_required_keys(&V_2026_07_28).is_empty()`). That helper is
  called with `V_2026_07_28` as the *schema* to check, not the request's
  declared revision, so **a pre-2026 non-`initialize` with both keys still
  hits the stateless path** (#204; re-verified on 3.12.0). Version
  otherwise comes from the `_meta` key, falling back to the
  `MCP-Protocol-Version` header and then `2025-03-26` — no longer from
  `initialize`'s `params.protocolVersion`, which the early return already
  handled. Re-read that predicate on every rmcp bump: it is
  version-specific, this description was already wrong once, and nothing
  fails when the prose goes stale. Two rmcp gates narrow it — the version
  key alone below `2026-07-28` takes the session path instead, and
  `handler/server.rs` refuses a per-request revision outside
  `supported_protocol_versions()` — but neither closes the both-keys
  shape, because neither covers a revision this build *does* serve sent
  with both keys. That still reaches `serve_negotiated_request_directly`,
  whose synthesised peer carries `client_info = Implementation::default()`
  — the SDK's own crate name and version. So the handler decides for
  itself, three ways (`lifecycle_of`, server.rs), on the revision the
  request DECLARES and never on the session's negotiated one: no
  declaration is the handshake lifecycle, `>= 2026-07-28` AND on
  `SUPPORTED_PROTOCOL_VERSIONS` is the per-request one, anything else is
  out of contract and refused by `call_tool` and `list_tools`
  (`mixed_lifecycle_refused`; the refusal is recorded with `client`
  absent).
  The `contains` half of the middle arm is defence in depth behind rmcp's own
  -32022 — every rmcp comparison is lexical, and a fabricated `"9999-01-01"`
  outranks every real revision.
  The refusal arm survives adoption precisely because the second routing shape
  does: a PRE-2026 revision with both keys still arrives with no `initialize`
  behind it. It is broader than the routing on purpose — such a declaration
  without `clientCapabilities` takes the session path — so it fires on requests
  that did complete a handshake too.
  **rmcp trap within the trap — `RequestContext::client_info()` is not a safe
  accessor.** It falls back to `peer_info().client_info` unless
  `peer.request_metadata_required()`, which rmcp 3.12.0 sets on exactly one path
  (`service/server.rs:660`, the stdio first-valid-non-`discover` case) and
  never over streamable http. Since #267 that stdio path no longer sees a
  `server/discover`: the transport answers it (`stdio::DiscoverAnswering`,
  next bullet) — and since #1248 rmcp itself answers a pre-init `discover`
  on a bootstrap peer without flipping the flag — so the flag flips only
  for a first non-`discover` request that itself carries both `_meta` keys
  at a served revision (#1322 answers the `_meta`-free and unserved shapes
  in-band and never reaches the flag). The pre-2026 shape `lifecycle_of`
  then refuses included, since `missing_required_keys` (`model/meta.rs:521-533`)
  never compares the revision declared against the one it validates for. So on
  the http handshake-free path that convenience accessor IS the placeholder,
  silently.
  `client_of` therefore reads `ctx.meta.client_info()` directly on the
  per-request arm and `peer.peer_info()` only on the handshake arm — never the
  accessor, never the peer on the per-request arm. `ctx.meta.client_info()`
  decodes all-or-nothing, so a half-declared identity records as nothing at
  all. Both recorded fields are capped at `PARAM_VALUE_MAX_CHARS`, the
  audited-parameter cap: per-request sourcing repeats a client-controlled
  string into every record where the handshake wrote it once per session.
  Grep misleads here:
  `message_has_per_request_protocol_version` tests presence alone, and inside
  the stateless arm that presence does pick a route — but nothing it decides
  gets a request INTO that arm; everywhere else it only feeds header
  validation. Over http `server/discover` is never answered from a session:
  only `serve_negotiated_request_directly` serves it, and it refuses every
  shape but a `_meta` carrying both keys at a revision this build serves. It
  answers `get_info` only and reaches no tool, guard or router. General rule:
  **no `_meta` key and no `Mcp-*` header may carry a security decision** — like
  `KNOWN_VERSIONS`, they are the SDK's vocabulary, not this build's contract.
  Two more things to re-check on an rmcp bump, both load-bearing for the
  handshake arm: that a POST naming `2026-07-28` in the `MCP-Protocol-Version`
  header ALONE, with no `_meta`, is still refused by the transport
  (`validate_request_protocol_version_meta`, -32602) — otherwise such a request
  reaches the handler looking like an ordinary in-session one while its peer
  never handshook — and that `request_metadata_required()` is still set on no
  http path. The first has a test
  (`a_header_only_2026_declaration_is_refused_by_the_transport`); the second
  has one for the discover POST only
  (`an_http_probe_never_commits_the_session_lifecycle`, #267) and none for the
  served per-request POST, which is why `client_of` never uses the convenience
  accessor.
- **rmcp trap — over stdio, a non-`discover` first request CHOOSES the lifecycle
  before it is answered.** `serve_server_with_ct_inner` (rmcp 3.12.0
  `service/server.rs:551-735`) reads the session's lifecycle off the first
  non-`ping`, non-`discover` frame with complete `_meta` at a served revision:
  that request is taken as a commitment to the handshake-free one, and
  `Peer::set_inline_protocol_version()` (`:660`) is called BEFORE the handler
  answers. That mark is a sticky `OnceLock<ProtocolVersion>` — no
  later `initialize` clears it (a later `initialize` succeeds and stores peer
  info, `handler/server.rs:388`, leaving it set), and both it and its reader are
  `pub(crate)`, so nothing in this build can reset it.
  `handler/server.rs:109-131` then refuses every subsequent request but
  `initialize` that carries no `_meta` with -32602. A probe used to be exactly
  such a frame, so a client that discovers and then opens an ordinary session
  found every call refused (#267): the reporter's Antigravity/Go SDK 1.7 chain
  (`mcp/client.go`: probe, retry on -32022 with a served revision, then legacy
  `initialize`) broke on ANY probe, served or refused. Worse, a probe rmcp
  itself refuses — no `_meta` at all — ended the PROCESS with
  `ExpectedInitializeRequest` after answering, logging the whole frame on the
  way out (#261). Since #1248 rmcp answers a pre-init `discover` on a bootstrap
  peer without flipping the flag, and since #1322 it answers a `_meta`-free or
  unserved request in-band and keeps waiting — so bare 3.12.0 no longer commits
  on a probe nor ends the process for a refused request. Since 3.6 the same
  is true of a frame that is not any one JSON-RPC shape (#1283): `method`
  beside `result` or `error`, those two together, or `method` with an `id`
  of `null`, is refused -32600 in-band with no id, where 3.5 read it as the
  nearest shape — a request with a float or null id was a NOTIFICATION,
  which before `initialize` ended the process (#261's path) and in-session
  was dropped — and an integral float id (`1.0`) is read as that integer
  (#1346). Pinned over the real pipes by
  `stdio_a_pre_initialize_float_id_request_is_refused_in_band_and_the_session_survives`
  and `stdio_an_in_session_frame_with_method_and_result_is_refused_not_served`,
  both of which fail on a 3.5 lock. What #1263
  changed is where that committing request runs: rmcp 3.2 answered it
  ahead of the serve loop, before reading another frame, and rmcp 3.4
  dispatches it inside the loop like any later request. So it now honours
  `notifications/cancelled` (no reply; its record is still written), can
  be answered after frames sent behind it, logs under the `serve_inner`
  span and gets rmcp's `response error` WARN on an error reply, and is
  abandoned when rmcp's 5 s drain runs out after stdin closes or an
  over-cap frame closes the transport — its upstream call can land with
  no reply and no record, the gap every later stdio call already had
  (#319). Since rmcp 3.6 (#1333) the drain's end also cancels every
  outstanding request's `RequestContext.ct`; the handler future itself is
  not dropped, this build's handlers read no `ct`, and the record is
  written after the dispatch returns, so that cancellation changes nothing
  here.
  **Decision:** a probe is a probe and must not pick a lifecycle, so over
  stdio it is answered by the transport
  ([`DiscoverAnswering`](../crates/bugwarden/src/stdio.rs), wrapped in `main`)
  and never reaches rmcp's picker. rmcp's first frame is then the first one that
  IS a commitment — `initialize` for a session, or a `_meta`-carrying request
  that sets the flag exactly as before. Every other frame passes through
  untouched, `ping` before `initialize` and the over-cap `None` from
  `BoundedLines` included — though a probe no longer moves rmcp past its
  pre-`initialize` loop, so a `ping` after one is answered `{}` there instead of
  refused -32601 by the per-request handler (`handler/server.rs:143-149`), where
  a probe used to leave it. The answer is QUEUED on the wrapper and driven by
  the next `receive`, never awaited inside one: rmcp polls `receive` as one arm
  of a `select!` (`service.rs:1480`) and drops that future whenever another arm
  wins, so an inline await loses the reply — and the probe with it — to any
  pipelined client (`a_pipelined_probe_is_answered_under_write_contention` and
  its binary twin; the inner transport survives the same cancellation only
  because it keeps its partial line in `line_buf`). **Deliberately unchanged:**
  the answer is rmcp's own default `discover` result, byte for byte —
  `the_wrapper_answers_what_rmcp_answered` serves the same server bare and diffs
  its replies over eleven `_meta` shapes on both paths, so an rmcp bump that
  changes its default `discover`, or anything it does between handler and wire
  (`handler/server.rs:308-328`), fails there. `resultType` is NOT stripped for a
  legacy declaration because `strip_result_type_for_legacy_peer`
  (`model.rs:5120`) has no `DiscoverResult` arm; no audit record, no guard, no
  router, as before; and rmcp keeps sole ownership of the per-request gate, so a
  `_meta`-free request on a handshake-free session is still refused. One refusal
  CODE moves: a MID-SESSION probe whose `_meta` is wrong two ways (an unserved
  revision AND a missing required key) now draws rmcp's -32602 instead of its
  -32022, because the wrapper keeps the pre-`initialize` order — keys first — on
  both paths; a `_meta` missing a required key declares no lifecycle worth
  reading a revision out of. And a probe rmcp refuses now refuses the REQUEST
  only: the session survives it. What every probe does move is where a hangup
  lands — rmcp is still waiting for its first committing frame, so a probe-only
  client's EOF returns `ServerInitializeError::ConnectionClosed` from `serve`
  where it used to return a live session. `main` reads that as the peer hangup
  it is and exits 0, as before #267, but only where
  `DiscoverAnswering::answered` says a probe was answered AND the frame cap is
  untripped AND the input stream did not fail (#285): an over-cap frame
  closes the transport the same way and stays a failure exit
  (`stdio_a_probe_then_an_over_cap_frame_still_exits_one`); a failed read
  does too (`stdio_a_pre_initialize_stdin_error_is_classified_as_failed`).
  Every other `ConnectionClosed` still exits 1, and
  `a_probe_only_client_hangs_up_cleanly` pins the code and the log line. HTTP
  needs none of this and gets none: `serve_negotiated_request_directly` answers
  a discover per POST and sets no flag, which
  `an_http_probe_never_commits_the_session_lifecycle` pins so an rmcp bump that
  changed it fails loudly.
- **rmcp trap — `mcp-session-id` is a validated header on only one of the two
  routes.** In rmcp 3.12.0 the session branch of `handle_post`
  (`transport/streamable_http_server/tower.rs`) checks the header against
  `has_session` before it routes on it, 404s an id it does not know, and
  since rmcp 3.6 (#1377) answers a session-less POST that is not
  `initialize` with 400 `Session ID is required` where 3.5 answered 422
  `Unexpected message` — before any handler, so unrecorded either way, as
  is the stateless branch's new 400/-32600 for a posted JSON-RPC response
  or error, which 3.5 accepted with a 202 (both pinned by
  `a_session_less_non_initialize_post_is_refused_400_before_any_handler`
  and `a_posted_json_rpc_response_on_the_stateless_path_is_refused_400`,
  which fail on a 3.5 lock). The #1283/#1346 shapes reach neither branch
  over http: `expect_json` (`server_side_http.rs`) refuses them 400 with a
  JSON-RPC error body — -32600 `Invalid request` for a JSON body that is no
  JSON-RPC shape (the id echoed when the body carries one), -32700 `Parse
  error` for a body that is no JSON at all. The
  stateless branch has no such check and `serve_negotiated_request_directly`
  injects the request Parts verbatim, so on that route the header is client
  free text. On `initialize` there is no header at all — rmcp mints the id
  after injecting the Parts and returns it on the *response*. Since rmcp
  3.5 (#1275, closing #1271) the SEP-2243 check runs on `initialize` before that id is
  minted: at an `MCP-Protocol-Version` header of `2026-07-28` or later, a
  supplied `Mcp-Method` that is not exactly one `initialize` draws the
  transport's -32020 — no session, no handler, no record
  (`an_initialize_whose_mcp_method_header_contradicts_its_body_mints_no_session`);
  a header-less `initialize`, which is what the rmcp client sends, is
  untouched. Sourcing the
  audit `session.id` from that header therefore did both wrong things at once
  (issue #180): the record that exists to anchor a session had no join key,
  and a stateless refusal could be filed under a live session's id. The id now
  rides a `TransportSessionId` request extension stamped by this build's own
  `SessionManager` wrapper (`http_session`), which is handed the minted id
  together with the owned message — the seam rmcp itself uses for
  `SessionRestoreMarker`, message extensions reaching `RequestContext`
  verbatim. Re-check both halves on every rmcp bump: that `SessionManager`
  still receives the message, and that the stateless branch still validates no
  session. Deliberate consequence: a stateless request records no session id
  even when the caller innocently echoed one, because a forgeable id is worse
  than none (#34). Since stage 2 that covers SERVED calls as well as refused
  ones — the hazard widened with the lifecycle, and the served half is the
  worse one, since those forged records would describe work that actually
  happened. Over stdio the same lifecycle keeps its id: it is minted from the
  process, not read off a request, so there is nothing to forge.
- `list_tools` names every `ListToolsResult` field: `result_type` is
  `COMPLETE`, and the SEP-2549 cache hints are gated on the request's
  revision. **rmcp trap — the version-shaped edits the SDK makes to a
  served result are stripping `resultType`, stripping cache hints for legacy
  peers, and filling missing cache hints.**
  In rmcp 3.12.0 `ServerResult::strip_result_type_for_legacy_peer` (`model.rs`)
  edits that one field for legacy peers, `strip_cache_hints_for_legacy_peer`
  (`model.rs`) drops `ttl_ms`/`cache_scope` for them even when the handler set
  them, and `fill_missing_cache_hints` (`model.rs`, since #1308) fills absent
  `ttl_ms`/`cache_scope` with `0`/`Private` for 2026-07-28+ peers; the same
  `handle_request` version-gates other things (`InputRequiredResult`, the
  SEP-2164 error-code swap, ping and subscribe availability). The fill keeps
  handler-set hints and uses the same conservative pair this build serves, so
  it adds no disclosure — and a legacy peer gets no hints either way, because
  the strip path drops handler-set ones too. The gate is
  ours: `RequestContext::protocol_version()` — the request's own `_meta`
  revision, else the session's negotiated one, `None` when neither — at least
  `2026-07-28`, and `None` fails toward the legacy wire shape rather than
  toward emission. That expression is a hand-copy of the one rmcp 3.12.0
  computes `is_2026_07_28_or_later` from (`handler/server.rs`): the two agree
  today by inspection, share no constant, and no test pins the agreement.
  Re-read both on every rmcp bump — if upstream's predicate moves, this build
  will keep answering the old one and nothing will fail.
  Served, the pair is `cache_scope: Private`, `ttl_ms: 0`: the listing is
  pruned per deployment by policy and by `--read-only` (I13) **and** per
  credential by the bearer scope, so a shared intermediary caching one
  context's list and serving it to another is a policy leak — and
  `CacheScope::default()` is `Public`. A listing served from memory has
  nothing worth caching. The exact claim, which is about listings and not
  about peers: **no `tools/list` response this handler constructs carries the
  SEP-2549 pair unless the request's revision is at least 2026-07-28.** Not
  about peers because in rmcp 3.12.0 `DiscoverResult` (`model.rs`) declares
  `ttl_ms: u64` and `cache_scope: CacheScope` as non-`Option` fields with no
  `skip_serializing_if`, hard-coded to `0`/`Private` by both constructors,
  and this build serves rmcp's default `server/discover` result on both
  transports (over stdio from the transport wrapper, #267 above) — so a legacy
  peer naming 2025-11-25 gets the pair from *that* surface today, whatever
  `tools/list` does. Since stage 2 the served branch is reachable end to end —
  a 2026-07-28 per-request `_meta`, not a session that negotiated it
  (`initialize` cannot, #1228) — and is tested over real streamable HTTP as
  well as in-process. The in-process rows are still the
  sharp ones: `RequestContext::protocol_version()` reads the request's `_meta`
  first and the session's revision second, and over http the handshake-free
  path's SYNTHESISED peer carries the same revision the `_meta` names, so the
  two sources agree there and a gate reading only the peer survives every wire
  test. Only a hand-built context with a peer carrying no info at all separates
  them.
- **rmcp trap — a panicking handler answers nothing, and rmcp catches
  nothing.** The serve loop dispatches each request through
  `spawn_service_task` (`service.rs:1390`, a bare `tokio::spawn` at
  `:1395`) and DROPS the returned `JoinHandle`; the reply is sent from
  inside that task, at its end (`:1692`). Since rmcp 3.4 (#1263) that
  includes the first request of a stdio session opened without
  `initialize` (see the stdio trap above). There is no `catch_unwind`
  anywhere in rmcp 3.12. So a tool handler that panics unwinds its own task
  and nothing else: no error goes out, no transport closes, the session and
  every other request stay healthy — and the request that panicked is
  answered by nobody. An rmcp client then waits forever
  (`PeerRequestOptions::default()` carries `timeout: None`); any other
  client waits for whatever deadline it set. The audit consequence is the
  sharper one, since the ordinary record is written after the dispatch
  returns: a panic between the guard's decision and the record left no
  record at all, and "presence, never content" assumes the record exists.
  Found by a hand-applied mutant in `quicksearch_window` — arithmetic that
  divides by zero — which hung the in-process test client instead of
  failing it (#253).

  **Decided: catch the unwind at bugwarden's dispatch boundary.**
  `BugWarden::dispatch` (server.rs) is the single place `call_tool` reaches
  the router from, audited or not, and it polls the router's future inside
  `std::panic::catch_unwind`. A recovered panic becomes a JSON-RPC internal
  error (`-32603`) with a fixed, content-free message and no `data`,
  identical under every lifecycle and every fail mode; the payload is
  dropped unformatted, because it is whatever the panicking code chose to
  format and may quote client input or worse (I12). One WARN-level tracing
  line names the tool, through `Capped`, and nothing else.

  Sound because a handler that panics holds nothing the process needs. The
  guard policy is immutable behind an `Arc` (I1) and is read, never
  mutated. The SINK's mutex is taken on BOTH sides of the dispatch — by
  `failing()` at the pre-dispatch gate, and by `record` afterwards on a
  blocking thread — but it is never HELD while the handler is polled, so
  the unwind cannot poison it. The per-request CELL's mutex could be
  poisoned in principle, but only by the cell's own bookkeeping: its guard
  lives entirely inside `AuditCell`'s own methods and no tool code runs
  under it. Either way that is survivable, because every production lock
  in `audit.rs` resolves poison with `PoisonError::into_inner`, on the
  standing argument that dropping audit coverage over a bookkeeping wobble
  is the worse trade. Both the cell and the upstream counters live outside
  the handler, so what they collected before the panic survives into the
  record. The catcher polls the handler IN PLACE rather than re-spawning
  it, because rmcp scopes `ORIGINATING_REQUEST` around every request and
  bugwarden-core's `UPSTREAM` around the audited dispatch; a nested task
  would lose whichever of the two is in scope. The wrapper holds a
  `Pin<Box<F>>`, which is `Unpin` for any `F`, so the projection needs no
  `unsafe` — the workspace forbids it.
  No new dependency either: `FutureExt::catch_unwind` lives in
  `futures-util`, which is in the lock through rmcp but is not a direct
  dependency, and the `futures` facade was already declined here once (see
  the `futures-core` comment in the manifest) for a smaller need than
  this one.

  **Rejected: `panic = "abort"`.** It keeps whatever the FILE sink already
  wrote — that write is unbuffered, one `write(2)` per record — but the
  OTLP sink is a bounded queue plus a batch the drain task holds, flushed
  on a timer ("the OTLP hand-off only queues", I15 above), so an abort
  discards every record still in flight to a collector. On top of that the
  panicking request gets no record at all, and over http every OTHER
  session's in-flight requests die with the process. That turns a panic a
  client can trigger into a one-request denial of service against
  everybody else. Fail closed for the *request*, which errors, not for the
  process.

  **The panic hook (#270).** `panic_hook::install`, which `main` calls
  immediately after the subscriber is initialized — after the `if`/`else`,
  so both the OTLP and the plain branch get it — replaces std's default
  hook. That matters most over stdio, where fd 2 is the pipe the MCP host
  handed this process: the default hook writes `thread 'name' (tid)
  panicked at file:line:col:` AND THE PAYLOAD there at panic time, before
  any unwinding, so it hands the PEER whatever the panicking code chose to
  format. The hook emits one tracing event instead, fixed text plus two
  server-authored fields: `location`, the compile-time `file:line:col` std
  records at the panic site — which may name a dependency's registry path
  as readily as one of this workspace's files, and is the whole of what
  makes the line actionable now that the default hook's `RUST_BACKTRACE`
  handling is gone with it — and `thread`, the name the spawner chose
  (`<unnamed>` when there is none, tokio's workers when there is). The
  payload is never touched: not downcast, not its type name, not its
  length, the same rule the reply follows (I12). Nothing was leaking
  before — the #253 review audited both crates and found no production
  payload that can carry the API key or a client string — so what the hook
  buys is that the next `expect(&format!(..))` cannot change that
  silently.

  **What that trades, deliberately.** The event carries
  `bugwarden::panic_hook` as its target and passes through the same
  `EnvFilter` as every other diagnostic, so a panic is now reported when
  the operator's filter admits it and not otherwise: at the default `info`
  and at `warn` every panic, at `error` only the process's first, at `off`
  none. The default hook wrote unconditionally, and that is exactly what
  had to stop, because over stdio the descriptor it wrote to belongs to
  the peer. The hook's target is its own module precisely so the trade can
  be undone per-target: `RUST_LOG=error,bugwarden::panic_hook=warn` keeps
  every panic on stderr under an otherwise quiet filter. README's
  `RUST_LOG` row says so, and `tests/panic_hook.rs` pins all three
  behaviours against a real child process's stderr rather than an
  in-process buffer — the claim is about a file descriptor, and a hook
  that CHAINED std's previous hook instead of replacing it would satisfy
  any in-memory capture while still handing both payloads to the peer.

  **The hook's bounds.** std aborts the process for a panic raised while a
  hook runs (`MustAbort::PanicInHook`, ahead of any unwinding, so no
  `catch_unwind` can contain it). The hook's own body is written so it
  cannot be the one that panics — no `expect`, no indexing, no `Capped`,
  and nothing on the line is client text to begin with — but that is a
  statement about the body and not about the event, which runs the whole
  subscriber stack. Three residual outcomes, all remote today and none of
  them a guarantee: a panic anywhere on the event path (the fmt layer,
  `CappedFields`, the OTLP layer, the writer) aborts and prints the NESTED
  panic's location and payload, which is why neither production formatter
  on that path has a panic site; a panic raised while a span's extensions
  are write-held (`on_new_span`, `on_record`) HANGS the thread, because
  the hook's event reads those same extensions through std's `RwLock`
  before the unwind releases the write guard — measured, and out of reach
  only because neither crate here creates a span or calls `Span::record`
  and rmcp calls neither either; and `std::thread::current` panics after
  the calling thread's local data is destroyed and has no stable
  non-panicking equivalent (std's own default hook uses a crate-private
  one), which aborts, though even then what std prints is the nested
  panic's own fixed message rather than the payload.

  **The serve loop's exit line.** The hook stops std's own write at panic
  time; it does not stop the payload's other way out. After the stdio
  handshake rmcp runs the session loop — its own code, and with it
  `DiscoverAnswering` and `BoundedLines::poll_read` — in a spawned task,
  and a panic there comes back from `RunningService::waiting` (rmcp 3.12.0
  `service.rs:1167`) as tokio's `JoinError`, which quotes a string payload
  in its Display (`task N panicked with message "…"`) and in its Debug
  (`JoinError::Panic(Id(N), "…", …)`) alike. `?` on it put that text on
  the `Error:` line Rust writes for `main`'s returned error — fd 2, which
  over stdio is the peer's pipe — with neither the hook nor `CappedFields`
  in the way. `serve_loop_failure` (main.rs) classifies it instead, "the
  serve loop panicked" or "the serve loop was cancelled", and the failure
  exit is unchanged.

  **What that does not cover**, none of it new with the classifier. A
  panic in one of rmcp's SEND tasks is reported by rmcp's own lines, which
  DO format the `JoinError`: three `tracing::error!`s in the serve loop
  and its drain (`send request task encounter a tokio join error`,
  `response send task failed`, and the same text `during drain`) plus
  `serve finished`'s `?quit_reason`. Those are tracing events, so
  `CappedFields` escapes every field and cuts it at
  `PARAM_VALUE_MAX_CHARS` — a bound, not a removal: 1024 characters of
  such a payload still reach fd 2. A panicked send task also ends the loop
  as `Ok(QuitReason::JoinError)`, which `main` discards, so that path
  exits 0 where this one exits 1. The lines are rmcp's; the exit code is
  `main`'s and could be tightened by reading `QuitReason`, which this
  change deliberately does not do.

  **Log levels — the rule.** ERROR is for what an operator must act on and
  a client cannot repeat at will; a per-request failure a client can cause
  on demand is WARN. A successful outcome that is the designed answer to
  a client-triggerable request is INFO, however often a client can
  repeat it (#320). A panic is a server bug an operator must learn about,
  once — so the hook's FIRST line in a process is ERROR and every later
  one is WARN, same text and same fields, an `AtomicBool::swap` deciding
  which. A deployment that pages on ERROR is therefore paged once for a
  panic a client can trigger at will, rather than once per request. The
  dispatch line above is WARN for the other half of the rule: before #270
  it was the only per-request, client-repeatable ERROR in THIS
  WORKSPACE's code. `server.rs`'s sole other production `tracing::error!`
  is behind a `Once`; of the rest, `main.rs`'s three serving-error arms end
  the process, `audit.rs`'s sink diagnostic is rate-limited, and `main.rs`'s
  signal-arming failure runs at most once per signal kind at startup — so
  none of them is a lever a client can pull twice. `stdio.rs`'s over-cap
  refusal LEFT that enumeration under this same rule (#272), and which half
  of the rule moved it matters: a client that reconnects can cause every
  line a refusal writes, so repeatability alone would demote all of them.
  What separates them is the other half. The reader's line reports a
  refusal this server made ON PURPOSE — the cap doing exactly what it is
  configured to do, with nothing to inspect and nothing to change — so
  there is no operator action behind it at all, and it is WARN now, text
  unchanged. `main`'s line says something a client cannot make routine:
  that this PROCESS is over. That is the statement every handshake-failure
  arm makes (#261), it happens once in a process's life however often a
  peer reconnects, and it is what the level is being kept for, so it stays
  ERROR. The post-handshake half writes no such line — `main` bails out of
  `waiting()` without one — so a refused frame costs bugwarden one ERROR
  before `initialize` and none after it. What each side actually puts on
  stderr is listed under "That number is the request cap" below.
  The linked crates are outside the enumeration: rmcp logs at ERROR on
  paths of its own, none shown to be client-repeatable on demand, and a
  panic inside any dependency now routes through this hook like any
  other. The two lines are not redundant: the hook knows the location and
  the thread and cannot know the tool; the dispatch line knows the tool
  and that the request WAS answered, and cannot know the location.

  **Deliberately unchanged.** The guard, every refusal text and the audit
  schema are untouched, and `main.rs` gains nothing but the hook's
  installation; the catcher invents exactly one reply, for a call that
  produced none, and can make nothing succeed that failed before. The
  scope is the HANDLER, so a panic in `call_tool`'s own bookkeeping after
  the dispatch returns — building the record, `session_info`, the
  debug-only assert in `response_bytes` — is outside the catcher and is
  still answered by nobody. That is deliberate and not a gap being
  ignored: no production panic site exists on that stretch today, and
  widening the catcher to cover the recording path would mean answering a
  request whose record may be half-built, which is the opposite of what
  I15 asks for.
- **rmcp trap — `input_schema` is schemars' rendering, unfiltered by rmcp.**
  `SchemaSettings::draft2020_12()` (`handler/server/common.rs`) runs zero
  transforms, so whatever schemars 1.x emits for a `#[tool]` param struct is
  exactly what `list_tools` / `get_tool` serve. schemars renders `Option<T>`
  as `"type": [T, "null"]`, a field carrying `#[serde(default)]` as a stray
  `"default": null`, and a Rust integer width as `format: "uint64"` /
  `"uint32"` — none of those is portable: a Gemini/Vertex client rewrites
  the type union into `anyOf: [{...}, {"type":"null"}]` while leaving
  `description` / `format` / `default` as *siblings* of it, a shape Vertex
  itself then refuses ("when using any_of, it must be the only field set").
  `BugWarden::new` runs `portable_schema` (server.rs) over every route's
  `input_schema` once, at construction — before the `disabled_tools` check
  — collapsing the union to a plain type, dropping `"default": null`, and
  dropping any `format` not in `PORTABLE_FORMATS` (`date-time`, `int32`,
  `int64`, `float`, `double`; `enum` is a dead keep-list entry — no served
  schema emits it and Vertex's `Schema.format` does not document it — and
  is not load-bearing; `uint64`/`uint32` are schemars' own annotations
  for a constraint `type: integer` + `minimum: 0` already carries, enforced
  by the deserializer regardless of what the schema advertises). The pass
  recurses into `properties`, `items` (object or array), object-form
  `additionalProperties`, `patternProperties` values, and `prefixItems`;
  boolean `additionalProperties` is not a subschema and is skipped. Other
  draft 2020-12 applicator keywords are absent from served schemas — the
  mirror test fails if one appears. serde still accepts an explicit `null`
  for every `Option<T>` field — only the advertisement got stricter — so
  no tool's accepted input changed and no invariant (I1–I16) is involved.
  `ToolRouter::map` and `ToolRoute::attr` are public fields of
  `#[non_exhaustive]` structs; an rmcp upgrade that reshapes either breaks
  the build loudly rather than silently skipping the pass.
- **rmcp trap — `x-mcp-header` is ours to author, never theirs to enable.**
  SEP-2243's `x-mcp-header` is a schema ANNOTATION, not a server switch. The
  CLIENT transport reads it off a served tool's `input_schema` and promotes
  the named parameter into an `Mcp-Param-*` header
  (`transport/streamable_http_client.rs`); the server then cross-checks that
  header against the body before any handler runs, `tower.rs` →
  `validate_standard_headers` → `mcp_headers::validate_request_headers` →
  `param_header_annotations`. There is nothing to switch off: the annotation
  only exists if bugwarden writes the key into its own schemas, so "never
  enable it" reduces to "never author it". This is I10's mirror — I10 stops a
  request header reaching a result; an annotation here would let a tool
  ARGUMENT reach the transport layer — and both sit under the general rule
  recorded above: no `_meta` key and no `Mcp-*` header may carry a security
  decision. `no_served_tool_authors_an_x_mcp_header_annotation` (server.rs)
  makes that structural: a substring assertion over every serialized `Tool`,
  from the unpruned `tool_router()` AND from a maximal built server re-read
  through `get_tool`, with the two name sets bound equal so a tool added
  behind a new knob cannot be skipped;
  `the_x_mcp_header_tripwire_fires_at_every_planted_position` is its canary,
  because a walk over zero annotations passes even when gutted. The check is
  deliberately broader than rmcp's functional read, which in 3.12.0 is
  every `properties` chain from the schema root, nested included since 3.6
  (#1359), string-valued and non-empty only (`collect_property_annotations`
  behind `param_header_annotations`; `validate_param_header_annotations` is
  the client-side validation, and since #1359 rejects the key on the root
  and anywhere OFF such a chain — under `items`, `$defs`, `definitions`,
  `patternProperties`, `dependentSchemas`, a composition or a conditional
  keyword — where 3.5 refused only nested `properties`; since 3.10 (#1428)
  it reads `dependencies` as a name-to-schema map and skips
  `dependentRequired` as property names, so a property merely NAMED like
  the key is no longer taken for it and a dependency named `default`,
  `const`, `enum` or `examples` no longer hides one). Those depth rules are
  version-specific and have moved twice already, so the key is banned at
  any depth and any value type. There is no upstream constant for the
  spelling — the test declares its own — so re-grep the vendored tree for
  `x-mcp-header` on every rmcp bump.

  **The #116 record, closed here rather than fixed.** `ServerHandler::get_tool`
  is still `fn get_tool(&self, name: &str) -> Option<Tool>` in 3.12.0: no
  `RequestContext`, so the schema `tower.rs` reads for `Mcp-Param-*`
  validation answers per DEPLOYMENT — the I13-pruned instance router, pinned
  by `get_tool_serves_the_pruned_instance_router_i13` — and never per
  credential. Since rmcp 3.6 (#1349) there is no schema cache: the stateless
  path reads `get_tool` off the service the factory builds for that very
  request, the session path builds one per lookup (`tool_schema`), and so
  the factory — `server.clone()`, side-effect free, no record — now runs
  BEFORE the SEP-2243 check on the stateless path. The bearer gate fronts the
  whole router, so no `Mcp-Param-*` validation runs for an unauthenticated
  request. What remains is a validate-vs-skip oracle: a caller sending
  `Mcp-Param-*` headers could in principle tell a name whose schema
  `get_tool` found from one it did not, by the validation those headers do
  or do not trigger. It cannot while zero
  annotations are served — the validation loop iterates the annotated
  properties, of which there are none, so the headers are inert either way —
  which is what the tripwire above keeps true, and what
  `a_stray_mcp_param_header_is_inert_on_the_per_request_path`
  (http_transport_wiremock.rs) pins over real http: each leg byte-identical
  to ITSELF with a stray header, without one, and with it duplicated — rmcp
  3.5 (#1274) rejects a repeated `Mcp-Method`, `Mcp-Name` or ANNOTATED
  `Mcp-Param-*`, and an unannotated one is never read, so the duplicate is
  as inert as the single (the two legs differ from each
  other — one is served, one refused). The refusal itself is pinned by
  `a_duplicated_sep_2243_header_is_refused_before_any_handler`: -32020 from
  the transport, naming the header only, before any handler — no record, no
  upstream leg — where rmcp 3.4 served the first value. That test's EQUALITY oracles pin the
  SDK, not this code — no bugwarden mutant is uniquely caught by them, and
  their failure mode is an rmcp bump that starts rejecting or promoting
  unannotated `Mcp-Param-*` headers. Its liveness and refusal-shape guards do
  cross this repo: the served leg asserts the fixture summary as bugwarden
  renders it, the refused leg an error shape and no upstream leg. No
  read-scope variant is worth building — `get_tool` takes only a name, so the
  vacuity is uniform across credentials by construction.
  Accepted as a bounded leak (validate-vs-skip only, never bug data).
  Revisit if `get_tool` ever grows a context parameter.
- **Every `StreamableHttpServerConfig` field is accounted for below** — set by
  name or inherited for a stated reason. `BugWarden::http_server_config()`
  (server.rs) names two; main.rs adds a third at the call site. The struct is
  `#[non_exhaustive]`, so an SDK bump may grow it: a field this table does not
  list is an unreviewed default, and adding the row is part of the bump, not a
  follow-up. Counting them in prose is what let two fields go unlisted here
  before.

  | field | rmcp 3.12 default | this build |
  |---|---|---|
  | `allowed_hosts` | `localhost`, `127.0.0.1`, `::1` | **set** — `disable_allowed_hosts()`, or the operator's `--allowed-hosts` / `MCP_ALLOWED_HOSTS` list when given |
  | `max_request_body_bytes` | 4 MiB | **set** — derived from `global.max_attachment_bytes`, floored at that same 4 MiB (see below) |
  | `cancellation_token` | fresh token | **set** (main.rs) — a child of the process token |
  | `allowed_origins`, and the private flag `enforce_origin_validation()` sets | `[]`, flag unset, i.e. validation off | inherited, deliberately |
  | `stateless_protocol_metadata_required` | `false` | inherited, deliberately — #34 decided it (see below) |
  | `legacy_session_mode` | `true` | inherited — sessions for the handshake revisions; `initialize` always takes that path (#1228); non-initialize `2026-07-28` still routes statelessly |
  | `session_store` | `None` | inherited |
  | `json_response` | `false` | inherited |
  | `sse_keep_alive` / `sse_retry` | 15 s / 3 s | inherited |

  `allowed_hosts` is a DNS-rebinding defence for MCP servers a browser can
  reach on localhost, and its default would refuse every deployment not
  addressed as `localhost`, containers included; bugwarden disables it
  deliberately, because with the gate on the rebinding attack is already
  answered a layer earlier — the rebound browser carries no bearer token and
  is turned away with the same `401` as any other stranger, whatever `Host`
  it sent (see "HTTP bearer authentication"). That argument lapses under
  `--insecure-no-auth`, which admits every caller by design: there
  `--allowed-hosts` / `MCP_ALLOWED_HOSTS` is how the operator puts the `Host`
  check back, and a deployment that turns the gate off should name its
  authorities. ruoqa-mcp keeps its `Host` allowlist alongside its own gate for
  the same reason — the two defences are independent, and only one of them is
  optional here. `max_request_body_bytes` is a POST
  cap with no rmcp 2.2 equivalent: kept as a memory bound, but it also
  ceilings `add_attachment`, so a fixed value silently overrides the
  operator's `global.max_attachment_bytes` — at the SDK's 4 MiB, base64
  expansion alone put every decoded cap above ~3 MiB out of reach (#52). It is
  therefore **derived** from the policy, in `max_request_body_bytes`
  (server.rs), reached through `BugWarden::request_body_cap` — one place
  reads the policy field, so a deployment and its tests cannot size the
  transport from different numbers.
  `ceil(max_attachment_bytes / 3) * 4` for the base64 expansion, plus 1 MiB
  of headroom for the JSON-RPC framing and the call's other arguments,
  **clamped to [4 MiB, 64 MiB]** and saturating at every step (the policy
  value is operator input up to `u64::MAX`, and this runs in the startup
  path). Derived rather than inherited for the original reason: an SDK bump
  still must not move an operator-visible limit. Both clamps exist because
  the transport buffers a body before anything inspects it, so this is a
  memory bound first and an attachment allowance second. The 4 MiB floor is
  what this build served before the derivation, so ordinary traffic is
  unchanged and a small policy cap cannot shrink it; `0` — "no policy cap" —
  returns that floor rather than an unbounded body, since an unbounded body
  is an unbounded-memory lever for anyone who can reach the port. The 64 MiB
  ceiling says the same thing about a huge finite value, which is the same
  operator intent spelled differently (an "unlimited", or a typo): it carries
  every decoded cap up to ~47 MiB, far above any plausible Bugzilla
  attachment limit, and refuses to let a policy number remove the bound.
  Honest consequence, the mirror of the `0` case: a policy cap above ~47 MiB
  decoded is not honored on either transport.

  **That number is the request cap, not an HTTP one, and it has two
  enforcement points** (#234). Over http rmcp's tower layer measures the POST
  body in `expect_json` and answers a bare `413`. Over stdio the same
  number bounds one newline-delimited frame, in `crate::stdio::BoundedLines`
  — an `AsyncRead` wrapper `BugWarden::stdio_transport` puts around stdin,
  counting the bytes since the last `\n` and failing the read past the cap
  (`<= cap` accepted, mirroring http's `<= max_bytes`; overshoot bounded by
  one 8 KiB `BufReader` chunk, since the count can only be taken on bytes
  already delivered). Without it rmcp 3.5's `read_until(b'\n', &mut
  line_buf)` grew an unbounded `Vec` for a peer that never sent a delimiter:
  the http half was bounded and the stdio half was not. Since rmcp 3.6
  (#1049) `AsyncRwTransport` bounds a line itself, at a fixed
  `DEFAULT_MAX_LINE_LENGTH` of 16 MiB — and DISCARDS a longer one, logging
  ERROR and reading on, which is the skip-and-resume rejected two bullets
  down, at a number this build's derived cap may exceed (its ceiling is
  64 MiB). `DiscoverAnswering::framed` therefore builds the transport with
  `with_max_line_length(usize::MAX)`, rmcp's documented off switch, so
  `BoundedLines` stays the one bound and a frame the policy admits is served
  above 16 MiB as below it
  (`a_frame_of_exactly_this_builds_cap_is_served_past_rmcps_line_bound` on
  the constructor, and
  `stdio_a_frame_over_rmcps_line_bound_is_served_when_the_policy_admits_it`
  on the shipped binary, the one test `main`'s wiring can fail; the rmcp 3.7
  adoption dump served a 17 MiB call under a 16 MiB attachment cap that
  the bare transport dropped unanswered). The stdio peer is the process
  that spawned bugwarden and already owns its stdin, so this is a
  self-inflicted OOM rather than a remote one — closed for symmetry, because
  "the transport bounds what we buffer" should be true of both transports,
  not as a vulnerability. Reusing the derived number rather than minting a
  constant is the right coupling: the same `add_attachment` upload has to
  fit either way. The consequences differ by transport and neither is a
  choice:

  * http answers the caller and keeps serving. A body over the cap is
    refused by rmcp's tower layer with a bare `413` that reaches neither
    `call_tool` nor the guard, so it is **unrecordable** in the audit
    stream — the same class as a bearer refusal, which the layer in front of
    the service turns away and which is likewise only counted in the log,
    and accepted on the same terms.
  * stdio answers nothing and **closes**. The request id is inside the frame
    that was never parsed, so no response could name it; and rmcp clients set
    no default request timeout, so a server that discarded the frame and
    resumed would leave the peer waiting forever — worse than a dead server.
    The read fails with `io::ErrorKind::InvalidData` (rmcp's own mapping for
    its codec's `MaxLineLengthExceeded`) and is sticky, so nothing hands the
    tail of a refused frame to the parser as a fresh one. Equally
    unrecordable, and on the same terms: no tool name, no caller, no guard
    verdict.

  What identifies a stdio refusal is bugwarden's own `warn!` naming the cap —
  deliberately not rmcp's `Error reading from stream`, which names neither the
  bound nor the transport — and exit `1` at BOTH stages; the full set of lines
  each stage writes is enumerated below. Pre-handshake the refusal already
  propagates out of `serve`; post-handshake rmcp maps the read error to
  `receive() -> None`, which the service reports as `QuitReason::Closed` — the
  same `Ok` a clean peer hangup produces — so `main` reads a shared over-cap
  flag after `waiting()` and bails on it, or the same refusal would exit `0`
  at one stage and `1` at the other. An operator diagnosing either refusal
  compares the request size against the derived cap, because nothing
  server-side recorded the attempt.

  **What one refused frame writes** (#272), measured on the shipped binary at
  the default filter, in order. Before `initialize`: `bugwarden::stdio` at
  WARN, naming the cap and the close; `rmcp::transport::async_rw` at ERROR,
  echoing this reader's error `Display` (rmcp logs every read error there
  before turning it into `receive() -> None`, so the cap's own sentence
  reaches stderr whether or not bugwarden logs at all, minus the `; closing
  the transport` tail this build adds); `bugwarden` at ERROR, `serving error:`
  and then `main`'s `OVER_CAP_CLOSE`; and the `Error:` line the runtime prints
  for the `anyhow::Error` `main` returned. Three log lines and the exit line.
  After `initialize` there are MORE, not fewer: the same WARN and the same
  rmcp ERROR, then two `rmcp::service` INFO lines (`input stream terminated`,
  `serve finished quit_reason=Closed`) that the pre-handshake half never
  reaches, then the exit line — four log lines and the exit line, none of the
  four bugwarden's own beyond the WARN, because `main` bails after `waiting()`
  with no tracing line of its own. So one refusal costs ONE bugwarden ERROR
  before the handshake and NONE after it, and after it rmcp's echo is the only
  ERROR on stderr. The directive that quiets that echo is
  `RUST_LOG=info,rmcp::transport::async_rw=off`, and it is `off` and not the
  `warn` #272 proposed: an `EnvFilter` level is a CEILING on verbosity, so
  `=warn` enables WARN *and* ERROR and leaves the line exactly where it was —
  measured both ways. Everything else that target logs is `debug!` or
  `trace!`, so under the default filter it shows nothing but ERROR, and of its
  three ERROR sites only the read-error one is reachable through this
  transport: one sits behind a `Serde` arm that already catches every error
  `try_parse_with_compatibility` can return, and the over-long-line one
  (#1049) needs the bound `framed` switches off. `off` therefore removes the echo
  and nothing else. What it does cost is stated here rather than paid by
  default: that ERROR is EVERY read error rmcp sees, not only a refused frame.
  A genuine stdin I/O failure after the handshake is the same line, and there
  it is the only line that says anything WENT WRONG — measured with `EIO` from
  a closed pty master, where rmcp logs the echo, reports the close with the
  same two INFO lines a clean hangup gets, `waiting()` returns `Ok`, the
  over-cap flag is clear, bugwarden writes nothing of its own and the process
  exits `0`. That a real stdin failure ends the process successfully, with a
  dependency's ERROR as the only sign of it, is pre-existing and outside
  #272's scope; it is recorded here as a fact, not fixed. It is also why the
  directive stays OUT of the default filter: a default that hides a genuine
  read error is worse than a noisy refusal. Pre-handshake, the same `EIO`
  is classified: `serve` returns `ConnectionClosed` and `main` names it a
  failed input stream rather than a hangup (#285).

  Not done, deliberately: emitting a null-id `-32700` on stdout before
  closing. It is new stdout-after-close behaviour bought for a nicety, and
  the peer has no id to correlate it with anyway.

  The http 413 boundary is also observable to an unauthenticated client,
  which is **ACCEPTED**: whenever the derivation exceeds the floor (a decoded cap above
  ~2.25 MiB) the 413 threshold is a function of `max_attachment_bytes` — and
  rmcp's refusal body is `Payload Too Large: request body exceeds
  {max_bytes} bytes` (server_side_http.rs), so ONE over-cap response prints
  the derived number; no binary search is needed. Over stdio nothing is
  disclosed, because nothing is answered. This is a value the
  add_attachment row above and the download refusal deliberately do not
  disclose, neither the size nor the cap. It is accepted for three reasons.
  Below ~2.25 MiB —
  including the 2 MiB default and `0` — the cap is the constant 4 MiB floor
  and discloses nothing about the policy at all. What leaks above it is a
  memory-tuning number, not bug data: no rule name, no match criterion, no
  bug's existence or content, so I1's "the policy file is never readable
  through MCP" and I2/I3 are untouched — this is the one policy-derived
  number a transport-level limit inherently exposes, in exchange for the
  operator's configured limit actually working. And the probing itself now
  needs a valid bearer token, since the gate turns an unauthenticated caller
  away before rmcp measures the body at all: whoever can binary-search POST
  sizes can already call tools. The audience did narrow rather than vanish —
  a READ-scope caller still reaches the 413 boundary, because the cap is a
  transport limit and the scope gate sits above it in the handler, so the
  figure is legible to a credential that may not upload at all. Accepted on
  the same terms: it is a memory-tuning number, not bug data, and the holder
  is someone the operator issued a token to. `--insecure-no-auth` restores
  the older, wider exposure to everyone — one more thing that flag hands
  out. If a per-caller identity (#32) changes this calculus, revisit here
  and at the add_attachment row together. The `cancellation_token` is named so
  SIGINT and SIGTERM tear the live transport down with the process instead of
  leaving it to outlive the shutdown. Since rmcp 3.9 (#1427) that cancel
  reaches each stateful session's worker too, which until then ran on a
  token of its own: the serve loop stops at the signal, waits up to 2 s for
  calls in flight, and rmcp then closes the session. Measured on the binary
  against a 3.8 lock: the session dispatches nothing that completes after
  the signal, where a 3.8 lock kept dispatching until the process exited;
  such a request is answered an empty `200` during the wait and `404`
  (`Session not found`) once the session is closed. An `initialize` still
  inside its handler at the signal is answered `500`, where the handshake
  used to complete. rmcp's own lines for this are `task cancelled` and
  `serve finished quit_reason=Cancelled` at INFO, a WARN when the wait runs
  out, and two ERROR lines beside that `500`. The same on both locks in
  every case measured: the exit code, the time to exit, the fate of a
  session call in flight at the signal (no reply, the same audit record),
  and the handshake-free path.

  An operator who does know the authorities their deployment answers to names
  them with a repeated `--allowed-hosts`, or with `MCP_ALLOWED_HOSTS` as one
  comma-separated list (whitespace around commas is trimmed), which turns that
  validation back on for exactly that list. Tighten-only like every other CLI
  knob (I9), since the disabled state serves every `Host`. **SUPERSEDED
  2026-08-18:** the flag was command line only, on the argument that the hosts
  are a per-deployment network fact stated where the bind address is stated —
  the #31/#32 decision that a container configures bugwarden entirely through
  the environment overrides that, and `--host`/`--port` state the bind address
  from the environment too. Empty entries are dropped in
  `Cli::resolved_allowed_hosts`, so `MCP_ALLOWED_HOSTS=` reads as unset (the
  `BUGZILLA_API_KEY_FILE=` convention) rather than as a list of one authority
  `host_is_allowed` skips, which would refuse every `Host`. **SUPERSEDED
  2026-08-18 (issue #117):** a single value was also split on whitespace, so
  `MCP_ALLOWED_HOSTS=a.example b.example` was two hosts. That made
  `a b.example` (a missing-dot typo) two authorities, one of them a
  single-label name that is meaningful in a k8s namespace. Splitting is
  comma-only now. An entry that is not a hostname or `host:port` — `*`, a
  scheme-carrying URL, `a;b`, a percent-encoded comma, zero-width unicode, a
  space-containing typo — is a startup error (`Cli::checked_allowed_hosts`);
  rmcp 3.12.0's `parse_allowed_authority` would otherwise keep validation on
  and store (or skip) a host no inbound `Host` matches, a silent deny-all
  discovered one 403 at a time. HTTP start logs one info line stating
  whether Host validation is on or off and, when on, the resolved list
  (hosts only, never key material — I12). Stdio has no Host check: `main`
  runs the early check under `Transport::Http` alone (a binary test pins
  that a stdio start ignores an unparsable list), and stdio never builds
  the http config either.

  `allowed_origins` is the browser-facing sibling of `allowed_hosts`, and the
  bearer-gate argument covers it identically — including the lapse: under
  `--insecure-no-auth` nothing stands in front of a browser-originated
  request, and rmcp offers no operator-facing knob here the way
  `--allowed-hosts` covers the other row. It is inherited rather than named
  because the empty default IS the disabled state: `validate_origin_header`
  skips the check for an empty list, so naming it would assert nothing the
  default does not already say. rmcp 3.4 (#1192) changed how: the skip now
  also requires a new private flag to be unset, which only
  `enforce_origin_validation()` sets and `disable_allowed_origins()` clears,
  and `origin_is_allowed` lost the empty-list shortcut it had in rmcp 3.2.
  Once validation is on, the same change answers a malformed or non-UTF-8
  Origin 403 where rmcp 3.2 answered 400; this build never turns it on.
  rmcp 3.5 (#1270) then changed what a non-empty list matches — `:*` for
  any port, an explicit port against the scheme default when the `Origin`
  omits it, a portless entry still any port but deprecated, with a warning
  per such entry when `StreamableHttpService::new` runs — and the empty
  list this build inherits draws none of it, the warning included.
  Measured under `--insecure-no-auth` on this build and its rmcp 3.2
  parent alike: an `initialize` POST with no Origin, a mismatched one,
  `null`, a malformed one or a non-UTF-8 one is answered `200`. The
  asymmetry with `allowed_hosts` is real and not an oversight: the host default
  refuses ordinary requests from this build's clients, whereas Origin is only
  checked when the header is present and a non-browser MCP client does not send
  one. An rmcp that shipped a non-empty `allowed_origins` still would not lock
  such a client out.

  `stateless_protocol_metadata_required` is the transport-level enforcement of
  the per-request `_meta` that the handshake-free lifecycle needs. It must stay
  `false` while this build serves the legacy revisions: rmcp clients negotiated
  below `2026-07-28` do not attach that metadata, so enabling it refuses their
  ordinary requests, and the field's own rustdoc says a server using it should
  advertise only `2026-07-28` and later. Adopting the revision (#34) therefore
  had to pick one — enforce at the transport and drop `2024-11-05` through
  `2025-11-25`, or keep them and enforce in the handler. **DECIDED 2026-08-05:
  keep the legacy revisions and enforce in the handler**, so this field stays
  `false` and #34 stage 2 ADDED `2026-07-28` to the existing list rather than
  replacing it. Flipping it to `true` is not a tuning knob: it silently drops
  every revision this build served before. The rejected alternative is rejected
  on timing, not on cleanliness — transport-level enforcement is the tidier
  mechanism, but `2026-07-28` became rmcp's own `LATEST` only in 3.5 (#1105),
  and even rmcp's client still opens with `initialize` in the lifecycle
  `ServiceExt::serve` defaults to (`ClientLifecycleMode::Initialize`;
  `Discover` and `Auto` are opt-in) — on that path 3.5 seeds per-request
  `_meta` only once a server has answered the handshake with a revision that
  has none — so taking it now would strand every current
  client to gain validation the handler can do itself, in a handler that
  already polices this exact request class. Revisit when the ecosystem has
  moved and dropping the
  legacy revisions costs little. What the handler does instead is `lifecycle_of`
  (above): the per-request `_meta` is validated where a refusal can be recorded
  and where the identity it carries is read, rather than at a layer that sees
  neither. `legacy_session_mode` is inherited
  `true`, so sessions exist for the handshake revisions; per SEP-2567 rmcp
  serves non-`initialize` `2026-07-28` requests statelessly whatever this
  flag says, which #34 inherits rather than configures. **`initialize`
  always takes the session path** (rmcp #1228), even one that named
  `2026-07-28` — both transports mint an id, both are audited, so the
  `initialize` record carries the minted `session.id` over http too.
  `session_store` stays `None`: the client's
  `initialize` parameters remain in-process, and there is one process here and
  no cross-instance recovery to do. `json_response`, `sse_keep_alive` and
  `sse_retry` set response framing and SSE liveness — client-visible timing,
  with no guard or operator-visible limit riding on them.
- axum MUST be 0.8 (rmcp's version — extension extraction breaks otherwise);
  schemars 1.x; tokio 1; tokio-util 0.7.
- Server struct: `#[derive(Clone)] pub struct BugWarden { cfg: Arc<Cli>, guard: Arc<Guard>, bz: Arc<BugzillaClient>, tool_router: ToolRouter<Self>, key_custody: KeyCustody, audit: Option<Arc<AuditState>> }`
- `BugWarden::new` builds `Self::tool_router()` then `remove_route` for write
  tools when read-only and for every `global.disabled_tools` entry (I13).
  Write tool names: add_comment, update_bug_status, assign_bug,
  update_bug_fields, update_bug_dependencies, add_cc_to_bug, mark_as_duplicate,
  create_bug, add_attachment.
- API key resolution: a match on `key_custody` (resolved once at startup, see Key custody — never re-read per request): `Server(key)` => the server's key, without touching the request at all; `PerRequest` => `ctx.extensions.get::<axum::http::request::Parts>()`, then `parts.headers.get(lowercased_header_name)`.
- HTTP serving: `let config = server.http_server_config()?.with_cancellation_token(ct.child_token());` — built while `server` can still be borrowed, since the body cap comes from its own guard policy; errors on an unparsable `--allowed-hosts` entry and logs the effective Host-validation state — then `StreamableHttpService::new(move || Ok(server.clone()), AuditedSessionManager::default().into(), config)` — the wrapper since #180, not a bare `LocalSessionManager`, because the audit session id comes from its stamp and nowhere else — never a bare `StreamableHttpServerConfig::default()`, see the field table above — then `axum::Router::new().nest_service("/mcp", service)`, `tokio::net::TcpListener::bind`, graceful shutdown on SIGINT or SIGTERM cancelling `ct` (`shutdown_signal` in main.rs; issue #114).
- Stdio serving: `let (stdin, stdout) = server.stdio_transport();` then `server.serve(DiscoverAnswering::framed(stdin, stdout, server.clone()))` — never a bare `stdio()`, and never the tuple form `server.serve((stdin, stdout))`: since rmcp 3.6 that tuple goes through `AsyncRwTransport::new`, whose fixed 16 MiB line bound DISCARDS a longer frame and reads on (3.5 read it into an unbounded `Vec`), so the policy's cap would stop working above 16 MiB; `framed` switches that bound off. The same rule, and for the same reason, as never a bare `StreamableHttpServerConfig::default()`, and the pair is built while `server` can still be borrowed because the frame cap comes from its own guard policy (#234, "rmcp 3.12 usage notes"). Stdio uses the same waiter across `serve` (the handshake wait an unused stdio container sits in) and `waiting`; a signal at either stage flushes the OTLP queue (when export is on) then `process::exit(0)`s, because rmcp's stdio transport reads stdin via `spawn_blocking` and that read does not unblock while the client holds the pipe — returning from `main` drops the runtime onto that thread. An over-cap frame is NOT that case and needs none of it: the refusal happens in a `poll_read` that just took a delivered chunk, so the blocking reader is idle with no `read(2)` outstanding and `main` returns normally, exit `1`, with the OTLP flush on the ordinary path.
- Request `_meta` (SEP-414, e.g. `traceparent`): over every serialized
  transport the wire `params._meta` does NOT arrive in the params struct
  (`CallToolRequestParams.meta` stays `None`) — the SDK's custom
  `Deserialize for Request` (model/serde_impl.rs) strips `_meta` out of
  the params into the request's extensions typemap, and the serve loop
  (service.rs) moves that into `RequestContext.meta`. So read
  `context.meta`; the params-struct `meta` field is populated only by
  in-process callers that never serialize (`call_tool` consults it
  first, then falls back to `context.meta`). Reading only the params
  field compiles fine and is silently empty over every real transport —
  pinned by the streamable-http traceparent test. The inverse mutant
  (reading only `context.meta`) is behavior-preserving over every
  serialized transport, so no transport-level test can kill it; the
  params-struct arm is pinned by a direct in-process
  `ServerHandler::call_tool` test with a hand-built `RequestContext`
  (the only caller shape that populates the field).
- Tracing to stderr always (stdout belongs to the stdio transport).

## Testing

- Unit tests (#[cfg(test)] in policy.rs/guard.rs): glob matching; first-match
  ordering; embargo group deny; min_bug_age_days incl. missing creation_time
  (fail closed); younger_than_days matcher; a negative day count in either
  refused at load on any rule and at any size, zero accepted; built past
  the loader, a negative min_bug_age_days leaves the gate off and a negative
  younger_than_days matches only a bug dated past its cutoff, nothing once
  that cutoff is unrepresentable, and stays unknown for an unreadable age;
  age_cutoff None outside representable time, where the quarantine denies
  and, before that time, the matcher counts every bug as young;
  creation_time read as Bugzilla's instant (checked against the epoch, with
  `Z`, either offset sign and a fraction, second 60 as the 59th) and None
  without an offset or a time, with padding, when empty, and for an
  RFC 2822, ordinal or week date; restrict caps; read-implies-summary;
  read_only strips write caps — create and attach named explicitly, and a
  restrict grant of comment grants neither; default deny; summary redaction;
  comment filtering; validation errors (unknown TOML keys, restrict without
  caps); `Policy::load` warns exactly once, naming a group-writable file,
  while a 0o600 file stays silent; may_create — a hidden product refuses filing, an omitted field the
  policy consults fails closed (I4), a claimed group list NEVER decides a
  group rule (omitted, `[]`, and non-matching claims are all refused alike;
  a group_restricted policy refuses all creation; a group rule ruled out by
  another criterion does not block), a creation_time claimed by the payload
  is ignored in favour of NOW, restrict must name "create", and the
  create_denial text is fixed; the create-gate rewrite — every name
  create_bug sends that a Matcher reads (product, component, severity,
  priority, keywords) is judged as Bugzilla trims it, with a leading and a
  trailing space, tab, newline, U+3000 and U+180E; the summary is judged as
  clean_text leaves it (a control run is one space, a space already beside it
  stays, a C1 control is text, not a control, and an edge U+180E stays
  though a name loses it); a `""` or `"0"` keyword is
  judged as skipped, one that is false only after trimming stays raw and
  makes the list unknown, and a keyword string, a `{"name"}` keyword or a
  non-string component is unknown too; and the request may_create leaves
  behind is the rewrite it judged, version, op_sys, platform and description
  included, which stay exactly as they arrived; operation scoping — the issue-#26
  reproduction fixed (a create-scoped restrict rule ahead of a
  group-restricted deny rule under an allowing default: existing
  non-restricted bugs in matched products fall through to a full grant,
  group-restricted bugs stay denied, may_create succeeds for the matched
  product and still fails closed elsewhere, and a preceding name-deny rule
  still refuses creation), a create-scoped rule is skipped BEFORE its
  matcher runs so it never denies access classification through the
  Unknown fail-closed path while the same rule without `operations` still
  does (I4 unchanged), an access-scoped rule is invisible to may_create,
  the global age gate is not operation-scoped, read_only strips a
  create-scoped grant so may_create refuses (I9), the TOML spellings
  "create"/"access" are pinned, a hand-constructed `operations` list that
  is EMPTY (unreachable via from_toml_str) is pinned unscoped for both
  operations — a deny rule carrying it still denies instead of being
  skipped into an allowing default — and validation rejects
  `operations = []`, unknown operation names, a restrict rule scoped to
  only `create` whose capabilities are not exactly `create`, and a
  restrict rule scoped away from `create` that grants `create`; rule names
  — validation rejects a rule named `default`, `min_bug_age_days` or
  `unavailable`, a name ending in `:unreadable-metadata`, a blank
  (empty or whitespace-only) name, and two rules sharing a name even when
  they are not adjacent, while near misses stay LEGAL (`default-allow`,
  `my-default`, `Default`, ` default`, `unreadable-metadata` without the
  colon), and every name `classify` actually emits is checked to be one
  validation rejects — with `Guard::assess`'s `"unavailable"` checked the
  same way in `guard_wiremock.rs`, so the reservation cannot drift from
  what the engine writes into a record; the
  shipped examples/policy.toml is pinned end to end against its own
  header: it parses, accepts filing into the desktop products, refuses an
  embargo-marked title everywhere, refuses filing elsewhere (omitted and
  claimed group lists alike), keeps existing world-readable desktop bugs
  fully readable (the issue-#26 regression surface), keeps group-restricted
  desktop bugs denied, and — since the "my-own-reports" identity rule ships
  commented out (Portability, above) — denies the caller's own
  group-restricted bug exactly like anyone else's, proving the shipped file
  never consults `created_by_me` at all; created_by_me — the TOML spelling
  `created_by_me = true|false` is pinned and an absent key is None;
  evaluate semantics ((true, Some(true)) holds, (true, Some(false)) fails,
  (true, None) is Unknown and a consulted rule then denies for a deny rule
  AND a restrict rule alike — the uniformity is pinned — and
  (false, Some(false)) holds); BugMeta::from_json establishes
  created_by_me only from a string creator plus a resolved caller (equal,
  unequal, case-insensitively equal; absent/non-string creator and a None
  caller are all None); needs_identity is false for a policy without
  identity criteria, true for an access-covering identity rule, and FALSE
  when the only identity rule is operations = ["create"]; may_create
  forces created_by_me true without any client or whoami (a create-covering
  deny rule on created_by_me = true refuses creation, one on
  created_by_me = false never matches a create); and the "my-own-reports"
  rule's ENABLED behaviour is pinned separately, against an inline literal
  reproducing the same rule ahead of a group-restricting deny rule (the
  shipped file cannot pin behaviour a commented-out rule never runs): with
  the caller known, a group-restricted bug the caller authored grants
  exactly read/comments/history/attachments and no write, the same bug
  authored by someone else stays Denied, and with identity UNKNOWN that
  bug, the foreign one, and a world-readable bug are all Denied — the
  whoami-failure blackout is pinned so it cannot be "fixed" into fail-open
  later; `global.identity_source`/`identity_login` — the default is
  `whoami` with no login, `declared` with a non-blank login parses,
  `declared` without (or with a blank) `identity_login` is a hard startup
  error, `identity_login` set under `whoami` is a hard startup error (the
  silently-ignored-key class of typo), and an unknown `identity_source`
  value is rejected; `resolve_caller` under `declared` returns the login
  with ZERO HTTP requests (pinned against both `/rest/whoami` and
  `/rest/valid_login` with `expect(0)`); and I14 link scrubbing — a bare
  SCALAR in a `LINKED_ID_FIELDS` slot, which is what an instance answering
  where the REST API documents an ARRAY gives us, is blanked unless that id
  is disclosable and blanked outright when it is no id at all, looped over
  the constant so a field added to it later is covered too (served
  counterpart in `tools_wiremock.rs`; the arm was the fail-open half of
  #244), and every JSON number under a `cf_` key of a body is a link while
  a string is not (`any_json_number_in_a_cf_field_is_a_link`: a hidden
  scalar becomes null, a disclosable one is kept, hidden number items are
  dropped from a list and string items stay, a digit string is untouched,
    and `linked_bug_ids` collects the numbers only); a non-string
    `see_also` entry is dropped, a hidden local URL with it and a
    nameable one kept (`see_also_drops_non_string_entries`); and history kinds
  (`history_cf_changes_follow_kinds`) — a Bug ID field is strict (a hidden
  id scrubbed, a visible one kept, `""` and all-zero spellings kept,
  `see 7` and `7, 8` blanked: a custom value is never comma-split), an
  Other field is left alone whatever digits it holds, an unknown field
  is lenient (`8` scrubbed, `fixed in 7, 8` kept verbatim), a Bug List
  field is split like the core lists, `history_bug_ids` collects from
  exactly the kinds that may link, and `history_custom_fields` collects
  the distinct `cf_` names a history changes and nothing else; `url` is
  one opaque scalar, never split — a comma inside a URL is kept
  verbatim, a value naming a local bug is blanked unless each named bug
  may be named and kept whole when each may, a URL pointing elsewhere
  is left alone, and `history_bug_ids` gathers each embedded id,
  including `show_bug.cgi` with the `id` param after others and
  `rest/bug` by query id, while a `q` param, a non-link path holding
   `id=`, a host merely ending in ours, and id 0 name nothing; the
   embedded scan's query part ends at whitespace, a quote or a bracket,
   so an `id=` pair in the text after a URL is not mined (flipping that
   boundary predicate's `||` to `&&` survived a run until pinned); and
   `scalar_bug_id`'s early return stays a disjunction pinned by source,
   because the parse below it makes the flip behaviourally invisible; and
   a `Bug.update` response serves only `bugs[]` entries whose `id` was
  assessed (one with no numeric `id` dropped), drops a `bugs` key that
  is present but not an array while leaving a missing one alone, keeps
  an id-bearing change only as its scrubbed `added`/`removed` (any other
  key dropped, and any value that is not a string blanked (and the
  change dropped once neither half names anything)), keeps a foreign
  tracker's entry while dropping a local hidden one, and judges `url`
  and `cf_` changes by the same kinds as history except that an unknown
  `cf_` kind is split like a list while a cleared reading stays
  verbatim.
- Unit tests (#[cfg(test)] in crates/bugwarden-core/src/client.rs): a 400
  with code 114 is a `BugzillaError` whose code and status downcast and whose
  Display is the unchanged text; the code is read only inside an
  `"error": true` envelope (a proxy's non-2xx JSON, a string code and a float
  code give none); a gateway's HTML under 502 and a 200 non-JSON body are
  typed with no code; neither the type's Debug nor anyhow's alternate
  Debug carries the message; and `UpstreamStats` sums microseconds across
  requests into whole milliseconds (two sub-millisecond waits make one, so
  neither a `%` nor a `*` scale passes), the last status winning and a
  response-less request reading `None`.
- Unit tests (#[cfg(test)] in crates/bugwarden/src/server.rs): assemble_bug_info
  re-classification — a body embargoed after the verdict is refused, a body
  that now earns only summary is downgraded, a body granting neither read nor
  summary is refused, and refused/absent/up-front-denied ids yield byte-
  identical restricted entries; `window_text` and `cap_comment_text`
  treat an exact-cap input as whole and unmarked (the bounds are
  exclusive); the distinct-id bound; read-only delists
  create_bug and add_attachment (I13); the upload size gate measures decoded
  (never base64-encoded) bytes, is disabled at 0, and its refusal names no
  number; stdio without any key source fails at `BugWarden::new`
  construction, never at first request; and `identity_source = "declared"`
  under `KeyCustody::PerRequest` plus a `needs_identity()` policy fails at
  `BugWarden::new` construction naming both "declared" and "per-request",
  while the same policy under a server-held key builds successfully (A5);
  the write tools' upstream hint table — every row is found by its own
  (tool, code) at Assessed reach, only the 109 rows at Unassessed and none
  at Unhintable; the
  table names only the seven bug-update tools, lists no forbidden code
  (100/101/102/116/118/±32000/300–307/410), sets `any_reach` exactly on
  109 with a 109 row per tool, holds nothing but 109 for
  update_bug_dependencies and mark_as_duplicate, and repeats no key;
  create_bug and add_attachment never get a hint; hint texts carry no
  digit, `#` or newline; line 1 equals `audit_refusal_text` for all seven
  and a code-less failure is exactly line 1, 109 at Unhintable included;
  `payload_reach` per key (see_also is Unhintable whatever else is sent;
  resolution, a `cf_*` key, dupe_of, blocks and an unknown key are
  Unassessed; status plus comment, and priority alone, Assessed); and a
  plain transport-like error gives line 1; the read tools' refusal split
  (issue #338) — a coded and a transport-like error each answer the fixed
  line, the `warn` line carries the status and code but no text and the
  text rides a `debug` line, and a duplex drive of all six tools shows
  each arm wired to it, the `server_info` legs logging per endpoint; and
  the `comment_count` drop (#340) — `project_fields` omits the tally even
  when requested and the full-body strip keeps neighboring fields, both
  with neighbors asserted surviving; and the abandonment machinery — a
  zero-request drain records no upstream block while a post-request one
  records its count, dead slots are reaped only past 64 entries, and a
  drain that cannot write counts one failure.
- Unit tests (#[cfg(test)] in crates/bugwarden/src/config.rs): the key
  custody table — the mutual-exclusion error names both flags (each pinned
  with its env var, since `--api-key` is a substring of `--api-key-file`);
  empty, whitespace-only, and unreadable key files error naming the path;
  the file's content is trimmed (`"the-key\n"` => `Server("the-key")`);
  stdio resolves the key from the file as well as from --api-key; http with
  --api-key alone stays `PerRequest` (warn-and-ignore pinned against a
  silent upgrade to server-held custody); an empty --api-key-file value
  counts as absent; the startup log line states mode and source, never key
  material (I12); `Cli`'s Debug redacts the startup key (I12);
  server-held http custody under an identity-consulting policy warns at
  construction (crates/bugwarden/src/server.rs) that created_by_me now
  describes the service account for every client; a written port that is not
  a u16 (`host:`, `host:99999`, `host:abc`) is a startup error naming flag
  and entry while a bare host and a u16 port stay matchable (`>=` for `>` is
  identical — at equal lengths the byte lookup is `None` — so that one is
  documented, not tested); and the key-file permission warn fires exactly
  for group/other-readable files (0600 silent, 0640/0602 naming their paths,
  key material never logged, I12).
- Integration tests (crates/bugwarden-core/tests/guard_wiremock.rs, wiremock):
  quicksearch_window — pages stay full while visible bugs remain (no hole),
  consecutive pages tile the visible sequence disjointly (against a stable
  upstream order; an unstable one can drop a bug from every page, which hides
  more rather than less), a hidden bug never shortens a page, a deep offset is
  an empty page whether or not bugs were hidden, the scan bound is counted in
  requests, the scan target does not track `limit`, a page capped below the
  requested chunk size (Bugzilla's own `max_search_results`, for instance) is
  not read as end-of-results and the scan keeps going to fill the window, a
  1-row page cap still bounds the scan at 10 requests, id-less rows are dropped,
  rows repeated across chunks are served once, exhaustion and scan truncation look alike, zero limit
  touches nothing (and accounts for nothing) at a non-zero offset as well as at
  0 — where `needed` is non-zero, so the limit test alone stops the scan — a
  full chunk of visible bugs fills the quantised target in exactly ONE request,
  the 2000-row ceiling binds on its own against a server free to answer with
  more rows than it was asked for (four 500-row pages, well inside the
  10-request bound), no request asks for more rows than the budget has left
  (`limit` 200, then 50 once 1950 of the 2000 rows are scanned), the
  withheld-bugs debug line is emitted when and only when the scan dropped
  something (its count never reaches the client, I3 — the log and the audit
  record's `guard.scan` are where an operator sees it), `disclosable` cuts 201
  linked ids to the MAX_ASSESS_IDS * 8 = 200 fan-out bound in ONE request, the
  returned objects are the classified ones, and the scan accounting (issue #29)
  — `scanned` counts every upstream row examined and `dropped` is exactly the
  verdict-dropped ids, overshoot-region denials included, id-less rows and
  deduped repeats excluded, and both accumulate across chunks (a multi-chunk
  corpus with a drop in each chunk pins the per-chunk `extend`/`+=`);
  assess() deny for embargoed group; min-age deny; one request per distinct
  id whatever the answer (nonexistent vs withheld cost the same), repeated
  ids fetched once, no batch to poison; per-id
  fallback fail closed; comment privacy; error mapping — a 401 with code 306
  downcasts to a `BugzillaError` carrying that code and status, the typed
  error's own Debug is inside the key-absence check, and a transport error
  is not a `BugzillaError`; API key absent from
  error text (I12) — the I12 transport-error sites connect to
  `127.0.0.1:1` (a privileged port a non-root wiremock `bind(127.0.0.1:0)`
  cannot occupy); `assert!(addr.port() < 1024)` is the mutation-kill for a
  bind-then-drop of an ephemeral port (occupy; the accepted-connect arm
  is dropped), a 500 ms TCP probe refuses an address that timed out
  (this package's own copy of the probe the `bugwarden` crate shares
  from `tests/common/refused.rs` — see the otel unit-test bullet; a
  `#[path]` out of this package could not reach it, and
  `the_core_copy_matches` there pins the bodies modulo the timeout-panic
  sentence),
  the client call is capped at 2 s,
  and the assertion requires reqwest's `error sending request` so an
  empty or HTTP-status error cannot pass a bare `!contains(KEY)`
  (issue #115; known history, issue #127: PR #124 landed as `a0f535f`
  then `137e552` — the first still describes `127.0.0.2:1` and fails
  rust-macos; `main` is not rewritten); create_bug and add_attachment
  endpoint mapping (payload
  travels untouched to POST /rest/bug and /rest/bug/{id}/attachment);
  whoami endpoint mapping (GET /rest/whoami => the `name` login; a missing,
  non-string, or blank — empty/whitespace-only — name is a failure), the
  API key absent from a whoami transport error (I12), resolve_caller's
  laziness (zero requests without an identity criterion, one request with,
  failure mapped to None), and the classify projection itself — the bug
  mock answers only an include_fields carrying `creator`, so dropping the
  field from CLASSIFY_FIELDS fails the caller's-own-bug classification
  instead of passing on a fixture that volunteers fields nobody requested;
  valid_login endpoint mapping (GET /rest/valid_login?login=.. accepts
  both `{"result": bool}` and a bare bool for true AND false; any other
  shape — an object without a boolean `result`, a string, a number,
  `null` — is an ERROR, never silently read as `false`), the API key
  absent from a valid_login transport error (I12), and
  resolve_caller under `identity_source = "declared"` costing ZERO HTTP
  requests to either endpoint for one tool call.
- Unit tests (#[cfg(test)] in crates/bugwarden-core/src/custom_fields.rs)
  and integration tests (crates/bugwarden-core/tests/custom_fields_wiremock.rs,
  wiremock): the `type` code mapping — 6 is BugId, 22 and 7 are BugList,
  1-5 and 8-10 are Other while 0 and future codes settle nothing and are
  asked again, a digit string reads like a number, a missing or
  unreadable type and a name the answer omits settle nothing, an entry
  nobody asked for is ignored, and a name listed twice links if any entry
  does; only Other cannot link (Unknown fails closed); and the lookup on
  the wire — it asks for exactly the given names as repeated `names` keys
  plus `include_fields=name,type`, a repeat is answered from the cache and
  a widened set looks up only its new name, a 500 and a 404/code-51 batch
  leave every name of that batch Unknown and uncached so the next call
  asks again, a name a 200 omits is Unknown and asked again while its
  answered sibling is cached, a failed fresh lookup and a fresh answer
  omitting the name each drop the stale cached reading so the next cached
  read asks again, 60 names go out as 50 + 10 with every name
  asked exactly once, the fresh variant requests despite the cache and
  refreshes it, an empty name list is refused with `expect(0)` requests,
  and no error text carries the API key (I12); and the write side —
  `CustomLinkValue::parse` read as Bugzilla's `_check_bugid_field` reads
  (null, `""`, `"0"`, `0` and `"00"` name no bug; `7`, `"7"`, `" #7\n"` and
  `"007"` name 7; `"##7"`, `"#"`, `"+7"`, `"abc"`, `-7`, `7.0`, `1e3`,
  `true`, `[7]`, `{"id": 7}`, a u64 overflow, an Arabic-Indic digit, a
  NBSP edge and `"7, 8"` are unassessable), `custom_links` judges a Bug ID
  or unknown field as one scalar (a comma list, an array and text are
  unassessable there), a Bug List field item by item with one bad item
  tainting the field and the first offending key named, and skips an
  Other field whatever it holds, and `candidate_ids` counts every id a
  value could name under any kind — scalars, array items and comma pieces
   — as the request-only upper bound the cap is judged on; and the
  `contains(',')` fast path is behaviorally invisible (a comma-less string
  splits to its one scalar either way), so the guard collapsed to `true` is
  documented, not tested.
- Integration tests (crates/bugwarden-core/tests/discovery_wiremock.rs,
  wiremock): the discovery endpoints answer their documented envelopes, a
  field name travels as one percent-encoded path segment, the names
  `path_segments_mut` would rewrite (`""`, `.`, `..`, tab/CR/LF) are
   refused before any request, an all-digit name is refused the same way
   (Bugzilla routes that path form as a field id, issue #341) with
   `expect(0)` requests while a normal name still fetches, a degraded
   `server_info` endpoint leaves the fixed `unavailable` marker carrying
   no upstream text (and the all-failed error neither), three failed legs
   still serve the fourth with its three markers (the all-failed `&&` chain),
   and no error
   text carries the API key (I12).
- Integration tests (crates/bugwarden/tests/tools_wiremock.rs, wiremock +
  rmcp client over an in-memory duplex transport): the tools are CALLED
  through a real MCP session, so a tool that stops calling its guard fails
  a test rather than only a helper suite. Minimum bar: the write tools'
  upstream failures, against an upstream message naming bug 424242 and a
  forged `status=HACKED` — one row per bug-update tool returns exactly
  line 1 plus the literal hint and never the id, the forged pair or
  `bugzilla error`; withheld codes (100/101/102/116/118/32000/-32000/306)
  give exactly line 1, #323's own `dependency_loop_multi` naming 666
  included; the lookup is keyed on the tool (add_cc_to_bug 114 and
  add_comment 123 give line 1); the HTTP status never selects a hint (114
  under 200, 400 and 500 is byte-identical, and 101/404, 102/401, a
  code-less 401/404/500 and an HTML 502 give line 1); and an Unassessed
  request gets no hint (dependencies with 114 or 115, a status with a
  resolution and 123, fields with see_also, a `cf_*` key or a resolution
  and 107) while the same request without that key, with
   `resolution: ""`, or carrying a `cf_*` key with 109, is hinted, and a
   see_also link with 109 is exactly line 1; the read tools' upstream
   failures (issue #338), against the same 424242/`status=HACKED`
   message — one row per read tool returns exactly its fixed line and
   never the id, the forged pair or `bugzilla error`, the discovery
   tools' secondary endpoints refuse with the same line, 401/404/500, a
   code-less failure and an HTML 502 answer byte-identically, a
   single failed `server_info` endpoint degrades to the fixed
   `unavailable` marker, and a refused connection answers the fixed
   line with no key material; create_bug policy
   refusal and upstream refusal are byte-identical and each cost exactly one
  upstream request (nothing POSTed on the refused path, which instead burns
  a classify call against bug id 0); a claimed `groups` list never defeats
  a group deny rule and a group_restricted policy refuses all creation;
  an allowed create reaches POST /rest/bug and its body is the rewritten
  request — trimmed names, cleaned summary, skipped keywords, and the fields
  no criterion reads left padded — never the raw one, which is also what
  holds the call site to filing the object it judged; a padded product meets
  the deny rule for the product it resolves to, and the padded refusal
  behind it; a create-scoped rule placed
  ahead of a group-restricted deny rule both files into its products (the
  POST is reached) and leaves existing bugs in them searchable
  (issue #26); add_attachment refuses on a
  grant carrying `attachments` (read) without `attach` (write) and uploads
  on `attach`; the upload size cap refuses before anything is POSTed; the
  attachment `comment` travels as a plain string (Bug.add_attachment
  API shape), pinned by a wiremock body matcher; download_attachment
  windowing — head/tail selects lines of the whole text and max_chars
  alone caps it, each arriving as a plain TEXT block with the truncation
  object; an OVER-CAP attachment whose metadata `size` lies stays refused
  when the call asks for one line, byte-identically to the same call
  without the params, which pins the gate-then-window ordering (windowing
  runs after the decoded-size re-check, never around it); a call with NO
  windowing params is byte-identical to the pre-windowing response, blob
  resource and compact summary block included; an image and a binary
  payload keep their image/blob block and report `windowing_ignored`
  rather than erroring; and a denial is byte-identical with the params
  riding along (I2); a public attachment on a denied owning bug gets
  that denial with the blob never fetched (the metadata gate's `&&`);
  `bug_url` serves the canonical local URL with zero upstream requests,
  and `mcp_server_info` reports the configured `default_action` VALUE
  (`action_name`, not just its presence); the update-field surface
  (issue #38) — see_also travels as the `{"add": [..], "remove": [..]}`
  object with both sides present, keywords travel as add/remove and NEVER
  as the replace-all `set` (a catch-all PUT mock fails the test if any
  other body shape reaches Bugzilla), the five scalar fields
  (summary/url/whiteboard/version/target_milestone) land in one PUT body
  together with the attached comment, empty strings and empty lists are
  ignored (an expect(0) trap mock proves the ignored field never reaches
  the wire), a new-fields-only call against a policy-denied bug takes the
  uniform denial with zero PUTs, a see_also entry naming a policy-denied
  bug on THIS instance draws that bug's uniform denial with zero PUTs
  (I8/I14) while foreign-tracker entries are never assessed (the bug-7-only
  classify mock's expect(1) proves it), `see_also` inside `custom_fields` still
  errors on the `cf_` gate (I7) with zero upstream requests, and an
   all-empty call errors "At least one field must be specified" without
   contacting Bugzilla; self-references (issue #339) — a visible bug
   naming itself in an add list, or as its own duplicate_of,
   takes the fixed self text with one classify and zero PUTs (an
   expect(0) PUT trap proves it), a hidden bug_id or a hidden target
   named beside the self link still takes the uniform denial first,
   a remove naming the bug itself proceeds to the PUT (one classify
   plus one PUT), and non-self dependency/duplicate calls still
   succeed (the served-changes tests); Bug ID custom fields on
   served bodies (I14) —
  bug_info blanks a hidden `cf_*` number, keeps a visible one and leaves a
  digit string alone, and a bugs_quicksearch projection naming such a
  field is blanked the same way, both with `expect(0)` on
  `/rest/field/bug` (a body is judged by JSON type and never looks a field
  type up); Bug ID custom fields in history (I14) — a type-6 change naming
  a hidden bug is dropped while one naming a visible bug is kept and the
  same digits under a type-1 field are served, with the one lookup asking
  for exactly the history's `cf_` names; a lookup answering 500 fails
  closed (both digit values scrubbed, `fixed in 9` kept); a history with no
  `cf_` change makes no lookup (`expect(0)`); and a second history naming
  the same field is answered from the cache (`expect(1)`); Bug ID custom
  fields on writes (I7/I8/I14) — `update_bug_fields` draws the uniform
  denial for a hidden target spelled `999`, `"#999"` and `" 999 "` with
  `expect(0)` PUTs, the fixed refusal for `"CVE-x"`, `999.0`,
  `{"id": 999}`, `[999]` and `true` with the lookup and the bug's own check
  as each call's only requests and nothing PUT, draws the bug's uniform
  denial for every probe against a hidden bug — a name Bugzilla does not
  know, a free-text field, a numeric value — with the bug and every target
  classified all the same (the refusal issued first would be a
  field-name and field-kind oracle for a caller with no access at all),
  forwards a type-1 field's `999` unassessed (classify
  `expect(0)`, PUT `expect(1)`), fails closed on a lookup 500 and on the
  404/51 one unknown name draws for the whole batch — a free-text field's
  number is then assessed (the hidden id's uniform denial) and its text
  refused naming that field, the first in key order it could not judge,
  with the bug classified first and nothing PUT — (a number is
  assessed, text refused), clears on `null`, `""` and `0` classifying only
  the bug itself, makes no lookup without `custom_fields`, and looks up
  afresh on every write (two writes, two lookups); the cap counts custom
  field values on both tools (bug 7 + 24 see_also + `"999"`, and a create
  with 26 numeric values, both `got 26` at zero requests); `create_bug`'s
  four refusal legs — the policy withholds the product (the visible target
  still classified, `expect(1)`), a hidden target, a visible target with a
  POST 400, and an unassessable value beside a visible target — each
  return CREATE_DENIAL after exactly three requests on a fresh server; a
  lookup 500 on create is CREATE_DENIAL after two requests with POST
  `expect(0)`; under a file-anywhere plus my-own-reports policy a target
  visible only as the caller's own report is filed after one whoami (four
  requests), while a create without `custom_fields` makes no whoami and no
  lookup; the existing free-text custom field create pins the request
  list `[GET /rest/field/bug, POST /rest/bug]`; and the key-count cap on
  both tools — 51 custom fields, one of them null, are refused with the
  fixed text and no request at all (`received_requests` empty), 50, one of
  them a two-item list, are accepted after exactly one lookup (the lookup
  mock's `expect(1)`, the PUT or the POST reached) — keys are counted,
  never values — while a server.rs unit test drives both tools under
  per-request key custody with no key header: 51 fields draw the cap text
  as a tool result where one field draws the missing-header protocol
  error, so the cap precedes the key lookup; write responses (I14) —
  reopening a duplicate returns the same bytes whether its former target
  is hidden or visible, with the change gone and an `expect(0)` trap on
  that id's lookup; re-marking keeps the assessed new target and blanks
  the old one; each `Bug.update` tool serves `changes` naming an
  unassessed id with that id gone and the ids the call assessed kept, a
  URL holding a comma kept whole, a `url` value holding two local URLs
  blanked to the empty map when the second names a hidden bug and kept
  whole when each may be named, an envelope holding an extra id serving
  only the assessed entry with its scrubbed change asserted, and a `cf_*`
  change judged by the kinds the write learned with the type lookup
  parsed to its keys and values carrying no bug id; and identity
  end to end —
  issue #33's exact scenario (a my-own-reports restrict rule above a
  group_restricted deny: with whoami answering the caller, a
  group-restricted bug the caller authored is readable through bug_info
  while the same bug under a foreign creator takes the uniform denial), a
  whoami 500 makes the caller's own bug byte-identical to the
  foreign-creator denial (no oracle), the call-count contract (wiremock
  expect(1) whoami hits for one tool call under an identity policy,
  expect(0) under a policy without identity criteria), the caller threading
  beyond bug_info (the caller's own group-restricted bug stays in a
  bugs_quicksearch window while a foreign one is dropped, and serves its
  comments through bug_comments and its history through bug_history while
  a foreign one takes the uniform denial — every tool threads the caller
  by hand, so each pinned tool is its own mutation surface), the caller
  reaching a write gate (a carve-out granting `comment` on the caller's
  own reports POSTs the comment for the caller's bug and refuses a
  foreign one with nothing POSTed), and a whoami transport error leaking
  no API key into any client-visible text (I12); and the declared-login
  counterpart of the issue-#33 scenario — the same my-own-reports carve-out
  resolved via `identity_source = "declared"` grants the caller's own
  group-restricted bug through bug_info and denies a foreign one
  identically, with `expect(0)` whoami hits proving the endpoint is never
  touched; and bug_history windowing (issue #142) — with neither head nor
  tail the response is still the bare array (no envelope), the
  scrub-before-window ordering pin (an entry the I14 scrub dropped occupies
  no window slot, so `head=2` shows two SURVIVING entries and the hidden id
  appears nowhere in the text; run the other way the window would keep the
  dropped entry and serve one), head/tail/both windows reporting what they
  omitted and an overlapping pair omitting nothing, and window params
  against a policy-denied bug drawing the uniform denial byte-identical to
  the unwindowed call, with no truncation envelope and `expect(0)` history
  requests (I2) — nothing stops a later edit from hoisting the envelope
  around the whole handler, which would tell a denied bug from a
  nonexistent one; and `bugs_quicksearch` grouping (issue #143) — a grouped
  response ungroups back to the flat one bug for bug in order (grouping is
  a projection, not a filter) including a key the default `include_fields`
  omits, a grouped call over a hiding upstream is byte-identical to the
  same call over an upstream missing those rows and never names the hidden
  product in a header (a dropped row leaves no group, header or count —
  I3), group order follows the SERVED window and not sort order (products
  Z/A/Z group Z first; sorting the groups is the easy mutation and the
  unit fixture disagrees with sorted order for the same reason), a
  summary-redacted row still buckets and keeps `_redacted`, the id-list
  advisory `note` sits beside `groups` with the same text it has beside
  `bugs`, an empty `group_by` returns the flat response unchanged, an
  unknown key is refused with `expect(0)` upstream requests, and
  `group_by` riding a failing search still draws the bare "Search failed"
  (I2). Header key order is pinned as sorted-with-`bugs`-first in a unit
  test, since the tool description promises clients a shape; and the
  quicksearch predicate gate (#337) — bare terms, quoted phrases,
  `#`-id lists and servable predicates (`product`/`status`/`summary`/`P`
  shorthand) search, while each refused class
  (link/content/attachment/visibility/shortcut/alias/unknown/unbalanced)
  draws its fixed text with `expect(0)` upstream requests, byte-identical
  over hidden vs visible rows, the stripped-gate mutant failing the refusal
  tests; unit tests pin the allowlist against SUMMARY_FIELDS and the
  tokenizer edges (quoting, escapes, prefixes, status prefix); gate-level
  rows pin what the edge table misses — hash and dash-hash shortcuts
  after a comma, unbalanced and stray quotes, bare operator values,
  escaped colons and operators, and a quote past an escape (the advance
  must not leap over the opener); helper-shape tables pin the quoted,
  priority-shorthand and hash predicates row by row, and the keyword-skip
  redundancy and quoted-field refusal are pinned as defense-in-depth;
  timing-only mutants stay documented, not tested — loop-bound `<=`
  pairs with no observable difference, wall-clock durations no
  deterministic assertion can pin, deadline-razor waits whose only
  divergence is a measure-zero timing window, and operator pairs provable
  from their guards; and the
  `comment_count` drop (#340) — a BMO-shaped fixture carrying the tally
  is stripped on the bug_info default, bug_info projected, and
  quicksearch projected paths alike, with neighbors asserted surviving.
- Integration tests (crates/bugwarden/tests/preflight_wiremock.rs,
  wiremock): `BugWarden::preflight` — a missing `/rest/whoami` under
  server-held key custody plus an identity-consulting policy fails
  preflight naming `GET /rest/whoami` and `created_by_me`; a working
  `whoami` under the same custody/policy passes it (one request, verified
  by the mock's drop-time expectation); a policy without any identity
  criterion costs ZERO whoami requests at preflight (the laziness contract
  extends to startup); `KeyCustody::PerRequest` under an identity policy
  passes preflight (warn only) while issuing zero whoami requests, since
  there is no server-held key to verify it with (A5); a transport-level
  whoami failure leaks no API key into the preflight error text (I12); and
  the `declared` arm — a correct declared login passes preflight via one
  `valid_login` request and zero whoami requests, a login the key does NOT
  authenticate as fails preflight naming that login, and a transport-level
  `valid_login` failure fails preflight naming the endpoint; a
  `login_required` (code 410) refusal on either probe fails preflight
  naming the anonymous landing and the API key placement (for `whoami`,
  without the endpoint-existence wording), and the `valid_login`-false
  bail names the anonymous-landing possibility alongside the login.
- Integration tests (crates/bugwarden/tests/http_transport_wiremock.rs,
  wiremock + rmcp client over REAL streamable HTTP — the only harness in
  which the per-request key header physically exists; the wiremock upstream
  proves WHICH key served a request through an `api_key` query-param
  matcher): server-held mode serves a client presenting no credential at
  all, with the key file's trailing newline trimmed end to end; a
  client-sent key header in server-held mode is SERVED with the server's
  key — never rejected, never read, and nothing authenticating with the
  header's value reaches Bugzilla (expect(0) on that key); per-request mode
  still authenticates with the client's header; a missing header in
  per-request mode is a protocol-level invalid_request costing zero
  upstream requests; the key is resolved once at startup (rewriting the key
  file mid-flight changes nothing — the old key keeps serving); the
  guard's uniform denial text is byte-identical over http (I2 transport
  parity); and a `params._meta` traceparent sent over real streamable
  http lands its ids in the audit record with the response unchanged —
  the end-to-end proof that the wire `_meta` is read from where the SDK
  delivers it (`RequestContext.meta`), not from the params-struct field
  that stays empty over serialized transports; and the derived POST body
  cap (#52) — a ~5 MiB body is ADMITTED by a server whose policy sets
  `max_attachment_bytes = 6 MiB`, refused (413) once past that policy's
  derived cap, and the very same body is refused under the default policy,
  where the 4 MiB floor stands. The unit derivation itself is pinned in
  server.rs: `0` and the 2 MiB default both give the 4 MiB floor; 3 MiB
  gives 5 MiB (expansion plus the 1 MiB headroom); a cap ≡ 1 (mod 3) rounds
  the encoded size UP, which a truncating division would not; 47.25 MiB
  decoded lands exactly on the 64 MiB ceiling, one quantum below it still
  derives and one above clamps; and `u64::MAX` clamps to the ceiling rather
  than panicking, wrapping, or saturating into an unbounded body. Host
  validation (#117): an unparsable `--allowed-hosts` entry (`*`) is a
  startup error from `Cli::checked_allowed_hosts`, reached through
  `http_server_config` — the call `serve_http` and these tests take — and
  called by `main` itself before the policy load, the client, the
  preflight, the OTLP probe and the audit sink (see "Startup validation"),
  so it cannot reach rmcp as a silent deny-all. The info
  line and the unparsable refusal are also pinned in server.rs / config.rs
  unit tests (deleting either fails a test). Session-id provenance (#180),
  driven over the raw wire because the value in question is a header no
  rmcp client exposes: the `initialize` record carries the id rmcp minted
  and returned on the RESPONSE, and a tool call in that session carries
  the same one at a later `seq`; two sessions each join their own
  `initialize` rather than the nearest; a handshake-free request wearing
  a live session's `mcp-session-id` records NO id, never that session's,
  in both the refused and the SERVED shape (the served one is the C3
  hazard adoption widened, and the worse half — those records would
  describe work that actually happened); and — because the out-of-contract
  refusal is deliberately broader than rmcp's stateless routing — a
  declaration that stayed on the session branch is refused WITH its real
  id and joins its own `initialize`. That last arm is the only test
   pinning it, and the comment asserting it has been wrong once.
   Unit rows in crates/bugwarden/src/http_session.rs pin the delegation the
   wire rows ride on: an unknown id stays unknown, close deletes the entry
   it closed, a message for an unknown id is `SessionNotFound`, and a wired
   event store stays visible through the wrapper with none wired by default.
  The per-request lifecycle (#34 stage 2) is driven from the same raw
  harness, since no rmcp client sends the shape at all: a `tools/call`
  declaring `2026-07-28` and NO `clientInfo` anywhere is served, recorded
  once, names no client — the whole audit file is asserted free of
  `"rmcp"` — and carries `remote` but no session id; the same call
  declaring one records it verbatim (the row an unconditional `(None,
  None)` passes the first test on); a `tools/list` really does reach the
  enabled half of the SEP-2549 gate end to end; a `2026-07-28`
  `initialize` (`a_per_request_initialize_is_answered_with_a_session`) is
  answered with the handshake revision (`2025-11-25`), mints
  `mcp-session-id`, and the record carries that id — handshake-free
  `tools/call` still has none; a header-only
  `2026-07-28` with no `_meta` is refused by the transport (-32602) with
  nothing recorded, which is the barrier the handshake arm leans on; a
  session `tools/call` whose `_meta` names an unserved revision (-32022)
  or a served one without `clientCapabilities` (-32602) dies in rmcp
  before `call_tool` and writes no `tool_call` record
  (`a_pre_dispatch_rmcp_refusal_writes_no_tool_call_record`); and
  I13 and I2 are re-run on the path — a `--read-only`-pruned tool and a
  nonexistent name answer byte-identically, a policy-denied bug and a
  nonexistent one answer with the same uniform text. `list_tools` has its own
  refusal row — an out-of-contract declaration is refused and the answer names
  no tool at all — because listings are unrecorded, so deleting that arm is
  invisible to every record-based test and it was a surviving mutant until the
  row existed. Two in-process rows pin what no wire test could: the
  handshake arm answering with the client the server GREETED when a request
  smuggles a `clientInfo` into `_meta` WITHOUT a `protocolVersion` (that shape
  stays on the handshake arm, and `RequestContext::client_info()` would prefer
  the smuggled value while leaving every ordinary session working — it
  survived the whole suite), and a stdio per-request call KEEPING its
  process-scoped `session.id`, which is the deliberate asymmetry with http and
  was likewise pinned by nothing. The bearer gate and
  its scope split are re-run there too
  (crates/bugwarden/tests/http_auth_wiremock.rs): a per-request POST with no
  token is the same `401`, the read scope reaches a read tool but sees a
  write tool exactly as it sees a name that does not exist, and a read-scope
  listing carries no write tools.
- Configuration tests (crates/bugwarden/tests/env_config.rs, the REAL
  process environment): every flag is settable from the environment, which
  is what a container deployment configures through (#31/#32). ONE test by
  construction — it mutates process-global state, which is safe only while
  no other thread reads it, so the file holds exactly one and says so. It
  pins `MCP_ALLOWED_HOSTS` carrying a comma-separated list into separate
  trimmed entries, a space-containing value (`a b.example`) staying one
  unparsable entry rather than two hosts, an empty value reading as unset
  (validation off, not a list of one authority `host_is_allowed` skips,
  which would refuse every `Host`), `--allowed-hosts` beating the variable
  since clap takes one source and not the union, and
  `BUGZILLA_USE_AUTH_HEADER` being read exactly as `MCP_READ_ONLY` is —
  compared value for value over `true`/`false` and the nine spellings clap
  refuses, with `Ok(true)`/`Ok(false)` anchors so the parity assertion
  cannot pass on two flags that are both unset. Two structural siblings
  keep it from rotting: a `config.rs` unit test fails when any argument
  lacks an `env` fallback, and `tests/common/scrub_env.rs` holds the
  shared child-env scrub list to that same set, asserted from every
  spawning binary. That list also drops the eight proxy variables
  hyper-util reads (#239), which covers a spawned child's own calls and
  nothing else: the in-process harnesses, and the production client they
  drive against a loopback wiremock, assume no ambient proxy without a
  loopback bypass, stated once in `tests/common/pinned_cli.rs`. A
  repo-wide `.cargo/config.toml` `[env] NO_PROXY` was decided against
  (#247): cargo's `[env]` cannot override a caller's value without
  `force`, and hyper-util reads `NO_PROXY` before `no_proxy`, so an
  installed uppercase default would shadow a developer's lowercase list
  under every `cargo run`.
- Audit tests (crates/bugwarden/tests/audit_wiremock.rs + #[cfg(test)] in
  server.rs and audit.rs): one record per call for EVERY routed tool,
  refusal paths and protocol errors included; rotation — an exactly-full
  file is not rotated (the bound is exclusive), a missing live file is
  recreated instead of failing (partial-rotation recovery), and a real
  removal error fails the rotation rather than being swallowed; a dying
  sink logs exactly one rate-limited error line no matter how many
  records fail inside the interval; the partial-write fault hook tears a
  substantial prefix, not a stub; a handler that PANICS is
  answered `-32603` with the fixed text and no `data`, recorded once as
  `class: error` with no `response_bytes`, and followed by a served next
  call on the same session — audited and unaudited alike, with the panic
  payload absent from the reply and from every captured tracing line
  (#253; the probe is a panicking route added through rmcp's own
  `ToolRoute::new_dyn`, so no production path carries a test-only branch,
  and a 30s deadline now bounds three classes of await across these tests
  — every request sent through an rmcp client, the `initialize` handshake
  and a re-`initialize` on a live session included; every direct
  in-process `ServerHandler` await, `call_tool` reaching the same
  `dispatch` with no client or transport in between and `list_tools`
  alongside it; and every raw reqwest POST a harness aims at `/mcp`, which
  reqwest bounds because there is no single future to wrap — so a request
  the server never answers fails ONE test rather than parking the binary
  and everything cargo queues behind it, #254), and that recovery line is
  pinned at WARN rather than ERROR (#270), which is a level decision and
  not a weakened assertion — the same test also refuses a line that still
  says ERROR;
  the refusal map is total over the full router; responses are
  byte-identical with auditing off, on, and failing-open; suppressed ids
  are in the record and never in the envelope; a `bug_history` whose
  history changes a Bug ID custom field records the type lookup in
  `upstream.requests` (four requests, measured against wiremock), names
  exactly the scrubbed target in `suppressed_ids` — a type-1 field's
  all-digit value is served and never counted as a suppressed bug — and
  the next call costs one request less, the kind being cached; content
  and API-key canaries never reach the file;
  download_attachment's `attachment_window` note fires only when the
  window actually CUT something — twenty lines windowed to three record
  it under verdict served_filtered, while params whose window covers the
  whole text record no redaction at all, so a windowed-but-intact
  download does not read as a filtered serve; all three client-window
  notes (`attachment_window`, `history_window`, `comments_window`) keep
  the granting rule in the record, with a cell unit test pinning that
  against plain `note_redacted` still clearing it — the two sit side by
  side so neither can drift into the other; the fail-closed scopes
  (pre-dispatch gate proven by upstream request counts) via the sink's
  cfg(test) fault injection; the post-dispatch swap under
  `closed_writes_denials` — with a healthy handshake, add_comment against
  a 400/114 upstream is served hinted, and once the sink fails the same
  call is swapped for the bare `Failed to create a comment` with the POST
  still received, the one test that reaches the swap arm with a write
  result (#323); under `closed_writes_denials`, paired calls that differ
  only in something the guard hides (a private comment, a dropped search
  row, a scrubbed link, a `head`/`tail` window) get the identical refusal
  with the sink failing from the start and after a healthy handshake, and
  every routed tool has exactly one gate class; the transport-derived
  fail-mode defaults bound to their documented wording; the params
  allowlist (free text to `_len`, 1024-char truncation of values, and
  over-cap key names RELOCATED at both levels — an end-to-end served
  call carrying an over-cap key top level and under an allowlisted
  object, plus a prefix-sharing pair at each level, asserted per level
  so half a fix fails; a client key spelled like either reserved marker
  routed rather than passed through — `_overlong_keys`, and the `_len`
  reduction itself, that one end to end as well (#241); the boundary
  itself, in chars not bytes and with at-cap under it; and an ordinary
  record growing no marker, #220); the recorded tool name truncated on
  that same boundary at both reachable record sites, in chars not bytes
  and with at-cap under it, while the every-routed-tool walk above pins
  each served name byte-identical (#243); the recorded request id
  truncated on the same boundary at both derivations — over-cap cut to
  exactly the cap, at-cap kept, chars not bytes, the out-of-contract site
  too — and end-to-end a 4x-cap string id sent by raw per-request POST
  records exactly 1024 chars while the reply echoes the whole id (#248);
  and trace
  enrichment (issue #28) — the strict traceparent parser (the canonical
  W3C value and its flags-00 variant parse into their ids; empty,
  54-byte, 56-byte, and ~1 MiB values, uppercase hex, versions other
  than `00` including `ff` and the W3C forward-format, all-zero trace
  or span ids, non-hex bytes and spaces in every field, misplaced
  separators, surrounding whitespace, and a 55-byte multibyte-unicode
  value are all `None`, without panicking), a well-formed traceparent
  in `_meta` lands its ids in the tool record over the duplex transport
  with the response byte-identical to the meta-less call, a malformed
  one leaves the record without any `trace` bytes (and the rejected
  value never reaches the file), a guard-denied call keeps the uniform
  denial text while its record carries verdict and ids, the
  failing-sink pre-dispatch gate record carries the ids too, and a
  direct in-process `ServerHandler::call_tool` invocation with the
  traceparent in the params-struct meta and an empty `context.meta`
  pins the `CallToolRequestParams.meta` arm that no serialized
  transport can exercise; and search-window drop accounting (issue #29)
  — a search over hidden rows records `guard.scan` with the exact
  scanned/dropped counts, the dropped ids in `suppressed_ids`, and
  verdict `served_filtered`, while the served envelope carries not a
  byte of accounting and is byte-identical to the same window over an
  upstream where the hidden rows do not exist; with `suppressed_ids =
  false` the scan counts and `suppressed_ids_count` survive while the
  ids are elided; a clean search records `scan.dropped == 0` under
  verdict `served` (plus the cell-level note_scan merge tests and the
  schema golden in audit.rs — the pre-#29 still-deserializes test is
  gone with v1, replaced by the v2 pins below); and that
  grouping (issue #143) reshapes the envelope and nothing else — a
  grouped and a flat call over the same window record an EQUAL
  `GuardInfo` (same scan, verdict, suppressed ids, no new
  `redacted_fields`: hoisting a field into a header is not a
  redaction), with `group_by` recorded verbatim in `params` since it
  is allowlisted; and the `guard.rule` encoding (issue #67) — a call decided by the policy
  default records the literal `"default"`, on the deny side and the
  allow side alike, while a CLEAN search (no drops, so nothing the scan
  merge could have cleared) records no rule at all even though a named
  rule granted every row it served, since absence means "no single rule
  decided" and not "the default decided"; and schema v2
  (issue #34) — the three record goldens pin the v2 bytes, so a
  `SCHEMA_VERSION` revert, a serde rename or reorder, and (2 against 3 in
  the `tool_call` fixture) a swap of the two split counters each change
  them; `GOLDEN_TOOL_CALL_V1` is pinned as REJECTED with the rejection
  asserted to name `suppressed_count`, so dropping `deny_unknown_fields`
  or adding an `alias`/`default` that read a v1 line into a zeroed
  `suppressed_other_count` fails; each of the three v1 line shapes the
  break spares — a guard-less `tool_call`, an `initialize`, an
  `audit_gap` — still parses and still reads `v == 1`, pinning the exact
  scope so widening it takes a deliberate edit; neither `principal` nor
  `work_context` appears as a KEY in a record whose slots are `None`, so
  dropping either `skip_serializing_if` fails; and one record written
  through `AuditSink::record` is asserted to start with the literal
  `"v":2` — the goldens stamp `v` from a fixture, so that is the only
  test reaching `write_event`'s stamp; and the two suppression tallies
  (issue #68 at v2) — `bug_comments` AND `summarize_bug`, each on a call
  that drops three private comments while scrubbing two duplicate-marker
  ids in the SAME request, record `suppressed_ids_count == 2` and
  `suppressed_other_count == 3` over a two-element `suppressed_ids`, with
  the id list asserted equal to its OWN tally and to neither the other;
  the two numbers are unequal on purpose, so a swap of the fields fails
  where a single summed field structurally could not; and with
  `suppressed_ids = false` the same call still records `2` and `3` with
  no id at all — the id count is then the operator's only statement that
  two bugs were withheld, which a count re-derived from the emptied
  vector would have zeroed. One of those three private comments is itself
  a duplicate marker naming a third hidden bug, so the fixture DEFENDS
  the disjointness the two fields rest on: harvesting marker ids from the
  pre-filter comment list counts that one comment in both tallies and
  records `suppressed_ids_count == 3` over three ids, and both tools'
  tests fail on the number (plus the cell-level split tests in audit.rs,
  over a third asymmetric pair — one named id against three id-less
  suppressions noted in two calls — so a tally swap and a last-note-wins
  accumulator fail separately, and a second test pins that
  `suppressed_ids_count` comes from the id SET and not from the vector
  the config empties); and the counter's
  zero guard (issue #87) — a `bug_comments` call whose private filter
  dropped nothing records verdict `served`, both counts `0` and
  the rule that decided it, so deleting `note_suppressed_count`'s
  `n == 0` early return, which would merge `served_filtered` (rule-less,
  clearing the rule) on EVERY call of the three tools that feed the
  counter, fails on the verdict rather than on a count that stays `0`
  either way; and `list_attachments`, the id-less site whose guard fields
  no record assertion had reached (the one-record-per-call test calls the
  tool but reads only its envelope), records `suppressed_other_count == 2`
  over an EMPTY `suppressed_ids` with `suppressed_ids_count == 0` when
  the I5 gate drops private attachment metadata, and `served` with both
  counts zero over a listing of PUBLIC attachments the gate kept — a real "nothing was withheld" rather than
  an empty list's "nothing to withhold". Between them: deleting that
  counter call, counting the whole list rather than the drop, and adding
  any unconditional note beside it (a `note_redacted`, a rule-less
  `note_verdict`) — which the zero guard, living inside
  `note_suppressed_count`, cannot stop — are all detectable; and the
  empty-set guards at the note call sites themselves (issue #88), where
  the counter's zero guard reaches nothing: `note_suppressed` merges
  `served_filtered` whatever it is handed, so a call site that drops its
  `if !hidden.is_empty()` claims a filtered serve over an EMPTY
  `suppressed_ids` on every call, and `note_redacted` does the same over
  a `redacted_fields` naming a view the client was never put into. A
  `summarize_bug` call whose comments are all public and name one
  DISCLOSABLE bug records verdict `served`, both counts `0`, no
  id and the rule that decided it — pinning that tool's id-set guard and
  giving the counter's third call site the clean-call record #87 left it
  without; a `bug_info` call over a bug served whole whose only link the
  guard weighed and allowed records the same clean serve with an empty
  `redacted_fields`, pinning both of that tool's notes on the side no
  assertion had reached — its link suppression had only ever been read
  on a call that DID suppress, its redaction note on no record at all.
  The one shared fixture hands each id-set site a candidate to weigh
  instead of an empty set, and earns bug 7 a FULL grant rather than a
  summary view, so a clean record means "the guard withheld nothing" and
  not "there was nothing to withhold". The remaining note sites —
  `bug_history`'s and `bug_comments`' id sets, `bugs_quicksearch`'s two
  id sets and its redaction note — already fail on a clean-call record
  above, but over fixtures with nothing to weigh; and the OPPOSITE
  direction at the two `note_redacted` sites (issue #94), where the guard
  condition is correct and the hazard is the note never running at all.
  `if redacted` in `bug_info` and its `_redacted` equivalent in
  `bugs_quicksearch` could each be turned into `if false` with the whole
  suite green, because no test observed a non-empty `redacted_fields`
  produced by a TOOL CALL: the ones reached from a call were `is_empty()`
  checks a dead note satisfies trivially, and the non-empty ones drove
  the cell directly or serialised a hand-built `GuardInfo`. A `restrict`
  rule granting `summary` alone now drives a real summary view through
  each tool, and both records name `summary_view`. Neither fixture
  withholds anything else — both counts `0`, no id, and for the
  search `scan.dropped == 0` — so the projection is the only thing the
  `served_filtered` verdict can have come from; and a field outside
  `SUMMARY_FIELDS` (a whiteboard, an `assigned_to` from the tool's default projection)
  is asserted ABSENT from the envelope, so a policy that stopped
  restricting fails before any record is read. `bug_info` computes its
  verdict independently of the note, so a dead note there costs the field
  alone; the search's verdict comes from the note, so it costs the
  verdict too. The same blind spot elsewhere in the record: `request.id`
  and the handshake identity on a TOOL-CALL record had been read only off
  the hand-built schema fixtures, and are now asserted for every routed
  tool. `client.principal` and `client.work_context` are asserted
  absent on every routed tool of that walk, because nothing self-declared
  is ever promoted into either; both are pinned with a VALUE only over
  the hand-built golden, where an example binds no contract. The `upstream` block was the
  same blind spot until #118 gave it a production caller; the router
  walk now measures `upstream.requests` for every tool against what
  wiremock independently served, so a count that ignores its input dies
  on the fan-out (a served `bug_info` costs three — classify, body fetch,
  link disclosure — while `bug_url` and `mcp_server_info` touch nothing
  and keep the block absent). The refusal suite pins the denial side, where
  a denied `bug_info` costs two — the classify plus `disclosable`'s I2
  padding — against a refusal decided from the request alone, which
  costs zero. Outcome classes (issue #325) pin three shapes: an upstream
  500 on a read and on a write records `error` with the status and the
  numeric code; a request-alone refusal records `refused` with no upstream
  block and no code key on the raw line; and a code-less upstream 500
  records `error` with the status but still no code key — absent, never
  null. A Refused verdict WITH contact (the padded create refusal)
  records `refused`, never `error`. `latency_ms` needs a mounted response delay to be pinned
  at all, which is why it is asserted in the core suite and not off
  ambient timing: a threshold over a localhost round trip is either
  flaky or so loose a constant passes it, so the assertion is that a
  delayed request's total EXCEEDS an undelayed one's by most of the
  delay, and that the same delay reports within absolute bounds (a
  scale-invariant `*` passes the differential but not the window). The http `session.id` is now pinned end to end against the id on
  the wire (issue #180); `remote` is still observed only over a
  hand-built value, no harness serving with connect-info; stdio is
  pinned. The
  `bug_history` window (issue #142) is pinned on both sides: a `head` that
  actually omits entries records `history_window` in `redacted_fields`
  under verdict `served_filtered`, while params covering every entry stay
  a clean `served` with neither — an unconditional note would mark every
  windowed call filtered (#87/#88) — and the omitting arm additionally
  asserts `guard.rule` still names the rule that granted the call. On the
  `bug_comments` side that assertion is made twice over, because
  `default` is also what a misattribution would produce: once under a
  policy granting by NAME, and once beside an I5-dropped private comment,
  where the guard's own upgrade must clear the rule and the window beside
  it must not put it back. That pair pins the note ordering in the
  handler as much as the notes themselves. Response size accounting
  (issue #145) is pinned on all four of its arms: a served `bug_info`
  records exactly the length of the content the CLIENT received
  (recomputed from the client's own copy, so measuring anything but the
  served payload fails) and strictly more than the text inside it, so a
  regression to the text alone or to the whole `CallToolResult` fails on
  a byte count; a wholly denied call sizes by the caller's id width and
  nothing else — two same-width ids over a 4 KiB bug and a minimal one
  are EQUAL, a six-digit-wider id costs exactly six — while a partial
  denial, verdict `denied` over an envelope that still carries a served
  body, is strictly larger than the same denial alone, pinning that the
  verdict does not bound the size; and the three unmeasured sites record
  the field ABSENT rather than zero — the protocol error, the
  out-of-contract refusal, and the pre-dispatch gate, whose line is
  asserted not to contain the key at all, so `Some(0)` and a dropped
  `skip_serializing_if` (a `null`) fail alike. On the export side the
  attribute is asserted present as an Int and absent when the record
  carries no size. The pre-#145 still-deserializes test is gone with v1,
  for the reason the pre-#29 one is ("Schema v2" under "Audit stream").
- Panic-hook test (crates/bugwarden/tests/panic_hook.rs): one `#[test]`
  that re-executes itself. The claim is about a FILE DESCRIPTOR — over
  stdio fd 2 is the peer's pipe — so it is only proven by reading the
  descriptor the panic would have been written to, and an in-process
  capture proves nothing: a hook that CHAINED std's previous hook rather
  than replacing it puts both payloads on the real stderr and leaves any
  in-memory buffer spotless (measured; it is one of the file's two
  pre-fix shapes). The function is the parent when its marker environment
  variable is unset and the child when it is set. The child builds
  `main`'s subscriber shape — same filter source and `info` fallback,
  `CappedFields`, ANSI off, `std::io::stderr` — installs the hook, panics
  a NAMED thread and then an unnamed one with distinct marker payloads,
  and restores the previous hook before its own assertions so a failure
  there still prints. The parent spawns it with both descriptors on pipes
  under a 20 s budget and asserts over what arrived: two hook lines, ERROR
  then WARN, `bugwarden::panic_hook` as the target on both, `location`
  naming this test file (a different site each time), `thread` carrying
  the given name and then `<unnamed>`, both markers absent from stderr AND
  stdout, and a clean exit. Two more child runs pin the filter, which is
  now what decides whether a panic is reported at all: `RUST_LOG=error`
  yields exactly one line, and `error,bugwarden::panic_hook=warn` yields
  two. One test, not several, because the ERROR-then-WARN rule is about a
  PROCESS's first panic. Keeping the hook in the child also leaves the
  parent's own failures legible under libtest's hook.

  **No binary trigger.** `main`'s own call is pinned by reading main.rs:
  pinning the hook's line on the SHIPPED process's stderr, the way
  `binary_tracing_caps` pins every other line, would need a legitimate
  CLI, environment or configuration value that makes THAT process panic,
  and in this workspace's two crates none exists. Neither `main.rs` nor
  `config.rs`, `http_auth.rs`, `otel.rs`, `stdio.rs` or `audit.rs` holds a
  production `expect`, `unwrap`, `panic!` or `unreachable!`; the index and
  slice sites that do exist there — `audit.rs`'s traceparent parser,
  `audit.rs`'s export record slice (#279), `otel.rs`'s `hex_bytes`,
  `stdio.rs`'s newline scan — each check the length or the position
  before they index, so no operator or client value reaches one out of
  bounds. The one numeric CLI value is `--port`, a
  `u16` clap parses and no arithmetic touches; the rotation check adds the
  live file's own length, which no operator value can drive to a `u64`
  overflow even under the overflow checks a debug build has; and the
  binary has no `println!` or `print!` at all, so a full stdout cannot
  panic it either. The linked crates are a different matter — rmcp, axum,
  hyper and serde_json were not audited, and a panic in any of them now
  routes through the hook like any other — but none of them offers a
  trigger this suite could reach on purpose. Adding a panic an operator
  value can reach, so that a test could reach it too, would be a test-only
  path in production code. Nothing is lost on the mutation side:
  cargo-mutants generates no mutant that deletes a bare statement call, so
  `--list --file crates/bugwarden/src/main.rs` names nothing at the
  installation line and the scheduled job is unchanged either way.
  `serve_loop_failure` has no trigger either, for the same reason — no
  operator or client value panics rmcp's serve loop — so its two texts are
  pinned by main.rs's own unit tests, over a `JoinError` from a task that
  really panicked and one that was really aborted. Those texts are ALL
  those two tests pin — they do kill the classifier's two cargo-mutants
  return-value mutants, which is why mutants.yml's scope comment no longer
  says every line of main.rs needs a spawned process. The CALL SITE is a
  third test beside them, reading main.rs's own source instead of running
  anything: appending the error to the message restores the whole
  leak with every behavioural test and clippy green, so the arm is
  required to name the classifier, to `bail!` with what it returns, and to
  mention the bound error exactly twice — once binding it, once passing
  it. Same instrument as `http_auth.rs`'s constant-time comparison and for
  the same reason: seeing the difference at run time would take a trigger
  that only production code could carry.
- Identity tests (#[cfg(test)] in crates/bugwarden/src/server.rs and
  crates/bugwarden-core/src/client.rs; crates/bugwarden/tests/
  http_transport_wiremock.rs, crates/bugwarden/tests/binary_user_agent.rs
  and crates/bugwarden-core/tests/user_agent_wiremock.rs): what this build
  calls itself, in both directions. Inbound (issue #53) — `mcp_server_info`
  and the handshake report the same name and version, asserted as VALUES
  and against `Implementation::from_build_env()`, so an identity inherited
  from the SDK fails; the SDK's own default is pinned separately, so its
  drift reads as upstream news rather than a bug here; the identity is read
  back off a served session, `title` included, since that is the field a
  client displays in preference to the name; and `server/discover`, the
  handshake-free surface, names the same build and reaches nothing else.
  Outbound (issue #55) — the SHIPPED BINARY is spawned against a real
  HTTP server and its request read off the wire, because every assertion
  one call frame in (at `bugzilla_client`) still passes for a `main` that
  builds its own client; that run also pins `--use-auth-header` reaching
  the same constructor, since dropping it would put the key back in the
  URL. The name and repository are spelled out rather than read from the
  manifest the code reads, which would agree with any value the manifest
  took. In the library, the caller's value reaches the authenticated GET,
  the POST and PUT bodies and the unauthenticated `page.cgi` fetch, in
  BOTH auth modes — the header and the credential are chosen by one
  constructor, so a per-mode identity would send nothing at all in the
  other — and a blank or non-header-value identity fails at construction
  rather than going out anonymously.
- HTTP bearer tests (#[cfg(test)] in crates/bugwarden/src/http_auth.rs and
  crates/bugwarden/src/server.rs; crates/bugwarden/tests/
  http_auth_wiremock.rs): resolution — each of the five startup refusals,
  the 31/32-character boundary either side, each token alone and both
  together, and the error naming the VARIABLE and never its value; the wire —
  a request with no header, the wrong token, a token prefix, a non-Bearer
  scheme, a bare scheme and an unrouted path all get one BYTE-IDENTICAL empty
  `401`, compared as (status, `WWW-Authenticate`, body) against the
  no-header baseline, while the same paths with a valid token get the
  router's own answer; the scopes — the write token is offered and reaches
  every `WRITE_TOOLS` entry, the read listing is exactly the write listing
  minus them (so a mutation that empties it fails too), a read-scope write
  call is refused with the router's OWN unknown-tool error (read back from
  the live router rather than pinned as a literal, so an rmcp bump cannot
  make the two diverge silently) while a wiremock catch-all proves nothing
  was POSTed, and a read tool on the same session still serves; an oversized
  POST from a stranger is answered `401` by the gate and `413` only for a
  credentialed caller, which is what the 413-observability argument under
  "rmcp 3.12 usage notes" rests on; a scope-refused call leaves exactly ONE
  audit record, with no guard verdict, no upstream leg and neither
  `principal` nor `work_context`;
  scopes
  enforced with NO scope on the request serves an empty listing and refuses
  every name, the fail-closed branch `main` cannot reach; the constant-time
  comparison is pinned by source, since `ct_eq` and `==` are behaviorally
  identical and only the instruction sequence differs; refusal logging is
  bounded (five refusals, three lines) and carries no token; and the SHIPPED
  BINARY is spawned for the startup half, on a port this test already holds,
  so a `main` that bound before checking its credentials would fail with a
  bind error instead of the token error each case asserts, and a refused start
  with an `--audit-config` leaves no audit file on disk, pinning the other half
  of the ordering — with the same spawn proving a stdio start ignores tokens
  that would refuse an http one. An unparsable `MCP_ALLOWED_HOSTS` is held
  to that ordering too: with a server-held key and a `created_by_me` rule,
  so the preflight is a real `whoami`, the refused http start leaves no
  audit file and made no request, and a stdio start with the same value
  runs past startup. A malformed `--audit-config` document is held to it
  in every audit-config mode (#329): file alone, file beside an endpoint,
  `none` without one, and no decision beside an endpoint — the refused
  start names the configuration, made no Bugzilla or collector request,
  and left no audit file.
   `WRITE_TOOLS` is additionally pinned against every tool's own
   `read_only_hint` annotation, so the read scope cannot drift from what
   clients are told; `HttpEnv::is_empty` needs both slots empty (each
   single-token row pinned), an emptied variable reads as unset through a
   probe name nothing else reads, the four `AuthMode` display strings are
   pinned verbatim, the first refusal logs `refused=1` (the `*1` the
   bounded-log row still passes with), and the stdio ignore note fires on
   exactly the rows where a token or the insecure flag was ignored while
   the gate stays `None` on all four.
- Process-shutdown and stdio frame-cap tests
  (crates/bugwarden/tests/binary_shutdown.rs, the
  SHIPPED BINARY, Unix only): SIGTERM and SIGINT on an idle HTTP listener
  both exit `0` within 5s and log `received shutdown signal` — an unhandled
  SIGTERM still kills a non-PID-1 child, but with `code() == None`, so
  requiring `Some(0)` is what makes a missing handler fail; SIGTERM with a
  live streamable-HTTP session still exits `0` in the same bound, which is
  what `ct.cancel()` is for (axum's graceful shutdown alone waits for that
  connection); stdio SIGTERM during the initialize wait (where an unused
  stdio container sits) and after a completed handshake both exit `0` and
  log `received shutdown signal` too, with the child's stdin still held,
  so wrapping only `serve` or only `waiting` fails, and a handshake arm
  that only `return Ok(())` cannot go green on an EOF the harness handed
  it: the test's `Server` takes stdin out of the `Child` at spawn and
  holds it past `Child::wait`, which closes whatever stdin the `Child`
  still owns. The same spawned binary pins the stdio frame cap (#234) on
  three rows: 5 MiB with NO delimiter, written before the handshake, after
  an answered `server/discover` probe (#267) and after a completed
  handshake, each of which must exit `1` within the same bound and log
  bugwarden's own cap line — served on a bare `stdio()` no row exits at all,
  and without the over-cap flag `main` checks after `waiting()` the
  post-handshake row exits `0`, which is what rmcp's silent close makes of
  it. The needle is bugwarden's line, not rmcp's `Error reading from
  stream`, so an SDK reword cannot pass for the bound. All three rows also
  read the LEVELS off the same stderr (#272): the cap line is a WARN, the
  ERROR lines carrying a target of this workspace's own number exactly one
  (`serving error`) before the handshake and none after it, and rmcp's echo
  is still an ERROR on `rmcp::transport::async_rw` — asserted rather than
  merely tolerated, because that target and that level are exactly what the
  `RUST_LOG` directive documented above addresses. A pre-handshake stdin
  I/O error is a separate row
  (`stdio_a_pre_initialize_stdin_error_is_classified_as_failed`, Linux):
  closing the pty master under an outstanding slave read must classify as
  "the input stream failed before initialize", not "the stream ended"
  (#285). The `serving error` line of every handshake-failure arm is
  pinned at ERROR in the same file (`assert_over_cap_exit`,
  `assert_bounded_handshake_failure`), so none of those arms can be
  demoted unnoticed; before this, no test read either arm's level. A
  `bug_info` re-check flip additionally names itself on stderr (flipped
  and clean cases against exact upstream counts); deleting the `!` logs
  the wrong path, and no unit capture sees it.
- Startup-wiring tests (crates/bugwarden/tests/binary_startup_policy.rs,
  the SHIPPED BINARY): the three `main.rs` sites only a process executes,
  which is why a hand mutation run found all three bare (#269). The I9
  tightening `policy.global.read_only |= cli.read_only` is driven from
  both sides. A `read_only = true` policy delists the write tools on its
  own AND still does with `--read-only` on top, `^=` there RE-ENABLING
  exactly the writes that policy forbade; the first of those two is not
  decoration, since it is the only thing at binary level pinning that
  `Policy::load` honours the field, and were the field ignored the
  mutant's `false ^ true` would restrict and survive. That pair has no
  one-variable control — (true, no flag) is already restricted, so the
  listing that still carries the write tools has to come from a
  deployment restricting nothing, and it proves only that the names exist
  to be removed. `read_only = false` plus the flag delists them too
  (`&=` never tightens), and there one policy file spawned twice makes
  the flag the only thing that varies. Every restricted listing is
  asserted EQUAL to the loosened one minus `WRITE_TOOLS`, so an empty
  listing, or one that lost a read tool, fails as well.
  `--audit-config` with no OTLP endpoint is the `FileOnly` arm: the
  operator's file appears where the document's `path` put it and holds
  the `initialize` record and EXACTLY ONE record for the served
  `mcp_server_info` call (I15 through the shipped binary), where deleting
  the arm substitutes `AuditConfig::fileless()` and writes nowhere.
  `path` is the setting this test observes, not the only one a healthy
  sink would show. The "auditing is OFF" warning is read off stderr in
  all three deployments — http with no sink warns, http with the file
  does not, stdio with no sink does not — which is what makes both its
  `==` and its `&&` load-bearing. Each log is read only as far as the
  startup line, which `main` logs after the warning on both transports,
  so a log without it is proof and not a race.
- Unit tests (#[cfg(test)] in crates/bugwarden/src/stdio.rs) at a 16-byte
  cap, for what the binary test cannot reach: a frame of exactly the cap is
  accepted both whole and split across chunks (`<=`, and the split half is
  the one a `>=` in the no-delimiter-yet branch breaks on every real
  stream); one byte past it is refused; the count is per frame, not a
  running total, pinned by a frame STRADDLING a chunk boundary, since within
  one chunk the scan starts from zero whether or not it resets; a frame that
  ends inside the tripping chunk is still refused, which counting only the
  bytes after the chunk's last delimiter would let through; the count
  survives a cancelled read (`tokio::io::duplex`), because rmcp keeps
  partial bytes across cancelled polls and a per-future count would restart
  mid-frame; the refusal is sticky; an under-cap stream passes through byte
  for byte, `\r\n` and empty frames included. One test drives the real
  `AsyncRwTransport::new_server` and asserts `receive()` is `None`, pinning
  the Err-to-close contract the exit-code path rests on against the next
  rmcp bump. `BugWarden::request_body_cap` is pinned equal to both
  `http_server_config()?.max_request_body_bytes` and the cap
  `stdio_transport()` hands the reader, across four policy values, so the
  two transports cannot drift apart; and the delimiter advance (`newline +
  1`) has no committed test — either arithmetic mutant hangs the scan
  instead of failing it, verified by hand with the multi-frame drain under
  `timeout 150`.
- Unit tests (#[cfg(test)] in crates/bugwarden/src/otel.rs): configuration
  resolution — an unset, emptied or blank endpoint resolves to NO
  configuration and a bad protocol beside it is therefore not an error,
  `http/protobuf` and an absent protocol are the only accepted transports
  and every other value names the variable and the accepted spelling, the
  logs path is appended once whether or not the endpoint ends in a slash,
  `OTEL_SERVICE_NAME` is trimmed and defaults to `bugwarden`, headers parse
  into pairs and are taken VERBATIM (percent-encoding is not decoded), and
  a malformed entry — no separator, an empty or whitespace-carrying name,
  an empty value, a newline in a value — is refused by POSITION with the
  pasted credential absent from the error (I12) while a trailing or
  doubled comma names no header and is not an error, and the logs-specific
  variables override their general twins, turn export on when set alone,
  fall back when emptied, and name themselves in a refusal; record
  shaping — the body
  is the given line unchanged, the documented attributes are all present,
  severity follows the kind (`audit_gap` ERROR, the rest INFO), a valid
  traceparent's ids reach the record as raw bytes and hex of the wrong
  width or alphabet reaches it as nothing; protobuf encoding — varints
  round-trip (including the canonical `300 = ac 02`), a request nests
  resource, scope and records with the OTLP field numbers, a batch is one
  request with one record each, and the trace ids land in the fixed-width
  byte fields, with both timestamps pinned BY FIELD NUMBER (1 and 11, and
  the reserved field 4 empty) and every severity pinned to its OTLP number
  and text — a stamp or a severity written where no reader looks for it is
  invisible to any assertion on the decoded value alone; drop accounting —
  sixteen single drops log exactly five
  lines (1, 2, 4, 8, 16), one 300-record batch crosses nine of them
  (1 through 256) and still logs once with the threshold moved to 512, and
  the line carries no endpoint and no header material; and `Pipeline`'s
  hand-written `Debug`
  carries neither, since `AuditSink`'s derived one would print it;
  the startup probe refuses a dead collector without naming the endpoint
  (I12) and leaves delivery marked failing. Four of these rows — the two
  delivery-accounting ones and the two startup-probe ones — post to the
  collector, and take the probed address the integration harnesses use
  (`refused_base_url`, `tests/common/refused.rs`, included into the
  library's test tree by `#[path]` the way `pinned_cli` is; that file
  states the rule and `bugwarden-core` keeps a copy it cannot share, see
  the `guard_wiremock.rs` bullet above). The three that shut the pipeline
  down before a record is queued never connect, so they keep a bare
  literal (issue #280). Where port 1 is filtered rather than closed the
  four now fail together inside `refused_base_url`, which names the
  address and the cause; before, the two delivery-accounting rows failed
  on pipeline state alone — a delivery not marked failing, a drop not
  counted — saying nothing about the box, while the two startup-probe
  rows still PASSED, each only once `PROBE_ATTEMPTS` had run out, at ten
  seconds an attempt. The host and the port their I12 assertions forbid
  are parsed back out of that same URL as a socket address, so neither
  the address nor a bracketed-v6 spelling of it can leave the assertions
  passing vacuously.
- Sink-selection tests (#[cfg(test)] in crates/bugwarden/src/audit.rs):
  the four deployments resolve, the two ambiguous spellings refuse naming
  both ways out, and `none` is exact bytes (`None` and `./none` are
  files). Exporter-as-sink: a fileless sink records through the exporter
 alone; a refused hand-off fails the record while the file still keeps
 it; delivery failure alone puts the sink in failure; undelivered losses
 surface as an `audit_gap`; the file write precedes the hand-off; and a
 fileless sink with no exporter refuses startup while the exporter-attached
 and file-bearing shapes pass beside it.
- Integration tests (crates/bugwarden/tests/otel_wiremock.rs, a wiremock
  OTLP collector beside the wiremock Bugzilla): a real tool call over a
  real MCP session arrives at `POST /v1/logs` as
  `application/x-protobuf`, decoded off the wire rather than through the
  encoder, carrying the documented attributes, `service.name`, INFO
  severity and the client's traceparent ids as bytes, with the
  `initialize` record exported beside it; the exported body is
  byte-identical to the file's line and appears exactly once (I12); a
  dead collector under `open` keeps serving, puts the sink in failure,
  and accounts the window with `audit_gap` (audit losses never ride the
  diagnostics drop counter), and the shutdown flush returns bounded; a
  mid-serve collector death under `closed_all` refuses with the tool's
  uniform failure text and recovery reopens the gate; an OTLP-only server
  serves, exports initialize and the tool call, and touches no
  filesystem; the startup probe retries through 503s until a racing
  collector answers; byte-bound batching splits many small records
  into several posts below the count limit, splits a count-full batch
  of large records by bytes, posts a lone oversized record alone, keeps
  audit first across a diagnostics byte split, and counts a 413 as
  delivered with no gap and no loss (#326); the shutdown tail splits
  over-bound batches within the byte bound on both streams, and
  exact-bound batches post once; an always-413 collector
  refuses the probe fast with the limit message on one attempt; and
  with no endpoint configured `resolve` yields
  nothing, no exporter is attached, the file still gets the record and a
  listening collector is never contacted. `otel_diagnostics.rs` is one
  test in a binary of its own
  (the layer only works through the one process-wide subscriber): a
  diagnostic reaches the collector with its FIELDS as well as its message
  and the `bugwarden.stream`/`log.target` attributes, an event emitted
  before the pipeline existed is dropped rather than exported, and nothing
  the export itself emits is exported: not this module's own target, and
  not its HTTP stack's, checked both by marker and by the `log.target` of
  every record that arrived, so the LIVE client's events are covered and
  not only the synthetic ones. That test runs the subscriber at `debug`,
  where the stack is loud enough to feed itself, and it finishes by
  asserting an idle server's export count stops moving — the difference
  between "the leak is plugged" and "the loop is dead". Its collector is a
  hand-rolled socket rather than a `MockServer` precisely because wiremock
  runs in-process and logs a line per request, which would feed the very
  loop under test. Unit rows pin delivery-transition logging, burst
  coalescing with exact delivery counts, cleared-var and blank-name
  fallbacks, bridge bookkeeping omission, the batch-size constant,
  Debug redaction, backoff span, healthy states, wall-clock plausibility,
  and peek/take loss-counter visibility; the cleared-var
  row lives in its own single-test binary, since process-environment
  mutation races any concurrent reader in a shared binary.
- CI: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace --locked`, `cargo deny check`, plus
  `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items --locked`
  over the workspace and again over the `gen` bin, and
  `cargo test --workspace --doc --locked`.
