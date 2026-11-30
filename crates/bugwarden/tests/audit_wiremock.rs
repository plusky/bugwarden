//! End-to-end tests of the audit stream against a mock Bugzilla.
//!
//! Each test builds a real [`BugWarden`] with auditing enabled, serves it
//! over an in-memory duplex transport, and calls the tools through an rmcp
//! MCP client — the same dispatch path a production client takes, so the
//! record-per-call guarantee is proven where it is enforced (the handler
//! wrapper), not in a helper. The sink writes a real JSONL file in a
//! tempdir; every assertion about "the record exists" reads that file
//! immediately after the call future resolves, which is the
//! persisted-before-response guarantee exercised end to end.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bugwarden::audit::{
    AuditConfig, AuditEvent, AuditEventKind, AuditSink, AuditState, FailMode, OutcomeClass,
    TransportKind, Verdict,
};
use bugwarden::config::Cli;
use bugwarden::server::{BugWarden, USER_AGENT};
use bugwarden_core::client::BugzillaClient;
use bugwarden_core::guard::Guard;
use bugwarden_core::policy::Policy;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::{RoleClient, RunningService};
use rmcp::ServiceExt as _;
use serde_json::{json, Value};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "common/deadline.rs"]
mod deadline;
#[path = "common/pinned_cli.rs"]
mod pinned_cli;

use deadline::bounded;
use pinned_cli::pinned;

/// The pin's own self-check, run in each binary that relies on it so a
/// single-binary `cargo test --test ...` still proves what its harness
/// claims. Both halves assert with their own message, so folding them into
/// one test costs no diagnosis.
#[test]
fn the_environment_pin_holds() {
    pinned_cli::assert_the_pin_drops_every_fallback::<Cli>();
    pinned_cli::assert_the_pin_neutralises_a_flag_added_later::<Cli>();
}

/// A served, audited server plus the handles the assertions need.
struct Audited {
    client: RunningService<RoleClient, ()>,
    audit_path: PathBuf,
    /// Owns the audit directory for the test's lifetime.
    _dir: tempfile::TempDir,
}

/// Serve a [`BugWarden`] built from `policy` with auditing on
/// (fail_mode = open, so nothing in here depends on refusal behavior),
/// and connect an MCP client over an in-memory duplex transport.
async fn audited_client_for(policy: &str, mock: &MockServer, api_key: &str) -> Audited {
    audited_client_with(policy, mock, api_key, true).await
}

/// As [`audited_client_for`], with the `suppressed_ids` record knob under
/// the test's control.
async fn audited_client_with(
    policy: &str,
    mock: &MockServer,
    api_key: &str,
    suppressed_ids: bool,
) -> Audited {
    let dir = tempfile::tempdir().expect("tempdir");
    let audit_path = dir.path().join("audit.jsonl");
    let sink = AuditSink::open(AuditConfig {
        path: Some(audit_path.clone()),
        fsync: false,
        fail_mode: None,
        rotate_max_bytes: 0,
        rotate_keep: 8,
        suppressed_ids,
    })
    .expect("audit sink must open");
    let audit = Arc::new(AuditState::new(
        sink,
        FailMode::Open,
        Some("sha256:policy-under-test".to_string()),
    ));

    let cfg: Arc<Cli> = Arc::new(pinned(&[
        "bugwarden",
        "--bugzilla-server",
        &mock.uri(),
        "--transport",
        "stdio",
        "--api-key",
        api_key,
    ]));
    let guard = Arc::new(Guard {
        policy: Policy::from_toml_str(policy).expect("test policy must parse"),
    });
    let bz =
        Arc::new(BugzillaClient::new(&mock.uri(), false, USER_AGENT).expect("client must build"));
    let server = BugWarden::new(cfg, guard, bz)
        .expect("server must build")
        .with_audit(audit);

    let (client_io, server_io) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        if let Ok(running) = server.serve(server_io).await {
            let _ = running.waiting().await;
        }
    });
    let client = bounded("the MCP handshake", ().serve(client_io))
        .await
        .expect("MCP handshake must succeed");
    Audited {
        client,
        audit_path,
        _dir: dir,
    }
}

/// An un-audited server over the same transport, for comparisons.
async fn plain_client_for(policy: &str, mock: &MockServer) -> RunningService<RoleClient, ()> {
    let cfg: Arc<Cli> = Arc::new(pinned(&[
        "bugwarden",
        "--bugzilla-server",
        &mock.uri(),
        "--transport",
        "stdio",
        "--api-key",
        "test-key",
    ]));
    let guard = Arc::new(Guard {
        policy: Policy::from_toml_str(policy).expect("test policy must parse"),
    });
    let bz =
        Arc::new(BugzillaClient::new(&mock.uri(), false, USER_AGENT).expect("client must build"));
    let server = BugWarden::new(cfg, guard, bz).expect("server must build");
    let (client_io, server_io) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        if let Ok(running) = server.serve(server_io).await {
            let _ = running.waiting().await;
        }
    });
    bounded("the MCP handshake", ().serve(client_io))
        .await
        .expect("MCP handshake must succeed")
}

async fn call(client: &RunningService<RoleClient, ()>, tool: &str, args: Value) -> CallToolResult {
    let Value::Object(args) = args else {
        panic!("tool arguments must be a JSON object");
    };
    bounded(
        &format!("the {tool} call"),
        client.call_tool(CallToolRequestParams::new(tool.to_string()).with_arguments(args)),
    )
    .await
    .expect("tool call must not be a protocol error")
}

/// Parse every line of the audit file (empty lines skipped, as the sink's
/// self-healing documents).
fn read_events(path: &Path) -> Vec<AuditEvent> {
    let s = std::fs::read_to_string(path).expect("audit file must be readable");
    s.lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).expect("every audit line must parse as AuditEvent"))
        .collect()
}

fn last_tool_call(events: &[AuditEvent]) -> &bugwarden::audit::ToolCallEvent {
    match &events.last().expect("at least one event").kind {
        AuditEventKind::ToolCall(tc) => tc,
        other => panic!("expected a tool_call record, got {other:?}"),
    }
}

fn world_bug(id: u64) -> Value {
    json!({
        "id": id,
        "summary": "a plain bug",
        "product": "openSUSE",
        "component": "Kernel",
        "status": "NEW",
        "severity": "normal",
        "priority": "P3",
        "keywords": [],
        "groups": [],
        "whiteboard": "",
        "creation_time": "2020-01-01T00:00:00Z",
    })
}

/// Mount a full fixture upstream: bug 7 (classify + bodies), the id=0
/// padding fetch, history/comments/attachments for 7, attachment 55,
/// write endpoints, server-info endpoints, and the quicksearch doc page.
/// Mounted so that every routed tool has a workable happy path.
async fn mount_fixture(mock: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [] })))
        .mount(mock)
        .await;
    // Catch-all for /rest/bug: classification and body fetches for id=7
    // and the quicksearch scan all serve bug 7. The quicksearch scan must
    // see an empty page past offset 0, or a short page no longer being
    // end-of-results makes it replay this single row up to the request
    // bound.
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .respond_with(|req: &wiremock::Request| {
            let q: std::collections::HashMap<_, _> = req.url.query_pairs().collect();
            if q.get("offset").is_some_and(|v| v != "0") {
                return ResponseTemplate::new(200).set_body_json(json!({ "bugs": [] }));
            }
            ResponseTemplate::new(200).set_body_json(json!({ "bugs": [world_bug(7)] }))
        })
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/7/history"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "bugs": [{ "history": [] }] })),
        )
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/7/comment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bugs": { "7": { "comments": [
                { "id": 1, "bug_id": 7, "is_private": false, "text": "public comment" },
            ] } }
        })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/7/attachment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": { "7": [] } })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/attachment/55"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "attachments": { "55": {
                "id": 55,
                "bug_id": 7,
                "is_private": false,
                "size": 3,
                "file_name": "log.txt",
                "content_type": "text/plain",
                "data": "QUFB",
            } }
        })))
        .mount(mock)
        .await;
    Mock::given(method("PUT"))
        .and(path("/rest/bug/7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [] })))
        .mount(mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/bug/7/comment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": 11 })))
        .mount(mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/bug/7/attachment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ids": [31] })))
        .mount(mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/bug"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": 4242 })))
        .mount(mock)
        .await;
    for (endpoint, body) in [
        ("/rest/version", json!({ "version": "5.0" })),
        ("/rest/extensions", json!({ "extensions": {} })),
        (
            "/rest/time",
            json!({ "web_time": "2026-01-01T00:00:00Z", "tz_name": "UTC" }),
        ),
        ("/rest/parameters", json!({ "parameters": {} })),
    ] {
        Mock::given(method("GET"))
            .and(path(endpoint))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(mock)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/page.cgi"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>quicksearch</html>"))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/product_enterable"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ids": [] })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/field/bug"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "fields": [] })))
        .mount(mock)
        .await;
}

/// Minimal valid arguments for each routed tool against [`mount_fixture`].
/// A new tool must be added here before the one-record-per-call test can
/// pass.
fn minimal_args(tool: &str) -> Value {
    match tool {
        "bug_info" => json!({ "bug_ids": [7] }),
        "bug_history" => json!({ "id": 7 }),
        "bug_comments" => json!({ "id": 7 }),
        "bugs_quicksearch" => json!({ "query": "kernel" }),
        "create_bug" => json!({
            "product": "openSUSE",
            "component": "core",
            "summary": "crash on start",
            "version": "1.0",
        }),
        "add_attachment" => json!({
            "bug_id": 7,
            "data": "QUFB",
            "file_name": "log.txt",
            "summary": "boot log",
            "content_type": "text/plain",
        }),
        "add_comment" => json!({ "bug_id": 7, "comment": "hello" }),
        "update_bug_status" => json!({ "bug_id": 7, "status": "NEW" }),
        "assign_bug" => json!({ "bug_id": 7, "assignee": "dev@example.org" }),
        "update_bug_fields" => json!({ "bug_id": 7, "priority": "P1" }),
        "update_bug_dependencies" => json!({ "bug_id": 7, "blocks_add": [7] }),
        "add_cc_to_bug" => json!({ "bug_id": 7, "cc_email": "cc@example.org" }),
        "mark_as_duplicate" => json!({ "bug_id": 7, "duplicate_of": 7 }),
        "list_attachments" => json!({ "bug_id": 7 }),
        "download_attachment" => json!({ "attachment_id": 55 }),
        "bug_url" => json!({ "bug_id": 7 }),
        "bugzilla_server_info" => json!({}),
        "bugzilla_products" => json!({}),
        "bug_fields" => json!({}),
        "quicksearch_syntax" => json!({}),
        "mcp_server_info" => json!({}),
        "summarize_bug" => json!({ "id": 7 }),
        other => panic!("no minimal args for tool {other} — extend the map"),
    }
}

/// Requests wiremock has actually served, the independent ground truth the
/// record's `upstream.requests` is measured against.
async fn upstream_hits(mock: &MockServer) -> usize {
    mock.received_requests()
        .await
        .expect("wiremock records requests by default")
        .len()
}

#[tokio::test]
async fn every_routed_tool_writes_exactly_one_record_per_call() {
    let mock = MockServer::start().await;
    mount_fixture(&mock).await;
    // allow_discovery = true so the full router — discovery tools included
    // (I16) — is exercised by this one-record-per-call guarantee (I15).
    let audited = audited_client_for("[global]\nallow_discovery = true\n", &mock, "test-key").await;

    let tools = bounded("tools/list", audited.client.list_all_tools())
        .await
        .expect("list_tools must succeed");
    assert!(!tools.is_empty(), "the router lists the tool surface");

    // The handshake wrote the initialize record.
    let mut expected = 1;
    assert_eq!(read_events(&audited.audit_path).len(), expected);
    for tool in &tools {
        let before = upstream_hits(&mock).await;
        let _ = call(&audited.client, &tool.name, minimal_args(&tool.name)).await;
        let hits = upstream_hits(&mock).await - before;
        expected += 1;
        // Read IMMEDIATELY after the response future resolves: the
        // record must already be on disk (persisted before response).
        let events = read_events(&audited.audit_path);
        assert_eq!(
            events.len(),
            expected,
            "calling {} must grow the file by exactly one record",
            tool.name
        );
        // Issue #94's fourth criterion, at the two record fields the same
        // blind spot covered: `request.id` and the handshake identity on a
        // TOOL-CALL record were read only off a hand-built `RequestInfo` /
        // `ClientInfo` in the schema fixtures, so both could be dropped to
        // `None` on every real call with the suite green. Checked here
        // because this is the one test that walks the whole router.
        let tc = last_tool_call(&events);
        // Byte-identical for every SERVED name, which is what keeps the
        // record cap on that same string invisible here (#243).
        assert_eq!(tc.request.tool, tool.name);
        assert!(
            tc.request.id.as_deref().is_some_and(|id| !id.is_empty()),
            "calling {} must record the JSON-RPC id the transport exposed: {:?}",
            tool.name,
            tc.request
        );
        assert!(
            tc.client.name.as_deref().is_some_and(|n| !n.is_empty()),
            "and the client that introduced itself in the handshake: {:?}",
            tc.client
        );
        assert!(
            tc.client.version.as_deref().is_some_and(|v| !v.is_empty()),
            "version too: {:?}",
            tc.client
        );
        assert_eq!(
            (
                tc.client.principal.as_deref(),
                tc.client.work_context.as_deref()
            ),
            (None, None),
            "and NEITHER server-verified slot on any routed tool: no verifier \
             exists, and nothing self-declared may be promoted into one \
             (#32, #34): {:?}",
            tc.client
        );
        // Issue #118, the same blind spot at the `upstream` block: it was
        // read only off the hand-built goldens. Measured against what
        // wiremock independently served, so a hardcoded count cannot pass
        // the whole walk — bug_info fans out to a classify plus a body
        // fetch, quicksearch_syntax makes its one non-REST page.cgi call,
        // and bug_url makes none.
        assert_eq!(
            tc.upstream.map_or(0, |u| u.requests) as usize,
            hits,
            "calling {} must record every upstream request it made: {:?}",
            tool.name,
            tc.upstream
        );
        assert_eq!(
            tc.upstream.is_some(),
            hits > 0,
            "and carry the block exactly when Bugzilla was contacted: {}",
            tool.name
        );
        if let Some(upstream) = tc.upstream {
            // The fixture answers 200 everywhere, so the recorded status is
            // the observed one and not a default. latency_ms is asserted
            // present only: against a localhost mock its magnitude rounds
            // to 0 ms and no threshold on it could fail.
            assert_eq!(
                upstream.status,
                Some(200),
                "and the status the fixture returned: {}",
                tool.name
            );
        }
    }
}

#[tokio::test]
async fn unguarded_read_tools_never_record_a_hiding_verdict() {
    // The outage gate serves these through `closed_writes_denials`, which
    // is only sound while the guard has nothing to say about them: a tool
    // that began recording a denial or a filtered serve would leak it
    // through that serving.
    let mock = MockServer::start().await;
    mount_fixture(&mock).await;
    let audited = audited_client_for(
        "default_action = \"deny\"\n[global]\nallow_discovery = true\n",
        &mock,
        "test-key",
    )
    .await;
    for tool in bugwarden::server::UNGUARDED_READ_TOOLS {
        let _ = call(&audited.client, tool, minimal_args(tool)).await;
        let events = read_events(&audited.audit_path);
        let verdict = last_tool_call(&events)
            .guard
            .as_ref()
            .map(|guard| guard.verdict);
        assert!(
            !matches!(verdict, Some(Verdict::Denied | Verdict::ServedFiltered)),
            "{tool} recorded {verdict:?}"
        );
    }
}

#[tokio::test]
async fn refusal_paths_write_exactly_one_record_each() {
    // hide-secret first (it decides bug 99); the group_restricted rule
    // makes may_create refuse ALL creation — the documented behaviour of
    // such a policy.
    let policy = concat!(
        "[[rule]]\nname = \"hide-secret\"\naction = \"deny\"\n",
        "[rule.match]\nproducts = [\"Secret*\"]\n",
        "[[rule]]\nname = \"group-restricted\"\naction = \"deny\"\n",
        "[rule.match]\ngroup_restricted = true\n",
    );
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [] })))
        .mount(&mock)
        .await;
    let mut secret = world_bug(99);
    secret["product"] = json!("SecretSauce");
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "99"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [secret] })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [world_bug(7)] })))
        .mount(&mock)
        .await;
    let audited = audited_client_for(policy, &mock, "test-key").await;

    let mut expected = 1; // initialize

    // `requests` is the upstream count the record must carry (issue #118):
    // a refusal decided from the request alone contacts Bugzilla not at all
    // and must leave the block absent, while a DENIAL still paid for the
    // classify that produced the verdict.
    let mut check = |events: Vec<AuditEvent>, verdict: Verdict, rule: Option<&str>, reqs: u32| {
        expected += 1;
        assert_eq!(events.len(), expected, "exactly one new record");
        let tc = last_tool_call(&events);
        let guard = tc.guard.as_ref().expect("the guard was consulted");
        assert_eq!(guard.verdict, verdict);
        assert_eq!(guard.rule.as_deref(), rule);
        assert_eq!(
            tc.upstream.map_or(0, |u| u.requests),
            reqs,
            "upstream requests: {:?}",
            tc.upstream
        );
        assert_eq!(tc.upstream.is_some(), reqs > 0);
    };

    // too_many_ids: 26 distinct ids.
    let ids: Vec<u64> = (1..=26).collect();
    let refused = call(&audited.client, "bug_info", json!({ "bug_ids": ids })).await;
    assert_eq!(refused.is_error, Some(true));
    check(read_events(&audited.audit_path), Verdict::Refused, None, 0);

    // Empty id list.
    let refused = call(&audited.client, "bug_info", json!({ "bug_ids": [] })).await;
    assert_eq!(refused.is_error, Some(true));
    check(read_events(&audited.audit_path), Verdict::Refused, None, 0);

    // A guard denial names its rule in the record — and nowhere else.
    let denied = call(&audited.client, "bug_history", json!({ "id": 99 })).await;
    assert_eq!(denied.is_error, Some(true));
    check(
        read_events(&audited.audit_path),
        Verdict::Denied,
        Some("hide-secret"),
        1,
    );
    // The denial is a well-formed response: outcome class stays ok.
    let events = read_events(&audited.audit_path);
    assert_eq!(last_tool_call(&events).outcome.class, OutcomeClass::Ok);

    // create_bug under a group_restricted policy: refused as requested.
    let refused = call(
        &audited.client,
        "create_bug",
        json!({
            "product": "openSUSE",
            "component": "core",
            "summary": "crash on start",
            "version": "1.0",
        }),
    )
    .await;
    assert_eq!(refused.is_error, Some(true));
    // The padded create refusal: no POST, but one classify against bug 0.
    check(read_events(&audited.audit_path), Verdict::Refused, None, 1);
    // A Refused verdict WITH contact stays refused, never error: the
    // padding request must not reclassify a client refusal as a Bugzilla
    // failure. cargo-mutants reaches this hole by flipping the match's
    // `&&` to `||`.
    let events = read_events(&audited.audit_path);
    assert_eq!(
        last_tool_call(&events).outcome.class,
        OutcomeClass::Refused,
        "a padded client refusal records refused"
    );

    // A DENIED bug_info: the classify that produced the verdict ran and the
    // link-disclosure padding after it did, but no body fetch — the exact
    // two-request shape, measured at the client's send choke point, which
    // no handler could have reported (the padding is inside the guard).
    let denied = call(&audited.client, "bug_info", json!({ "bug_ids": [99] })).await;
    // bug_info answers a denial inside its envelope's `restricted` list, so
    // this is a well-formed response — the denial lives in the record.
    assert_eq!(denied.is_error, Some(false));
    check(
        read_events(&audited.audit_path),
        Verdict::Denied,
        Some("hide-secret"),
        2,
    );

    // A pipeline pre-write refusal (mark_as_duplicate of itself) records
    // Refused with no rule: the guard assessed the bug (one classify) and
    // the refusal is read off the request alone, so no rule decided it.
    // cargo-mutants reaches this hole by replacing the pipeline's
    // note_refused with a no-op, which leaves the call verdict-less.
    let refused = call(
        &audited.client,
        "mark_as_duplicate",
        json!({ "bug_id": 7, "duplicate_of": 7 }),
    )
    .await;
    assert_eq!(refused.is_error, Some(true));
    check(read_events(&audited.audit_path), Verdict::Refused, None, 1);
}

#[tokio::test]
async fn unknown_attachment_id_records_a_ruleless_denial() {
    // The padding assessment against bug id 0 decides nothing, so its
    // denial carries no rule. cargo-mutants reaches this hole by forcing
    // the `assess_id == 0` match guard false, which falls through to the
    // unavailable-rule arm and names a rule on a verdict no rule decided.
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/attachment/999"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "attachments": {} })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [] })))
        .mount(&mock)
        .await;
    let audited = audited_client_for("", &mock, "test-key").await;
    let denied = call(
        &audited.client,
        "download_attachment",
        json!({ "attachment_id": 999 }),
    )
    .await;
    assert_eq!(denied.is_error, Some(true));
    let events = read_events(&audited.audit_path);
    let guard = last_tool_call(&events)
        .guard
        .as_ref()
        .expect("the guard was consulted");
    assert_eq!(guard.verdict, Verdict::Denied);
    assert_eq!(
        guard.rule.as_deref(),
        None,
        "a padding denial names no rule: {:?}",
        guard.rule
    );
}

#[tokio::test]
async fn unknown_attachment_id_still_pays_the_whoami_under_an_identity_policy() {
    // The bug-id-0 pad classifies through the scope, so the whoami is paid
    // even when the metadata fetch found nothing (I2): the lookup count is
    // a function of the policy alone. The record's upstream count pins it
    // here — whoami, metadata fetch, id-0 classify — and the whoami mock's
    // own `.expect(1)` pins it independently at the mock server.
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/whoami"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 1, "name": "reporter@example.com", "real_name": "Reporter",
        })))
        .expect(1)
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/attachment/999"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "attachments": {} })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [] })))
        .mount(&mock)
        .await;
    let policy = concat!(
        "[[rule]]\nname = \"my-own-reports\"\naction = \"restrict\"\n",
        "capabilities = [\"read\", \"comments\", \"history\", \"attachments\"]\n",
        "operations = [\"access\"]\n",
        "[rule.match]\ncreated_by_me = true\n",
        "[[rule]]\nname = \"group-restricted\"\naction = \"deny\"\n",
        "[rule.match]\ngroup_restricted = true\n",
    );
    let audited = audited_client_for(policy, &mock, "test-key").await;
    let before = upstream_hits(&mock).await;
    let denied = call(
        &audited.client,
        "download_attachment",
        json!({ "attachment_id": 999 }),
    )
    .await;
    assert_eq!(denied.is_error, Some(true));
    let hits = upstream_hits(&mock).await - before;
    assert_eq!(
        hits, 3,
        "the unknown-id download pays whoami + metadata + id-0 classify"
    );
    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    let guard = tc.guard.as_ref().expect("the guard was consulted");
    assert_eq!(guard.verdict, Verdict::Denied);
    assert_eq!(
        guard.rule.as_deref(),
        None,
        "a padding denial names no rule: {:?}",
        guard.rule
    );
    assert_eq!(
        tc.upstream.map_or(0, |u| u.requests) as usize,
        hits,
        "the record carries every upstream request it made: {:?}",
        tc.upstream
    );
}

#[tokio::test]
async fn a_default_decided_call_records_the_literal_default_rule() {
    // Issue #67: the policy default is a NAMED decision. Both arms of it
    // write the literal "default" into the record — an absent rule means
    // no single rule decided, which is a different statement. Asserted on
    // the audit record rather than on Access, because the record is what
    // a consumer reads.
    let mock = MockServer::start().await;
    mount_fixture(&mock).await;

    // Denying default, no rules at all: bug 7 is denied by the default.
    let audited = audited_client_for("default_action = \"deny\"\n", &mock, "test-key").await;
    let denied = call(&audited.client, "bug_history", json!({ "id": 7 })).await;
    assert_eq!(denied.is_error, Some(true));
    let events = read_events(&audited.audit_path);
    let guard = last_tool_call(&events)
        .guard
        .as_ref()
        .expect("the guard was consulted");
    assert_eq!(guard.verdict, Verdict::Denied);
    assert_eq!(
        guard.rule.as_deref(),
        Some("default"),
        "a default-decided denial is named, not rule-less"
    );

    // Allowing default, no rules at all: the same name on the serve side.
    let audited = audited_client_for("default_action = \"allow\"\n", &mock, "test-key").await;
    let served = call(&audited.client, "bug_history", json!({ "id": 7 })).await;
    assert_ne!(served.is_error, Some(true), "the history is served");
    let events = read_events(&audited.audit_path);
    let guard = last_tool_call(&events)
        .guard
        .as_ref()
        .expect("the guard was consulted");
    assert_eq!(guard.verdict, Verdict::Served);
    assert_eq!(
        guard.rule.as_deref(),
        Some("default"),
        "a default-decided serve is named too"
    );
}

/// `server::PARAM_VALUE_MAX_CHARS`, which is private. Mirrored rather
/// than inferred so the end-to-end record pins the cap's VALUE (#191) and
/// not merely the fact that something shortened the name.
const RECORDED_MAX_CHARS: usize = 1024;

#[tokio::test]
async fn unknown_and_stripped_tools_error_identically_and_still_record() {
    let mock = MockServer::start().await;
    let read_only = "[global]\nread_only = true\n";
    let audited = audited_client_for(read_only, &mock, "test-key").await;
    let plain = plain_client_for(read_only, &mock).await;

    // Unknown tool: the same protocol error with auditing on or off,
    // plus exactly one record with outcome error.
    let with_audit = bounded(
        "the audited no_such_tool call",
        audited
            .client
            .call_tool(CallToolRequestParams::new("no_such_tool".to_string())),
    )
    .await
    .expect_err("unknown tool is a protocol error");
    let without = bounded(
        "the unaudited no_such_tool call",
        plain.call_tool(CallToolRequestParams::new("no_such_tool".to_string())),
    )
    .await
    .expect_err("unknown tool is a protocol error");
    assert_eq!(
        format!("{with_audit:?}"),
        format!("{without:?}"),
        "auditing must not change the protocol error"
    );
    // Held against the oversized name below: the refusal names no tool,
    // so it cannot vary with one.
    let unknown_refusal = format!("{with_audit:?}");
    let events = read_events(&audited.audit_path);
    assert_eq!(events.len(), 2, "initialize + the failed call");
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "no_such_tool");
    assert_eq!(tc.outcome.class, OutcomeClass::Error);
    assert!(tc.guard.is_none(), "no guard ran for an unknown tool");

    // A write tool stripped by read-only mode (I13) is an unknown tool.
    let with_audit = bounded(
        "the audited add_comment call",
        audited.client.call_tool(
            CallToolRequestParams::new("add_comment".to_string()).with_arguments(
                serde_json::Map::from_iter([
                    ("bug_id".to_string(), json!(7)),
                    ("comment".to_string(), json!("hi")),
                ]),
            ),
        ),
    )
    .await
    .expect_err("a stripped tool is a protocol error");
    let without = bounded(
        "the unaudited add_comment call",
        plain.call_tool(
            CallToolRequestParams::new("add_comment".to_string()).with_arguments(
                serde_json::Map::from_iter([
                    ("bug_id".to_string(), json!(7)),
                    ("comment".to_string(), json!("hi")),
                ]),
            ),
        ),
    )
    .await
    .expect_err("a stripped tool is a protocol error");
    assert_eq!(format!("{with_audit:?}"), format!("{without:?}"));
    let events = read_events(&audited.audit_path);
    assert_eq!(events.len(), 3, "one more record for the stripped call");
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "add_comment");
    assert_eq!(tc.outcome.class, OutcomeClass::Error);
    // The comment body is not allowlisted even on this path.
    assert_eq!(tc.request.params["comment"], json!({ "_len": 4 }));

    // #243: an unknown name is unbounded client text on its way into the
    // file and the OTLP export, and it is recorded whatever it is. Four
    // times the cap, through the real transport.
    let huge = "z".repeat(RECORDED_MAX_CHARS * 4);
    let with_audit = bounded(
        "the audited oversized-name call",
        audited
            .client
            .call_tool(CallToolRequestParams::new(huge.clone())),
    )
    .await
    .expect_err("an unknown tool is a protocol error whatever its length");
    let without = bounded(
        "the unaudited oversized-name call",
        plain.call_tool(CallToolRequestParams::new(huge.clone())),
    )
    .await
    .expect_err("an unknown tool is a protocol error whatever its length");
    assert_eq!(
        format!("{with_audit:?}"),
        format!("{without:?}"),
        "auditing must not change the protocol error"
    );
    assert_eq!(
        format!("{with_audit:?}"),
        unknown_refusal,
        "and the same refusal a short unknown name gets: no echo of the name"
    );
    let events = read_events(&audited.audit_path);
    assert_eq!(events.len(), 4, "one record for the oversized name too");
    let tc = last_tool_call(&events);
    assert_eq!(tc.outcome.class, OutcomeClass::Error);
    assert_eq!(
        tc.request.tool.chars().count(),
        RECORDED_MAX_CHARS,
        "the recorded name is cut to the cap, not merely shortened"
    );
    assert_eq!(
        tc.request.tool,
        huge.chars().take(RECORDED_MAX_CHARS).collect::<String>(),
        "and it is that prefix verbatim — capped() appends no marker"
    );
}

/// Policy hiding every bug in a `Secret*` product.
const HIDE_SECRET_POLICY: &str = concat!(
    "[[rule]]\nname = \"hide-secret\"\naction = \"deny\"\n",
    "[rule.match]\nproducts = [\"Secret*\"]\n",
);

/// Bug 7 names the [`HIDE_SECRET_POLICY`]-hidden bug 666 twice: its
/// `depends_on` links it, and its history records the link being added.
/// Both are I14 scrub sites, so both must enrich the record.
async fn mount_hidden_link(mock: &MockServer) {
    let mut linked = world_bug(7);
    linked["depends_on"] = json!([666]);
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [linked] })))
        .mount(mock)
        .await;
    let mut secret = world_bug(666);
    secret["product"] = json!("SecretSauce");
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "666"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [secret] })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/7/history"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bugs": [{ "history": [{
                "when": "2020-01-02T00:00:00Z",
                "who": "dev@example.org",
                "changes": [
                    { "field_name": "depends_on", "added": "666", "removed": "" },
                ],
            }] }]
        })))
        .mount(mock)
        .await;
}

#[tokio::test]
async fn suppressed_ids_reach_the_log_never_the_envelope() {
    // Bug 7 depends on the policy-hidden bug 666: I14 scrubs the link
    // from the served envelope; the audit record carries the id.
    let mock = MockServer::start().await;
    mount_hidden_link(&mock).await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let result = call(&audited.client, "bug_info", json!({ "bug_ids": [7] })).await;
    assert_ne!(result.is_error, Some(true), "bug 7 itself is served");
    let envelope = serde_json::to_string(&result).unwrap();
    assert!(
        !envelope.contains("666"),
        "the hidden id must be scrubbed from the client envelope (I14): {envelope}"
    );

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(guard.verdict, Verdict::ServedFiltered);
    assert!(
        guard.suppressed_ids.contains(&666),
        "the audit record must carry the suppressed id: {:?}",
        guard.suppressed_ids
    );
    assert!(guard.suppressed_ids_count >= 1);
    assert_eq!(
        guard.suppressed_other_count, 0,
        "a scrubbed link is an ID suppression and lands in no other tally: {guard:?}"
    );
    assert_eq!(
        guard.policy_hash.as_deref(),
        Some("sha256:policy-under-test"),
        "records tie to the policy in force"
    );

    // The history of bug 7 names 666 too: the scrub site is a different
    // one, and its record must carry the id all the same.
    let result = call(&audited.client, "bug_history", json!({ "id": 7 })).await;
    assert_ne!(result.is_error, Some(true), "the history itself is served");
    let envelope = serde_json::to_string(&result).unwrap();
    assert!(
        !envelope.contains("666"),
        "the hidden id must be scrubbed from the served history (I14): {envelope}"
    );
    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "bug_history");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert!(
        guard.suppressed_ids.contains(&666),
        "the bug_history record must carry the scrubbed id: {:?}",
        guard.suppressed_ids
    );
}

#[tokio::test]
async fn suppressed_ids_off_records_the_count_never_the_ids() {
    // The same scenario with `suppressed_ids = false` in the audit config:
    // the record still counts the suppression but names no id — and the
    // served envelope is exactly as clean as with the knob on.
    let mock = MockServer::start().await;
    mount_hidden_link(&mock).await;
    let audited = audited_client_with(HIDE_SECRET_POLICY, &mock, "test-key", false).await;

    let result = call(&audited.client, "bug_info", json!({ "bug_ids": [7] })).await;
    assert_ne!(result.is_error, Some(true), "bug 7 itself is served");
    let envelope = serde_json::to_string(&result).unwrap();
    assert!(
        !envelope.contains("666"),
        "the hidden id must be scrubbed from the client envelope (I14): {envelope}"
    );

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(guard.verdict, Verdict::ServedFiltered);
    assert!(
        guard.suppressed_ids_count >= 1,
        "the id count survives the elision: {guard:?}"
    );
    assert_eq!(guard.suppressed_other_count, 0);
    assert!(
        guard.suppressed_ids.is_empty(),
        "ids are elided when the knob is off: {:?}",
        guard.suppressed_ids
    );
}

/// Bug 7's comments mix BOTH suppression populations in one call (issue
/// #68): three private comments the I5 gate drops, which carry no bug id
/// of their own, and two duplicate markers naming the
/// [`HIDE_SECRET_POLICY`]-hidden bugs 666 and 667, which do.
///
/// One of the three private comments is ITSELF a duplicate marker, naming
/// a third hidden bug 668. That comment is what makes the fixture defend
/// the disjointness the sum rests on rather than merely assume it: the
/// marker ids are harvested from the comments that SURVIVED the private
/// filter, so 668 is counted once as id-less content and never named —
/// total 5. Harvest the ids from the pre-filter list instead and the same
/// dropped comment is counted twice, once in each tally: 6, over a
/// three-id list. Both classify fetches are mounted so that mutation
/// fails on the NUMBER rather than on an unmatched mock.
async fn mount_mixed_suppression(mock: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [world_bug(7)] })))
        .mount(mock)
        .await;
    let secret = |id: u64| {
        let mut bug = world_bug(id);
        bug["product"] = json!("SecretSauce");
        bug
    };
    // The link-disclosure fetch asks for the whole candidate set at once.
    // Expected exactly once: without the expectation an id list the guard
    // never asks for still 404s into disclosable's fail-closed arm, which
    // withholds 666/667 anyway and leaves the fixture decorative.
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "666,667"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "bugs": [secret(666), secret(667)] })),
        )
        .expect(1)
        .mount(mock)
        .await;
    // Never requested while the harvest stays post-filter — mounted so a
    // pre-filter harvest gets a truthful answer and is caught by the
    // count, not by a 404.
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "666,667,668"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "bugs": [secret(666), secret(667), secret(668)] })),
        )
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/7/comment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bugs": { "7": { "comments": [
                { "id": 1, "bug_id": 7, "is_private": false, "text": "public comment" },
                { "id": 2, "bug_id": 7, "is_private": true, "text": "canary-private-8a1c one" },
                { "id": 3, "bug_id": 7, "is_private": true, "text": "canary-private-8a1c two" },
                // Private AND a duplicate marker: id-less content by the
                // only reading that keeps the two tallies disjoint.
                { "id": 4, "bug_id": 7, "is_private": true,
                  "text": "canary-private-8a1c *** Bug 668 has been marked as a duplicate of this bug ***" },
                { "id": 5, "bug_id": 7, "is_private": false,
                  "text": "*** Bug 666 has been marked as a duplicate of this bug ***" },
                { "id": 6, "bug_id": 7, "is_private": false,
                  "text": "*** Bug 667 has been marked as a duplicate of this bug ***" },
            ] } }
        })))
        .mount(mock)
        .await;
}

#[tokio::test]
async fn split_counters_report_both_populations_in_one_call() {
    // Issue #68 at schema v2: one call suppresses three id-less private
    // comments AND two duplicate-marker bug ids, and each population is
    // reported as itself. THE SEPARATING FIXTURE — 3 and 2 are different
    // numbers on purpose, so swapping the two fields fails here; a single
    // summed field structurally could not catch that.
    let mock = MockServer::start().await;
    mount_mixed_suppression(&mock).await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let result = call(&audited.client, "bug_comments", json!({ "id": 7 })).await;
    assert_ne!(result.is_error, Some(true), "bug 7's comments are served");
    let envelope = serde_json::to_string(&result).unwrap();
    for id in ["666", "667"] {
        assert!(
            !envelope.contains(id),
            "the hidden id must be scrubbed from the served comments (I14): {envelope}"
        );
    }
    assert!(
        !envelope.contains("canary-private-8a1c"),
        "the private comments must not reach the client (I5): {envelope}"
    );

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "bug_comments");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(guard.verdict, Verdict::ServedFiltered);
    assert_eq!(
        guard.suppressed_ids,
        vec![666, 667],
        "the surviving comments' marker ids are named, and 668's — noted \
         only inside a DROPPED private comment — is not: naming it would \
         count that one comment in both tallies"
    );
    assert_eq!(
        guard.suppressed_ids_count, 2,
        "the two withheld ids, counted as themselves: {guard:?}"
    );
    assert_eq!(
        guard.suppressed_other_count, 3,
        "the three id-less private comments, counted as themselves: {guard:?}"
    );
    assert_eq!(
        guard.suppressed_ids.len() as u64,
        guard.suppressed_ids_count,
        "the id list accounts for its own tally exactly, and for the other \
         one not at all: {guard:?}"
    );
}

#[tokio::test]
async fn summarize_bug_records_the_same_split_as_bug_comments() {
    // summarize_bug filters and scrubs the same comments as bug_comments
    // and notes both tallies from its own call site (server.rs), so this
    // diff changes the numbers it records too — it needs its own record,
    // not bug_comments' by analogy.
    let mock = MockServer::start().await;
    mount_mixed_suppression(&mock).await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let result = call(&audited.client, "summarize_bug", json!({ "id": 7 })).await;
    assert_ne!(result.is_error, Some(true), "the summary prompt is served");
    let envelope = serde_json::to_string(&result).unwrap();
    for id in ["666", "667", "668"] {
        assert!(
            !envelope.contains(id),
            "no hidden id may reach the summarization prompt (I14): {envelope}"
        );
    }
    assert!(
        !envelope.contains("canary-private-8a1c"),
        "no private comment may reach the summarization prompt (I5): {envelope}"
    );

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "summarize_bug");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(guard.verdict, Verdict::ServedFiltered);
    assert_eq!(
        guard.suppressed_ids,
        vec![666, 667],
        "the same two ids bug_comments names, and 668 no more than it does"
    );
    assert_eq!(
        guard.suppressed_ids_count, 2,
        "the same two ids, in the same field: {guard:?}"
    );
    assert_eq!(
        guard.suppressed_other_count, 3,
        "and the same three id-less comments: {guard:?}"
    );
}

#[tokio::test]
async fn split_counters_survive_the_ids_config() {
    // The same call under `suppressed_ids = false`, which is the case the
    // issue calls out: with no id list at all the two counts are the
    // operator's ONLY signal that anything was withheld (I3 keeps it from
    // the client). `suppressed_ids_count` must therefore come from the id
    // SET and not from the vector this switch empties.
    let mock = MockServer::start().await;
    mount_mixed_suppression(&mock).await;
    let audited = audited_client_with(HIDE_SECRET_POLICY, &mock, "test-key", false).await;

    let result = call(&audited.client, "bug_comments", json!({ "id": 7 })).await;
    assert_ne!(result.is_error, Some(true), "bug 7's comments are served");

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert!(
        guard.suppressed_ids.is_empty(),
        "ids are elided when the knob is off: {:?}",
        guard.suppressed_ids
    );
    assert_eq!(
        guard.suppressed_ids_count, 2,
        "the elided ids still COUNT — this is the operator's only remaining \
         statement that two bugs were withheld: {guard:?}"
    );
    assert_eq!(
        guard.suppressed_other_count, 3,
        "and the id-less tally is untouched by that switch: {guard:?}"
    );
}

#[tokio::test]
async fn bug_comments_with_nothing_filtered_stays_served_and_counts_zero() {
    // Issue #87: the id-less counter is fed on EVERY call of these tools,
    // with `0` on the common path where the private filter dropped
    // nothing. `note_suppressed_count` returns early on zero for exactly
    // that reason — without it this record would claim `served_filtered`
    // over an empty suppression, and the one field an operator filters on
    // to find the calls the guard acted upon would say the same thing
    // about every call.
    let mock = MockServer::start().await;
    mount_fixture(&mock).await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let result = call(&audited.client, "bug_comments", json!({ "id": 7 })).await;
    assert_ne!(result.is_error, Some(true), "bug 7's comments are served");

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "bug_comments");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(
        guard.verdict,
        Verdict::Served,
        "the fixture's only comment is public and names no bug, so nothing \
         was withheld: {guard:?}"
    );
    assert_eq!(guard.suppressed_ids_count, 0);
    assert_eq!(guard.suppressed_other_count, 0);
    assert!(guard.suppressed_ids.is_empty());
    assert_eq!(
        guard.rule.as_deref(),
        Some("default"),
        "and the rule that decided the call survives — a filtered merge \
         outranks a clean serve and would clear it"
    );
}

/// The counterpart to [`mount_hidden_link`]: bug 7 names bug 808 twice —
/// its `depends_on` links it, and its one comment is a duplicate marker
/// naming it — and 808 is a plain bug [`HIDE_SECRET_POLICY`] lets through.
/// That comment is public, so the I5 gate drops nothing either.
///
/// The point is that each id-set call site HAS a candidate to weigh: a
/// clean record over this fixture means "the guard withheld nothing", not
/// "there was nothing to withhold". A guard that never classified 808 —
/// or classified it and said no — fails closed and scrubs the link, which
/// shows up here as a suppression rather than as a pass.
///
/// Every row is load-bearing, which is the property a fixture built
/// against vacuity had better have: deleting 808's classification mock,
/// making 808 a hidden `Secret*` bug, dropping the `depends_on` link,
/// emptying the comment list, making the comment private, and replacing
/// the marker with plain text each turn one of the two tests below red.
async fn mount_disclosable_link(mock: &MockServer) {
    let mut linked = world_bug(7);
    linked["depends_on"] = json!([808]);
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [linked] })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "808"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [world_bug(808)] })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/7/comment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bugs": { "7": { "comments": [
                { "id": 1, "bug_id": 7, "is_private": false,
                  "text": "*** Bug 808 has been marked as a duplicate of this bug ***" },
            ] } }
        })))
        .mount(mock)
        .await;
}

#[tokio::test]
async fn summarize_bug_with_nothing_filtered_stays_served_and_counts_zero() {
    // Issue #88, the sibling of the bug_comments case above: summarize_bug
    // feeds BOTH tallies on every call — the id-less counter
    // unconditionally, the id set under `if !hidden.is_empty()`. Drop that
    // guard and `note_suppressed` fires with an empty iterator and merges
    // `served_filtered` into every summarize_bug record, over an empty
    // `suppressed_ids`; the one field an operator filters on to find the
    // calls the guard acted upon would then say the same thing about all
    // of them. The other tally leans on the `n == 0` early return inside
    // `note_suppressed_count`, which the issue #87 tests pin for
    // bug_comments and list_attachments but not at this third call site.
    let mock = MockServer::start().await;
    mount_disclosable_link(&mock).await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let result = call(&audited.client, "summarize_bug", json!({ "id": 7 })).await;
    assert_ne!(result.is_error, Some(true), "the summary prompt is served");
    let envelope = serde_json::to_string(&result).unwrap();
    assert!(
        envelope.contains("Bug 808 has been marked as a duplicate"),
        "the marker names a bug the policy allows, so the scrub keeps it \
         and the recorded zero means nothing was withheld: {envelope}"
    );

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "summarize_bug");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(
        guard.verdict,
        Verdict::Served,
        "every comment is public and the only bug they name is disclosable, \
         so nothing was withheld: {guard:?}"
    );
    assert_eq!(guard.suppressed_ids_count, 0);
    assert_eq!(guard.suppressed_other_count, 0);
    assert!(guard.suppressed_ids.is_empty());
    assert_eq!(
        guard.rule.as_deref(),
        Some("default"),
        "and the rule that decided the call survives — a filtered merge \
         outranks a clean serve and would clear it"
    );
}

#[tokio::test]
async fn bug_info_with_every_link_disclosable_stays_served_and_redacts_nothing() {
    // The same defect class at bug_info's two notes, neither of which
    // anything was pinning: the I14-scrubbed link ids under
    // `if !hidden_links.is_empty()`, and the summary-view marker under
    // `if redacted`. Both notes fire unconditionally once their guard is
    // gone, and either one merges `served_filtered` into every bug_info
    // record — the redaction note additionally naming a view the client
    // was never put into.
    let mock = MockServer::start().await;
    mount_disclosable_link(&mock).await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let result = call(&audited.client, "bug_info", json!({ "bug_ids": [7] })).await;
    assert_ne!(result.is_error, Some(true), "bug 7 is served");
    let envelope = serde_json::to_string(&result).unwrap();
    assert!(
        envelope.contains("808"),
        "the link names a bug the policy allows, so I14 keeps it and the \
         empty suppression means nothing was withheld: {envelope}"
    );

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "bug_info");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(
        guard.verdict,
        Verdict::Served,
        "bug 7 is served whole and its only link was disclosable: {guard:?}"
    );
    assert_eq!(guard.suppressed_ids_count, 0);
    assert_eq!(guard.suppressed_other_count, 0);
    assert!(guard.suppressed_ids.is_empty());
    assert!(
        guard.redacted_fields.is_empty(),
        "and the bug was served whole, not as a summary view: {:?}",
        guard.redacted_fields
    );
    assert_eq!(
        guard.rule.as_deref(),
        Some("default"),
        "and the rule that decided the call survives — a filtered merge \
         outranks a clean serve and would clear it"
    );
}

/// Bug 7's history as three plain status-change entries, with the
/// classify fetch and the id=0 link-disclosure padding — the minimal
/// mock a windowed `bug_history` call needs (issue #142).
async fn mount_windowed_history(mock: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [world_bug(7)] })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [] })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/7/history"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bugs": [{ "id": 7, "history": [
                { "when": "2020-01-01T00:00:00Z", "who": "dev@example.org", "changes": [
                    { "field_name": "status", "added": "CONFIRMED", "removed": "NEW" },
                ] },
                { "when": "2020-01-02T00:00:00Z", "who": "dev@example.org", "changes": [
                    { "field_name": "status", "added": "IN_PROGRESS", "removed": "CONFIRMED" },
                ] },
                { "when": "2020-01-03T00:00:00Z", "who": "dev@example.org", "changes": [
                    { "field_name": "status", "added": "RESOLVED", "removed": "IN_PROGRESS" },
                ] },
            ] }]
        })))
        .mount(mock)
        .await;
}

#[tokio::test]
async fn bug_history_windowing_records_the_omission_it_applied() {
    // Issue #142: head=1 over three entries omits two. The omission is
    // something the guard withheld from the served envelope, so the
    // record names it — redacted_fields carries "history_window" and the
    // verdict upgrades to served_filtered.
    let mock = MockServer::start().await;
    mount_windowed_history(&mock).await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let result = call(
        &audited.client,
        "bug_history",
        json!({ "id": 7, "head": 1 }),
    )
    .await;
    assert_ne!(
        result.is_error,
        Some(true),
        "the windowed history is served"
    );
    let text = result.content[0]
        .as_text()
        .expect("bug_history answers with text");
    let envelope: Value = serde_json::from_str(&text.text).expect("bug_history returns JSON");
    assert_eq!(envelope["history"].as_array().unwrap().len(), 1);
    assert_eq!(
        envelope["truncation"],
        json!({ "omitted_entries": 2, "shown_entries": 1 }),
        "the window omitted two of three: {envelope}"
    );

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "bug_history");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(
        guard.redacted_fields,
        vec!["history_window".to_string()],
        "the record names the window as the redaction it applied: {guard:?}"
    );
    assert_eq!(guard.verdict, Verdict::ServedFiltered);
    assert_eq!(
        guard.rule.as_deref(),
        Some("default"),
        "and the granting rule survives: the CLIENT asked for one entry, so \
         no rule decided the omission: {guard:?}"
    );
    assert_eq!(
        (guard.suppressed_ids_count, guard.suppressed_other_count),
        (0, 0),
        "nothing else was withheld, so the window is the ONLY thing the \
         filtered verdict can have come from: {guard:?}"
    );
    assert!(guard.suppressed_ids.is_empty());
}

#[tokio::test]
async fn bug_history_window_that_omits_nothing_stays_silent() {
    // The other half of issue #142's audit contract: params present but
    // nothing omitted (head covers every entry) is a CLEAN serve — the
    // envelope carries its zeros and the record gains no redacted field
    // and no filtered verdict. An unconditional note would mark every
    // windowed call served_filtered (#87/#88).
    let mock = MockServer::start().await;
    mount_windowed_history(&mock).await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let result = call(
        &audited.client,
        "bug_history",
        json!({ "id": 7, "head": 3, "tail": 3 }),
    )
    .await;
    assert_ne!(
        result.is_error,
        Some(true),
        "the windowed history is served"
    );
    let text = result.content[0]
        .as_text()
        .expect("bug_history answers with text");
    let envelope: Value = serde_json::from_str(&text.text).expect("bug_history returns JSON");
    assert_eq!(envelope["history"].as_array().unwrap().len(), 3);
    assert_eq!(
        envelope["truncation"],
        json!({ "omitted_entries": 0, "shown_entries": 3 }),
        "the overlapping windows omitted nothing: {envelope}"
    );

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "bug_history");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(
        guard.verdict,
        Verdict::Served,
        "a window that withheld nothing is a clean serve: {guard:?}"
    );
    assert!(
        guard.redacted_fields.is_empty(),
        "and the window note stays silent when nothing was omitted: {:?}",
        guard.redacted_fields
    );
    assert_eq!(guard.suppressed_ids_count, 0);
    assert_eq!(guard.suppressed_other_count, 0);
    assert!(guard.suppressed_ids.is_empty());
}

/// Policy granting `summary` and nothing else over the world product, so
/// every bug it matches is served as the [`Guard::summary_view`]
/// projection rather than whole — the one way a tool call reaches
/// `note_redacted`.
const SUMMARY_ONLY_POLICY: &str = concat!(
    "[[rule]]\nname = \"summaries-only\"\naction = \"restrict\"\n",
    "capabilities = [\"summary\"]\n",
    "[rule.match]\nproducts = [\"openSUSE\"]\n",
);

/// Bug 7 as [`SUMMARY_ONLY_POLICY`] sees it. The classification fetch is
/// the ONLY body bug_info gets — a summary grant earns no second fetch —
/// and the id=0 row answers the constant-cost link-disclosure padding a
/// projection with no link fields still pays (I2).
///
/// The whiteboard canary is what makes the fixture non-vacuous: it is not
/// a `SUMMARY_FIELDS` member, so a bug served whole and a bug served as a
/// projection are told apart by the envelope alone, and a policy that
/// stopped restricting would fail here before any record was read.
async fn mount_summary_only_bug(mock: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [] })))
        .mount(mock)
        .await;
    let mut bug = world_bug(7);
    bug["whiteboard"] = json!("canary-whole-body-4d21");
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [bug] })))
        .mount(mock)
        .await;
}

#[tokio::test]
async fn bug_info_over_a_summary_view_records_the_redaction_it_applied() {
    // Issue #94, the opposite direction from #88 at the same note: the
    // `if redacted` guard is CORRECT, and the hazard is the note never
    // running at all. Nothing observed a non-empty `redacted_fields`
    // produced by a tool call — the assertions reached from one are
    // `is_empty()` checks a dead note satisfies trivially, and the
    // non-empty ones drive the cell directly or serialise a hand-built
    // `GuardInfo`. The verdict beside the note is computed independently,
    // so a dead note still leaves the record reading `served_filtered`;
    // it just no longer says WHICH projection filtered the serve.
    let mock = MockServer::start().await;
    mount_summary_only_bug(&mock).await;
    let audited = audited_client_for(SUMMARY_ONLY_POLICY, &mock, "test-key").await;

    let result = call(&audited.client, "bug_info", json!({ "bug_ids": [7] })).await;
    assert_ne!(result.is_error, Some(true), "the summary view is served");
    let envelope = serde_json::to_string(&result).unwrap();
    assert!(
        envelope.contains("_redacted"),
        "the policy serves bug 7 as a summary view, not whole: {envelope}"
    );
    assert!(
        !envelope.contains("canary-whole-body-4d21"),
        "and the projection keeps no field outside SUMMARY_FIELDS: {envelope}"
    );

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "bug_info");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(
        guard.redacted_fields,
        vec!["summary_view".to_string()],
        "the record names the projection that produced the verdict: {guard:?}"
    );
    assert_eq!(guard.verdict, Verdict::ServedFiltered);
    assert_eq!(
        guard.rule.as_deref(),
        Some("summaries-only"),
        "and the restrict rule that granted the summary decided the call"
    );
    assert_eq!(
        (guard.suppressed_ids_count, guard.suppressed_other_count),
        (0, 0),
        "nothing else was withheld, so the summary view is the ONLY thing \
         the filtered verdict can have come from: {guard:?}"
    );
    assert!(guard.suppressed_ids.is_empty());
}

/// One row of bug 7's attachment metadata, as Bugzilla serves it with the
/// content excluded.
fn attachment(id: u64, is_private: bool, file_name: &str) -> Value {
    json!({
        "id": id,
        "bug_id": 7,
        "is_private": is_private,
        "file_name": file_name,
        "summary": "attached",
        "content_type": "text/plain",
        "size": 3,
    })
}

/// Serve `rows` as bug 7's attachment metadata — the `list_attachments`
/// counter site. The private rows are what the I5 gate drops, and what it
/// drops carries no bug id of its own: this tool names no ids at all, so
/// the call feeds the id-less tally and nothing else.
async fn mount_attachments(mock: &MockServer, rows: Vec<Value>) {
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [world_bug(7)] })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/7/attachment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": { "7": rows } })))
        .mount(mock)
        .await;
}

#[tokio::test]
async fn list_attachments_counts_the_private_metadata_it_dropped() {
    // Issue #87: the third id-less site. Two private attachments the I5
    // gate withheld are counted and never named, so this record carries a
    // non-zero count over an EMPTY id list — the shape only this tool
    // produces, and the reason nothing else was pinning its counter.
    let mock = MockServer::start().await;
    mount_attachments(
        &mock,
        vec![
            attachment(51, false, "log.txt"),
            attachment(52, true, "canary-private-3f7b-one.txt"),
            attachment(53, true, "canary-private-3f7b-two.txt"),
        ],
    )
    .await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let result = call(&audited.client, "list_attachments", json!({ "bug_id": 7 })).await;
    assert_ne!(result.is_error, Some(true), "the public metadata is served");
    let envelope = serde_json::to_string(&result).unwrap();
    assert!(
        !envelope.contains("canary-private-3f7b"),
        "private attachment metadata must not reach the client (I5): {envelope}"
    );
    // Nor into the operator's own stream: the record counts the drop, it
    // does not describe what was dropped.
    let raw = std::fs::read_to_string(&audited.audit_path).expect("audit file readable");
    assert!(
        !raw.contains("canary-private-3f7b"),
        "the withheld metadata must not reach the audit file either"
    );

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "list_attachments");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(guard.verdict, Verdict::ServedFiltered);
    assert_eq!(
        guard.suppressed_other_count, 2,
        "both dropped attachments are counted, id-lessly: {guard:?}"
    );
    assert_eq!(
        guard.suppressed_ids_count, 0,
        "attachment metadata names no bug, so the id tally stays empty: {guard:?}"
    );
    assert!(
        guard.suppressed_ids.is_empty(),
        "and neither is named — list_attachments names no ids at all: {:?}",
        guard.suppressed_ids
    );
}

#[tokio::test]
async fn list_attachments_with_nothing_private_stays_served_and_counts_zero() {
    // Issue #87 at the CALL SITE, which the zero guard alone does not
    // cover: an unconditional note added beside the counter — a
    // `note_redacted`, a rule-less `note_verdict` — leaves the `n == 0`
    // early return intact and still marks every clean listing
    // `served_filtered`.
    //
    // Two PUBLIC attachments rather than an empty list: the filter keeps
    // both, so the recorded zero means "nothing was withheld" and not
    // "there was nothing to withhold", and a counter fed the list length
    // instead of the drop fails here as well.
    let mock = MockServer::start().await;
    mount_attachments(
        &mock,
        vec![
            attachment(51, false, "log.txt"),
            attachment(52, false, "trace.txt"),
        ],
    )
    .await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let result = call(&audited.client, "list_attachments", json!({ "bug_id": 7 })).await;
    assert_ne!(result.is_error, Some(true), "both attachments are served");
    let envelope = serde_json::to_string(&result).unwrap();
    for file_name in ["log.txt", "trace.txt"] {
        assert!(
            envelope.contains(file_name),
            "the gate kept {file_name}, so nothing was withheld: {envelope}"
        );
    }

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "list_attachments");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(
        guard.verdict,
        Verdict::Served,
        "a listing that withheld nothing is a clean serve: {guard:?}"
    );
    assert_eq!(guard.suppressed_ids_count, 0);
    assert_eq!(guard.suppressed_other_count, 0);
    assert!(guard.suppressed_ids.is_empty());
    assert!(
        guard.redacted_fields.is_empty(),
        "and nothing was redacted from it either: {:?}",
        guard.redacted_fields
    );
}

/// Attachment 55 of bug 7 as a text payload of `data_b64`: the owning bug's
/// classification plus both attachment GETs (metadata and blob share the
/// path) — the `download_attachment` windowing fixture.
async fn mount_windowed_attachment(mock: &MockServer, data_b64: &str) {
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [world_bug(7)] })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/attachment/55"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "attachments": { "55": {
                "id": 55,
                "bug_id": 7,
                "is_private": false,
                "size": 128,
                "file_name": "log.txt",
                "content_type": "text/plain",
                "data": data_b64,
            } }
        })))
        .mount(mock)
        .await;
}

#[tokio::test]
async fn download_attachment_windowing_that_cuts_records_the_redaction() {
    // Twenty lines windowed to three: content was removed, so the record
    // must name the projection that did it — the same bar the summary_view
    // note is held to.
    use base64::{engine::general_purpose, Engine as _};
    let mock = MockServer::start().await;
    let text: String = (1..=20).map(|i| format!("log line {i}\n")).collect();
    mount_windowed_attachment(&mock, &general_purpose::STANDARD.encode(&text)).await;
    let audited = audited_client_for("", &mock, "test-key").await;

    let result = call(
        &audited.client,
        "download_attachment",
        json!({ "attachment_id": 55, "head_lines": 3 }),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "the window is served");

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "download_attachment");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(
        guard.redacted_fields,
        vec!["attachment_window".to_string()],
        "the record names the window that cut the payload: {guard:?}"
    );
    assert_eq!(guard.verdict, Verdict::ServedFiltered);
    assert_eq!(
        guard.rule.as_deref(),
        Some("default"),
        "and the granting rule survives: the CLIENT asked for three lines, \
         so no rule decided the cut: {guard:?}"
    );
}

#[tokio::test]
async fn download_attachment_windowing_that_cuts_nothing_records_no_redaction() {
    // Params present but the window covers the whole text: the note must
    // stay silent, or every windowed-but-intact download would read as a
    // filtered serve.
    use base64::{engine::general_purpose, Engine as _};
    let mock = MockServer::start().await;
    mount_windowed_attachment(&mock, &general_purpose::STANDARD.encode("alpha\nbeta\n")).await;
    let audited = audited_client_for("", &mock, "test-key").await;

    let result = call(
        &audited.client,
        "download_attachment",
        json!({ "attachment_id": 55, "head_lines": 10, "max_chars": 1000 }),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "the whole text is served");

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "download_attachment");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(
        guard.verdict,
        Verdict::Served,
        "nothing was cut, so the serve stays clean: {guard:?}"
    );
    assert!(
        guard.redacted_fields.is_empty(),
        "and no redaction is noted: {:?}",
        guard.redacted_fields
    );
}

/// Serve a quicksearch corpus (issue #29 tests): search requests are paged
/// by limit/offset the way Bugzilla pages them, and the I14 link-disclosure
/// classify fetch — which addresses bugs by id, not by query — gets an
/// empty answer (the corpus rows carry no link fields to disclose).
async fn mount_search_corpus(mock: &MockServer, rows: Vec<Value>) {
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .respond_with(move |req: &wiremock::Request| {
            let q: std::collections::HashMap<_, _> = req.url.query_pairs().collect();
            if !q.contains_key("quicksearch") {
                return ResponseTemplate::new(200).set_body_json(json!({ "bugs": [] }));
            }
            let get = |k: &str| q.get(k).and_then(|v| v.parse::<usize>().ok());
            let offset = get("offset").unwrap_or(0);
            let limit = get("limit").unwrap_or(rows.len());
            let page: Vec<_> = rows.iter().skip(offset).take(limit).cloned().collect();
            ResponseTemplate::new(200).set_body_json(json!({ "bugs": page }))
        })
        .mount(mock)
        .await;
}

/// A [`world_bug`] in the `Secret*` product the [`HIDE_SECRET_POLICY`]
/// denies.
fn secret_bug(id: u64) -> Value {
    let mut bug = world_bug(id);
    bug["product"] = json!("SecretSauce");
    bug
}

#[tokio::test]
async fn quicksearch_scan_accounting_reaches_the_record_never_the_envelope() {
    // Five upstream rows, two of them hidden: the record must say the scan
    // examined 5 and dropped 2 — and which two, through the existing
    // suppressed-ids machinery — while the envelope shows three bugs and
    // not a hint of accounting (I3).
    let mock = MockServer::start().await;
    mount_search_corpus(
        &mock,
        vec![
            world_bug(1),
            secret_bug(2),
            world_bug(3),
            secret_bug(4),
            world_bug(5),
        ],
    )
    .await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let result = call(&audited.client, "bugs_quicksearch", json!({ "query": "q" })).await;
    assert_ne!(result.is_error, Some(true), "the search is served");
    let envelope = serde_json::to_string(&result).unwrap();
    for leak in ["scanned", "dropped", "\"scan\""] {
        assert!(
            !envelope.contains(leak),
            "scan accounting leaked into the envelope: {envelope}"
        );
    }

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    let guard = tc.guard.as_ref().expect("guard info recorded");
    let scan = guard.scan.expect("a search records its scan");
    assert_eq!(scan.scanned, 5, "every upstream row was examined");
    assert_eq!(scan.dropped, 2, "the two hidden rows were dropped");
    assert_eq!(guard.verdict, Verdict::ServedFiltered);
    assert_eq!(
        guard.suppressed_ids,
        vec![2, 4],
        "the dropped ids ride the suppressed-ids machinery"
    );
    assert_eq!(guard.suppressed_ids_count, 2);
    assert_eq!(
        guard.suppressed_other_count, 0,
        "a dropped search row carries its own id, so nothing lands id-less"
    );
}

#[tokio::test]
async fn quicksearch_response_is_byte_identical_whether_or_not_rows_were_dropped() {
    // Acceptance (b) of issue #29, at the tool level with auditing ON: a
    // window that dropped hidden rows serializes byte-identically to the
    // same window over an upstream where those rows simply do not exist.
    let visible: Vec<u64> = vec![1, 3, 5, 6, 8, 9, 10, 11, 12];
    let mock_mixed = MockServer::start().await;
    mount_search_corpus(
        &mock_mixed,
        (1..=12)
            .map(|id| {
                if [2, 4, 7].contains(&id) {
                    secret_bug(id)
                } else {
                    world_bug(id)
                }
            })
            .collect(),
    )
    .await;
    let mock_clean = MockServer::start().await;
    mount_search_corpus(
        &mock_clean,
        visible.iter().map(|&id| world_bug(id)).collect(),
    )
    .await;

    let mixed = audited_client_for(HIDE_SECRET_POLICY, &mock_mixed, "test-key").await;
    let clean = audited_client_for(HIDE_SECRET_POLICY, &mock_clean, "test-key").await;
    let args = json!({ "query": "q", "limit": 4, "offset": 2 });
    let from_mixed = call(&mixed.client, "bugs_quicksearch", args.clone()).await;
    let from_clean = call(&clean.client, "bugs_quicksearch", args).await;
    assert_eq!(
        serde_json::to_string(&from_mixed).unwrap(),
        serde_json::to_string(&from_clean).unwrap(),
        "dropped rows must not change a single response byte (I3)"
    );

    // The difference lives in the records alone: the mixed scan dropped,
    // the clean scan did not.
    let mixed_events = read_events(&mixed.audit_path);
    let mixed_guard = last_tool_call(&mixed_events).guard.as_ref().unwrap();
    assert!(mixed_guard.scan.expect("scan recorded").dropped > 0);
    let clean_events = read_events(&clean.audit_path);
    let clean_guard = last_tool_call(&clean_events).guard.as_ref().unwrap();
    assert_eq!(clean_guard.scan.expect("scan recorded").dropped, 0);
}

#[tokio::test]
async fn quicksearch_changed_since_empty_page_ends_the_scan_in_one_request() {
    // An unchanged watch: the first upstream page is empty, so the
    // scan stops after that one request and serves an empty list.
    // The request carries the watch timestamp upstream, and the
    // record carries the param by value.
    let mock = MockServer::start().await;
    mount_search_corpus(&mock, vec![]).await;
    let audited = audited_client_for("", &mock, "test-key").await;

    let before = upstream_hits(&mock).await;
    let result = call(
        &audited.client,
        "bugs_quicksearch",
        json!({ "query": "kernel", "changed_since": "2099-01-01T00:00:00Z" }),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "the watch is served");
    let text: String = result
        .content
        .iter()
        .filter_map(|c| c.as_text())
        .map(|t| t.text.as_str())
        .collect();
    let envelope: Value = serde_json::from_str(&text).expect("the watch returns JSON");
    assert_eq!(
        envelope,
        json!({ "bugs": [] }),
        "no change is an empty list"
    );

    let received = mock
        .received_requests()
        .await
        .expect("the mock records requests");
    let searches: Vec<_> = received[before..]
        .iter()
        .filter(|r| r.url.query_pairs().any(|(k, _)| k == "quicksearch"))
        .collect();
    assert_eq!(searches.len(), 1, "the scan ends on the first empty page");
    assert!(
        searches[0]
            .url
            .query_pairs()
            .any(|(k, v)| k == "last_change_time" && v == "2099-01-01T00:00:00Z"),
        "the one scan request carries the watch timestamp"
    );

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    let hits = upstream_hits(&mock).await - before;
    assert_eq!(
        tc.upstream.map_or(0, |u| u.requests) as usize,
        hits,
        "the record counts every upstream request it made: {:?}",
        tc.upstream
    );
    assert_eq!(
        hits, 2,
        "one scan page plus the link-disclosure padding fetch every search pays"
    );
    assert_eq!(
        tc.request.params["changed_since"],
        json!("2099-01-01T00:00:00Z"),
        "an allowlisted param is recorded by value"
    );
}

#[tokio::test]
async fn quicksearch_group_by_reshapes_the_envelope_and_nothing_in_the_record() {
    // Issue #143: grouping runs after the audit block, so a grouped call and
    // a flat call over the same window must record the same guard info —
    // same scan, same verdict, same suppressed ids, no new redaction. Only
    // `params` differs, and it carries `group_by` by value (allowlisted: a
    // vocabulary field, not free text) rather than as `{"_len": n}`.
    let mock = MockServer::start().await;
    mount_search_corpus(&mock, vec![world_bug(1), secret_bug(2), world_bug(3)]).await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let flat = call(&audited.client, "bugs_quicksearch", json!({ "query": "q" })).await;
    assert_ne!(flat.is_error, Some(true), "the flat search is served");
    let flat_guard = last_tool_call(&read_events(&audited.audit_path))
        .guard
        .clone()
        .expect("guard info recorded");

    let grouped = call(
        &audited.client,
        "bugs_quicksearch",
        json!({ "query": "q", "group_by": "product,status" }),
    )
    .await;
    assert_ne!(grouped.is_error, Some(true), "the grouped search is served");
    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    let grouped_guard = tc.guard.as_ref().expect("guard info recorded");

    assert_eq!(
        *grouped_guard, flat_guard,
        "grouping must not move a single field of the guard record"
    );
    assert!(
        grouped_guard.redacted_fields.is_empty(),
        "hoisting a field into a group header is not a redaction: {:?}",
        grouped_guard.redacted_fields
    );
    assert_eq!(
        tc.request.params["group_by"],
        json!("product,status"),
        "an allowlisted vocabulary param is recorded verbatim"
    );
    assert!(
        serde_json::to_string(&grouped).unwrap().contains("groups"),
        "the envelope really was grouped"
    );
}

#[tokio::test]
async fn quicksearch_drop_count_survives_the_suppressed_ids_knob() {
    // Acceptance (c) of issue #29: with `suppressed_ids = false` the
    // record still counts what the scan dropped — it just names no id.
    let mock = MockServer::start().await;
    mount_search_corpus(&mock, vec![world_bug(1), secret_bug(2), world_bug(3)]).await;
    let audited = audited_client_with(HIDE_SECRET_POLICY, &mock, "test-key", false).await;

    let result = call(&audited.client, "bugs_quicksearch", json!({ "query": "q" })).await;
    assert_ne!(result.is_error, Some(true), "the search is served");

    let events = read_events(&audited.audit_path);
    let guard = last_tool_call(&events).guard.as_ref().unwrap();
    let scan = guard.scan.expect("a search records its scan");
    assert_eq!(scan.dropped, 1, "the count survives the elision");
    assert_eq!(scan.scanned, 3);
    assert!(guard.suppressed_ids_count >= 1, "so does the id count");
    assert_eq!(guard.suppressed_other_count, 0);
    assert!(
        guard.suppressed_ids.is_empty(),
        "ids are elided when the knob is off: {:?}",
        guard.suppressed_ids
    );
}

#[tokio::test]
async fn quicksearch_clean_scan_records_zero_drops_and_stays_served() {
    // A search that hid nothing still accounts for its scan — dropped = 0
    // is a statement, not an omission — and keeps the clean verdict.
    let mock = MockServer::start().await;
    mount_search_corpus(&mock, vec![world_bug(1), world_bug(2), world_bug(3)]).await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let result = call(&audited.client, "bugs_quicksearch", json!({ "query": "q" })).await;
    assert_ne!(result.is_error, Some(true), "the search is served");

    let events = read_events(&audited.audit_path);
    let guard = last_tool_call(&events).guard.as_ref().unwrap();
    assert_eq!(
        guard.scan,
        Some(bugwarden::audit::ScanInfo {
            scanned: 3,
            dropped: 0
        })
    );
    assert_eq!(guard.verdict, Verdict::Served, "a clean scan stays served");
    assert!(guard.suppressed_ids.is_empty());
    assert_eq!(guard.suppressed_ids_count, 0);
    assert_eq!(guard.suppressed_other_count, 0);
}

#[tokio::test]
async fn quicksearch_over_summary_views_records_the_redaction_it_applied() {
    // Issue #94 at the second `note_redacted` site. Every row the scan
    // kept was projected down to a summary view, and NOTHING was dropped:
    // `scan.dropped == 0` and an empty suppression leave the redaction
    // note as the sole reason this window is a filtered serve, so a note
    // that never fires fails on the verdict as well as on the field.
    //
    // `assigned_to` is in the tool's default projection and is not a
    // `SUMMARY_FIELDS` member, so it reaches the envelope only from a row
    // served whole — the fixture cannot pass by serving full bugs.
    let mock = MockServer::start().await;
    mount_search_corpus(
        &mock,
        (1..=3)
            .map(|id| {
                let mut bug = world_bug(id);
                bug["assigned_to"] = json!("canary-assignee-9e73@example.org");
                bug
            })
            .collect(),
    )
    .await;
    let audited = audited_client_for(SUMMARY_ONLY_POLICY, &mock, "test-key").await;

    let result = call(&audited.client, "bugs_quicksearch", json!({ "query": "q" })).await;
    assert_ne!(result.is_error, Some(true), "the search is served");
    let envelope = serde_json::to_string(&result).unwrap();
    assert!(
        envelope.contains("_redacted"),
        "every row the policy kept is a summary view: {envelope}"
    );
    assert!(
        !envelope.contains("canary-assignee-9e73"),
        "and a projected row carries no field outside SUMMARY_FIELDS, \
         whatever the client asked for: {envelope}"
    );

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "bugs_quicksearch");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(
        guard.redacted_fields,
        vec!["summary_view".to_string()],
        "the record names the projection every served row went through, \
         once for the window however many rows it covers: {guard:?}"
    );
    assert_eq!(
        guard.verdict,
        Verdict::ServedFiltered,
        "a window of projections is a filtered serve: {guard:?}"
    );
    assert_eq!(
        guard.scan,
        Some(bugwarden::audit::ScanInfo {
            scanned: 3,
            dropped: 0
        }),
        "and it is not the scan that filtered it — every row was kept"
    );
    assert_eq!(guard.suppressed_ids_count, 0);
    assert_eq!(guard.suppressed_other_count, 0);
    assert!(guard.suppressed_ids.is_empty());
}

#[tokio::test]
async fn quicksearch_records_no_rule_even_when_a_named_rule_judged_every_row() {
    // The other half of issue #67: a search verdict belongs to the WINDOW,
    // not to any one bug, so the record names no rule — here even though
    // `allow-openSUSE` is what granted every row it served. Asserted on a
    // CLEAN scan deliberately: once a scan drops rows it merges
    // served_filtered rule-lessly, which would clear any rule the search
    // had noted and make this assertion pass for the wrong reason.
    let policy = concat!(
        "default_action = \"deny\"\n",
        "[[rule]]\nname = \"allow-openSUSE\"\naction = \"allow\"\n",
        "[rule.match]\nproducts = [\"openSUSE\"]\n",
    );
    let mock = MockServer::start().await;
    mount_search_corpus(&mock, vec![world_bug(1), world_bug(2), world_bug(3)]).await;
    let audited = audited_client_for(policy, &mock, "test-key").await;

    let result = call(&audited.client, "bugs_quicksearch", json!({ "query": "q" })).await;
    assert_ne!(result.is_error, Some(true), "the search is served");

    let events = read_events(&audited.audit_path);
    let guard = last_tool_call(&events)
        .guard
        .as_ref()
        .expect("guard info recorded");
    assert_eq!(guard.verdict, Verdict::Served, "a clean scan stays served");
    assert_eq!(guard.scan.expect("a search records its scan").dropped, 0);
    assert_eq!(
        guard.rule.as_deref(),
        None,
        "no single rule decided the window"
    );
}

#[tokio::test]
async fn canary_content_never_reaches_the_audit_file() {
    const KEY_CANARY: &str = "canary-api-key-5c9e02";
    const SUMMARY_CANARY: &str = "canary-summary-77aa01";
    const COMMENT_CANARY: &str = "canary-comment-b3f604";
    const OUTGOING_CANARY: &str = "canary-outgoing-19dd08";

    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [] })))
        .mount(&mock)
        .await;
    let mut bug = world_bug(7);
    bug["summary"] = json!(SUMMARY_CANARY);
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [bug] })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/7/comment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bugs": { "7": { "comments": [
                { "id": 1, "bug_id": 7, "is_private": false, "text": COMMENT_CANARY },
            ] } }
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/bug/7/comment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": 11 })))
        .mount(&mock)
        .await;
    let audited = audited_client_for("", &mock, KEY_CANARY).await;

    let _ = call(&audited.client, "bug_info", json!({ "bug_ids": [7] })).await;
    let _ = call(&audited.client, "bug_comments", json!({ "id": 7 })).await;
    let _ = call(
        &audited.client,
        "add_comment",
        json!({ "bug_id": 7, "comment": OUTGOING_CANARY }),
    )
    .await;

    let raw = std::fs::read_to_string(&audited.audit_path).expect("audit file readable");
    for canary in [KEY_CANARY, SUMMARY_CANARY, COMMENT_CANARY, OUTGOING_CANARY] {
        assert!(
            !raw.contains(canary),
            "canary {canary} leaked into the audit file"
        );
    }
    // The outgoing comment appears as presence + size only.
    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "add_comment");
    let expected_len = serde_json::to_vec(&json!(OUTGOING_CANARY)).unwrap().len();
    assert_eq!(
        tc.request.params["comment"],
        json!({ "_len": expected_len })
    );
}

#[tokio::test]
async fn a_client_sent_len_marker_is_distinguishable_on_the_served_path() {
    // #241, end to end: one call carries `{"_len": 5}` under an
    // allowlisted key (copied verbatim, so forgeable without the
    // reservation) and under a non-allowlisted one (reduced by the
    // server). The allowlisted side must not carry a `_len` the server
    // did not write: it is told apart by shape, never by the number.
    // Off-schema keys on bug_url are ignored by serde, so this is the
    // served path.
    let mock = MockServer::start().await;
    mount_fixture(&mock).await;
    let audited = audited_client_for("", &mock, "test-key").await;

    let _ = call(
        &audited.client,
        "bug_url",
        json!({
            "bug_id": 7,
            "groups": { "_len": 5 },
            "custom_fields": { "_len": 5 },
        }),
    )
    .await;

    let events = read_events(&audited.audit_path);
    let calls: Vec<&bugwarden::audit::ToolCallEvent> = events
        .iter()
        .filter_map(|e| match &e.kind {
            AuditEventKind::ToolCall(tc) => Some(&**tc),
            _ => None,
        })
        .collect();
    let [tc] = calls.as_slice() else {
        panic!("exactly one tool-call record, got {}", calls.len());
    };
    assert_eq!(tc.request.tool, "bug_url");
    assert_eq!(tc.outcome.class, OutcomeClass::Ok, "the served path");

    let allowlisted = &tc.request.params["groups"];
    assert!(
        allowlisted.get("_len").is_none(),
        "a client-sent marker would be indistinguishable from the reduction"
    );
    let Some([entry]) = allowlisted
        .get("_overlong_keys")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
    else {
        panic!("the client's own _len key belongs under _overlong_keys, alone");
    };
    assert_eq!(
        entry,
        &json!({ "prefix": "_len", "key_chars": 4, "value": 5 }),
        "it is routed like any reserved name, keeping its true length"
    );
    let reduced = serde_json::to_vec(&json!({ "_len": 5 })).unwrap().len();
    assert_eq!(
        tc.request.params["custom_fields"],
        json!({ "_len": reduced }),
        "the server's own reduction, the only way _len reaches a record"
    );
}

#[tokio::test]
async fn initialize_writes_exactly_one_record_with_the_client_identity() {
    // Recorded unconditionally: auditing on means session starts are in
    // the stream — there is no configuration knob that turns this off.
    let mock = MockServer::start().await;
    let audited = audited_client_for("", &mock, "test-key").await;

    let events = read_events(&audited.audit_path);
    assert_eq!(events.len(), 1, "the handshake writes exactly one record");
    let init = match &events[0].kind {
        AuditEventKind::Initialize(init) => init,
        other => panic!("expected an initialize record, got {other:?}"),
    };
    assert!(
        init.client.name.as_deref().is_some_and(|n| !n.is_empty()),
        "client name recorded: {init:?}"
    );
    assert!(
        init.client.version.is_some(),
        "client version recorded: {init:?}"
    );
    assert!(
        init.protocol_version.is_some(),
        "protocol version recorded: {init:?}"
    );
    // Session info anchors the stdio session to the process.
    assert_eq!(events[0].session.transport, TransportKind::Stdio);
    let id = events[0].session.id.as_deref().expect("stdio session id");
    let (pid, _) = id.split_once('-').expect("session id is <pid>-<epoch>");
    assert_eq!(pid, std::process::id().to_string());
    assert_eq!(events[0].session.remote, None);
}

/// Mount classify + padding for bug 7 and serve `comments` from its
/// comment endpoint. Deliberately minimal: a windowing call reaching for
/// an unmounted endpoint must fail, not fall through a catch-all.
async fn mount_bug7_with_comments(mock: &MockServer, comments: Vec<Value>) {
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [world_bug(7)] })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [] })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/7/comment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bugs": { "7": { "comments": comments } }
        })))
        .mount(mock)
        .await;
}

fn six_public_comments() -> Vec<Value> {
    (1..=6)
        .map(|i| {
            json!({ "id": i, "bug_id": 7, "is_private": false, "text": format!("comment {i}") })
        })
        .collect()
}

/// Named grant over the world product. The windowing tests otherwise run
/// rule-less, where the surviving rule is the literal `default` — the same
/// value a misattribution would most plausibly produce.
const ALLOW_WORLD_POLICY: &str = concat!(
    "default_action = \"deny\"\n",
    "[[rule]]\nname = \"allow-openSUSE\"\naction = \"allow\"\n",
    "[rule.match]\nproducts = [\"openSUSE\"]\n",
);

#[tokio::test]
async fn bug_comments_window_keeps_the_named_rule_that_granted_the_call() {
    // Issue #67, the strong form: the record must name the rule that
    // GRANTED the call, not merely carry some rule. `default` cannot tell
    // those apart, so this one is granted by name.
    let mock = MockServer::start().await;
    mount_bug7_with_comments(&mock, six_public_comments()).await;
    let audited = audited_client_for(ALLOW_WORLD_POLICY, &mock, "test-key").await;

    let result = call(
        &audited.client,
        "bug_comments",
        json!({ "id": 7, "head": 1, "tail": 2 }),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "the window is served");

    let events = read_events(&audited.audit_path);
    let guard = last_tool_call(&events)
        .guard
        .clone()
        .expect("guard info recorded");
    assert_eq!(guard.redacted_fields, vec!["comments_window".to_string()]);
    assert_eq!(guard.verdict, Verdict::ServedFiltered);
    assert_eq!(
        guard.rule.as_deref(),
        Some("allow-openSUSE"),
        "the granting rule by name, so a fallback to `default` fails here: {guard:?}"
    );
    assert_eq!(guard.suppressed_ids_count, 0);
    assert_eq!(guard.suppressed_other_count, 0);
}

#[tokio::test]
async fn bug_comments_window_beside_an_i5_suppression_records_no_rule() {
    // The one production combination where keeping the rule would be
    // WRONG, and the one that pins the note ordering in the handler: the
    // I5 drop upgrades the verdict rule-lessly BEFORE the window notes, so
    // the guard's own decision clears the rule and the client's window
    // cannot put it back. Reverse the two notes and this goes green on a
    // record that credits `default` for a suppression it did not make.
    let mock = MockServer::start().await;
    let mut comments = six_public_comments();
    comments[5]["is_private"] = json!(true);
    mount_bug7_with_comments(&mock, comments).await;
    let audited = audited_client_for("", &mock, "test-key").await;

    let result = call(
        &audited.client,
        "bug_comments",
        json!({ "id": 7, "head": 1, "tail": 2 }),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "the window is served");

    let events = read_events(&audited.audit_path);
    let guard = last_tool_call(&events)
        .guard
        .clone()
        .expect("guard info recorded");
    assert_eq!(guard.redacted_fields, vec!["comments_window".to_string()]);
    assert_eq!(guard.verdict, Verdict::ServedFiltered);
    assert_eq!(
        guard.suppressed_other_count, 1,
        "the private comment is counted, id-lessly: {guard:?}"
    );
    assert_eq!(guard.suppressed_ids_count, 0);
    assert_eq!(
        guard.rule, None,
        "a GUARD suppression upgraded the verdict, so the rule goes with \
         it — the client window beside it changes nothing: {guard:?}"
    );
}

#[tokio::test]
async fn bug_comments_window_records_the_redaction_it_applied() {
    // The #94 pin at the comments_window note site: windowing that actually
    // omits must leave its mark in the record — a note that can never fire
    // would leave the operator unable to tell a complete answer from a
    // windowed one.
    let mock = MockServer::start().await;
    mount_bug7_with_comments(&mock, six_public_comments()).await;
    let audited = audited_client_for("", &mock, "test-key").await;

    let result = call(
        &audited.client,
        "bug_comments",
        json!({ "id": 7, "head": 1, "tail": 2 }),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "the window is served");

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "bug_comments");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(
        guard.redacted_fields,
        vec!["comments_window".to_string()],
        "the record names the windowing that shaped the response: {guard:?}"
    );
    assert_eq!(
        guard.rule.as_deref(),
        Some("default"),
        "and the granting rule survives: the CLIENT asked for a window, so \
         no rule decided the omission: {guard:?}"
    );
}

#[tokio::test]
async fn bug_comments_window_with_nothing_omitted_records_no_redaction() {
    // The #87/#88 sibling at the same site: windowing params present but
    // the window covers everything and nothing is capped — the note must
    // stay silent, or every call reads served-with-redaction.
    let mock = MockServer::start().await;
    mount_bug7_with_comments(&mock, six_public_comments()).await;
    let audited = audited_client_for("", &mock, "test-key").await;

    let result = call(
        &audited.client,
        "bug_comments",
        json!({ "id": 7, "head": 4, "tail": 4 }),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "the window is served");

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.request.tool, "bug_comments");
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert!(
        guard.redacted_fields.is_empty(),
        "nothing omitted, nothing capped: no redaction is recorded: {guard:?}"
    );
}

// ---------- outcome.response_bytes (issue #145) ----------

/// Serialized length of the content the client actually received.
///
/// Computed from the client's own view of the result, so the assertion is
/// end to end: if `response_bytes` were measured off anything but the
/// payload that reached the client, this would not match. Deliberately
/// sizes `content` alone — the enclosing `CallToolResult` carries
/// `resultType`, which the SDK clears per negotiated revision.
fn content_len(result: &CallToolResult) -> u64 {
    serde_json::to_vec(&result.content)
        .expect("served content must serialize")
        .len() as u64
}

#[tokio::test]
async fn response_bytes_is_the_served_payload_length() {
    let mock = MockServer::start().await;
    mount_fixture(&mock).await;
    let audited = audited_client_for("", &mock, "test-key").await;

    let result = call(&audited.client, "bug_info", json!({ "bug_ids": [7] })).await;
    assert_ne!(result.is_error, Some(true), "bug 7 is served");

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(
        tc.outcome.response_bytes,
        Some(content_len(&result)),
        "the record sizes the content the client received"
    );
    // Block framing is real: the array is strictly larger than the text
    // it wraps, so this is not silently measuring the text alone.
    let text = match result.content.first() {
        Some(block) => block.as_text().expect("one text block").text.clone(),
        None => panic!("a served bug_info carries content"),
    };
    let bytes = tc.outcome.response_bytes.expect("measured");
    assert!(
        bytes > text.len() as u64,
        "{bytes} must exceed the {} bytes of text it wraps",
        text.len()
    );
}

#[tokio::test]
async fn a_wholly_denied_call_is_sized_by_its_id_width_and_nothing_else() {
    // WHOLLY denied — the qualifier is the point. `denied` is the WORST
    // verdict of a call, not a claim that nothing was served, so this
    // property holds only where the entire payload is the uniform denial
    // (contrast `a_partial_denial_is_sized_by_what_was_served`).
    //
    // Where it does hold: the denial text (I2) interpolates the id the
    // CALLER asked for — `Bug {id} is not accessible through this server`
    // — so its length is fixed by that id's decimal width and by nothing
    // about the bug. Both halves are pinned: two same-width ids over
    // wildly different upstream bugs must size identically (nothing about
    // the bug leaks into the size), and a wider id must cost exactly the
    // extra digits (nothing else varies). The id itself is not a
    // disclosure — the caller supplied it and `request.params` already
    // records it verbatim — and the stream reaches no MCP surface (I15).
    let policy = concat!(
        "[[rule]]\nname = \"hide-secret\"\naction = \"deny\"\n",
        "[rule.match]\nproducts = [\"Secret*\"]\n",
    );
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [] })))
        .mount(&mock)
        .await;
    // 7 and 8 are the same width; 4242424 is six digits wider. Bug 8 is
    // deliberately bulky where bug 7 is minimal.
    for id in [7_u64, 8, 4_242_424] {
        let mut secret = world_bug(id);
        secret["product"] = json!("SecretSauce");
        if id == 8 {
            secret["summary"] = json!("x".repeat(4096));
            secret["whiteboard"] = json!("y".repeat(512));
            secret["keywords"] = json!(["alpha", "beta", "gamma"]);
        }
        Mock::given(method("GET"))
            .and(path("/rest/bug"))
            .and(query_param("id", id.to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [secret] })))
            .mount(&mock)
            .await;
    }
    let audited = audited_client_for(policy, &mock, "test-key").await;

    let mut sizes = Vec::new();
    for id in [7_u64, 8, 4_242_424] {
        let denied = call(&audited.client, "bug_history", json!({ "id": id })).await;
        assert_eq!(denied.is_error, Some(true), "bug {id} is denied");
        let events = read_events(&audited.audit_path);
        let tc = last_tool_call(&events);
        assert_eq!(
            tc.guard.as_ref().expect("the guard ran").verdict,
            Verdict::Denied
        );
        let bytes = tc
            .outcome
            .response_bytes
            .expect("a denial is still content");
        assert_eq!(
            bytes,
            content_len(&denied),
            "a denial is sized like any other served content"
        );
        sizes.push(bytes);
    }
    assert_eq!(
        sizes[0], sizes[1],
        "a 4KiB bug and a minimal one deny at the same size: the bug does not \
         reach the denial"
    );
    assert_eq!(
        sizes[2] - sizes[0],
        6,
        "4242424 is six digits wider than 7, and that is the whole difference"
    );
}

#[tokio::test]
async fn a_partial_denial_is_sized_by_what_was_served() {
    // The counterexample to reading `response_bytes` as "how big was the
    // refusal". `bug_info` puts served bugs and denied ones in ONE
    // envelope, and the record takes the WORST verdict of the call, so a
    // record can read `denied` over a payload carrying a full bug body.
    // Pinned because the field is easy to misread the other way: the size
    // tracks the payload, and no verdict bounds it.
    let policy = concat!(
        "[[rule]]\nname = \"hide-secret\"\naction = \"deny\"\n",
        "[rule.match]\nproducts = [\"Secret*\"]\n",
    );
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [] })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [world_bug(7)] })))
        .mount(&mock)
        .await;
    let mut secret = world_bug(8);
    secret["product"] = json!("SecretSauce");
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "8"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [secret] })))
        .mount(&mock)
        .await;
    let audited = audited_client_for(policy, &mock, "test-key").await;

    let whole = call(&audited.client, "bug_info", json!({ "bug_ids": [8] })).await;
    let events = read_events(&audited.audit_path);
    let denied_only = last_tool_call(&events)
        .outcome
        .response_bytes
        .expect("measured");
    drop(whole);

    let partial = call(&audited.client, "bug_info", json!({ "bug_ids": [7, 8] })).await;
    assert_ne!(
        partial.is_error,
        Some(true),
        "bug 7 is still served alongside the denial"
    );
    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(
        tc.guard.as_ref().expect("the guard ran").verdict,
        Verdict::Denied,
        "worst-wins: one denied id stamps the whole record"
    );
    let bytes = tc.outcome.response_bytes.expect("measured");
    assert_eq!(
        bytes,
        content_len(&partial),
        "the record sizes the envelope"
    );
    assert!(
        bytes > denied_only,
        "{bytes} carries bug 7's body on top of the same denial ({denied_only}): a \
         `denied` record is not bounded by the refusal's width"
    );
}

#[tokio::test]
async fn a_protocol_error_records_no_response_size() {
    // No result exists, so the field is absent rather than zero: an
    // operator averaging payload size must not see errors pulled in.
    let mock = MockServer::start().await;
    mount_fixture(&mock).await;
    let audited = audited_client_for("", &mock, "test-key").await;

    let err = bounded(
        "the no_such_tool call",
        audited
            .client
            .call_tool(CallToolRequestParams::new("no_such_tool".to_string())),
    )
    .await
    .expect_err("an unknown tool is a protocol error");
    drop(err);

    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.outcome.class, OutcomeClass::Error);
    assert_eq!(tc.outcome.response_bytes, None, "absent, not zero");
}

/// Bug 7's history records a Bug ID custom field change naming the
/// [`HIDE_SECRET_POLICY`]-hidden bug 666, which costs a field-type lookup
/// the first time the field is seen, beside a free-text field whose value
/// happens to be all digits.
async fn mount_custom_field_link(mock: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [world_bug(7)] })))
        .mount(mock)
        .await;
    let mut secret = world_bug(666);
    secret["product"] = json!("SecretSauce");
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "666"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [secret] })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/7/history"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bugs": [{ "history": [{
                "when": "2020-01-02T00:00:00Z",
                "who": "dev@example.org",
                "changes": [
                    { "field_name": "cf_regression_of", "added": "666", "removed": "" },
                    { "field_name": "cf_build", "added": "777", "removed": "" },
                ],
            }] }]
        })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/field/bug"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "fields": [
                { "name": "cf_regression_of", "type": 6 },
                { "name": "cf_build", "type": 1 },
            ]
        })))
        .mount(mock)
        .await;
}

#[tokio::test]
async fn bug_history_counts_the_field_type_lookup_in_upstream_requests() {
    // The lookup runs on the calling task through the client's send choke
    // point, so the record's `upstream.requests` includes it — measured
    // against wiremock's own count, as the every-tool walk does. The second
    // call is answered from the cache and costs exactly one request less.
    let mock = MockServer::start().await;
    mount_custom_field_link(&mock).await;
    let audited = audited_client_for(HIDE_SECRET_POLICY, &mock, "test-key").await;

    let before = upstream_hits(&mock).await;
    let result = call(&audited.client, "bug_history", json!({ "id": 7 })).await;
    assert_ne!(result.is_error, Some(true), "the history is served");
    let hits = upstream_hits(&mock).await - before;
    assert_eq!(
        hits, 4,
        "classify, history, the field-type lookup and link disclosure"
    );
    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(
        tc.upstream.map_or(0, |u| u.requests) as usize,
        hits,
        "the record counts the lookup: {:?}",
        tc.upstream
    );
    let guard = tc.guard.as_ref().expect("guard info recorded");
    assert_eq!(
        guard.suppressed_ids,
        vec![666],
        "the scrubbed custom field target is in the record, and a free-text \
         field's digits are not a bug id once its kind is known: {:?}",
        guard.suppressed_ids
    );
    let envelope = serde_json::to_string(&result).unwrap();
    assert!(
        envelope.contains("777"),
        "the free-text change is served: {envelope}"
    );
    assert!(
        !envelope.contains("666"),
        "and never in the envelope: {envelope}"
    );

    let before = upstream_hits(&mock).await;
    let result = call(&audited.client, "bug_history", json!({ "id": 7 })).await;
    assert_ne!(result.is_error, Some(true), "the history is served again");
    let hits = upstream_hits(&mock).await - before;
    assert_eq!(hits, 3, "the cached kind costs no lookup");
    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.upstream.map_or(0, |u| u.requests) as usize, hits);
}

#[tokio::test]
async fn upstream_failure_records_error_with_bugzilla_code() {
    // A Bugzilla failure after contact is an error, carrying the
    // numeric code and the status. Both a read and a write leg
    // are pinned so the two refusal helpers stay in agreement.
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [world_bug(7)] })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/7/history"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_json(json!({"error": true, "code": 32000, "message": "boom"})),
        )
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/bug/7/comment"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_json(json!({"error": true, "code": 109, "message": "denied"})),
        )
        .mount(&mock)
        .await;
    let audited = audited_client_for("", &mock, "test-key").await;

    let failed = call(&audited.client, "bug_history", json!({ "id": 7 })).await;
    assert_eq!(failed.is_error, Some(true));
    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.outcome.class, OutcomeClass::Error);
    let upstream = tc.upstream.expect("contacted Bugzilla");
    assert_eq!(upstream.status, Some(500));
    assert_eq!(upstream.bugzilla_code, Some(32000));

    let failed = call(
        &audited.client,
        "add_comment",
        json!({ "bug_id": 7, "comment": "hello" }),
    )
    .await;
    assert_eq!(failed.is_error, Some(true));
    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.outcome.class, OutcomeClass::Error);
    let upstream = tc.upstream.expect("contacted Bugzilla");
    assert_eq!(upstream.status, Some(500));
    assert_eq!(upstream.bugzilla_code, Some(109));
}

#[tokio::test]
async fn refusal_without_upstream_contact_records_refused_without_code() {
    // A refusal answered from the request alone never contacted
    // Bugzilla: refused class, no upstream block, and no code key
    // on the raw line.
    let mock = MockServer::start().await;
    let audited = audited_client_for("", &mock, "test-key").await;

    let ids: Vec<u64> = (1..=26).collect();
    let refused = call(&audited.client, "bug_info", json!({ "bug_ids": ids })).await;
    assert_eq!(refused.is_error, Some(true));
    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.outcome.class, OutcomeClass::Refused);
    assert!(
        tc.upstream.is_none(),
        "no request was made: {:?}",
        tc.upstream
    );
    let raw = std::fs::read_to_string(&audited.audit_path).expect("audit file must be readable");
    let last = raw
        .lines()
        .rev()
        .find(|l| !l.is_empty())
        .expect("at least one line");
    assert!(
        !last.contains("bugzilla_code"),
        "the key is absent without contact: {last}"
    );
}

#[tokio::test]
async fn upstream_failure_without_code_records_error_without_code_field() {
    // A Bugzilla failure carrying no numeric code is still an error,
    // with a status but no code key on the raw line: absent, never null.
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/bug"))
        .and(query_param("id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "bugs": [world_bug(7)] })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/bug/7/attachment"))
        .respond_with(ResponseTemplate::new(500).set_body_string("oops"))
        .mount(&mock)
        .await;
    let audited = audited_client_for("", &mock, "test-key").await;

    let failed = call(&audited.client, "list_attachments", json!({ "bug_id": 7 })).await;
    assert_eq!(failed.is_error, Some(true));
    let events = read_events(&audited.audit_path);
    let tc = last_tool_call(&events);
    assert_eq!(tc.outcome.class, OutcomeClass::Error);
    let upstream = tc.upstream.expect("contacted Bugzilla");
    assert_eq!(upstream.status, Some(500));
    assert_eq!(upstream.bugzilla_code, None);
    let raw = std::fs::read_to_string(&audited.audit_path).expect("audit file must be readable");
    let last = raw
        .lines()
        .rev()
        .find(|l| !l.is_empty())
        .expect("at least one line");
    assert!(
        !last.contains("bugzilla_code"),
        "absent, never null: {last}"
    );
}
