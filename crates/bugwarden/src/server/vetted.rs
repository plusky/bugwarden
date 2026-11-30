//! Vetted serve values: the choke point between the migrated guard
//! pipelines and the client.
//!
//! A bug-carrying tool result reaches the client only as a [`Vetted`],
//! through [`serve`]. `Vetted` can be built only in this module, by the
//! guard-pipeline functions that live here, and [`ok_json`] — the one
//! success constructor that takes a bare [`serde_json::Value`] — is
//! private to this module. A handler outside this module therefore cannot
//! serve a value it fetched or assembled itself except through the
//! documented hatch below, which names its reason.
//!
//! That is the whole of the type-level guarantee. A pipeline function in
//! this module can still drop a guard step and build a [`Vetted`] from an
//! unvetted value — [`Vetted::json`] accepts any [`serde_json::Value`] —
//! so a dropped step compiles, and only the wiremock tests catch it.
//!
//! The documented exceptions go through [`serve_unvetted_documented`] (or
//! its text sibling [`serve_unvetted_text_documented`]): responses that
//! hold no bug data, and bug_history's non-array passthrough. Each call
//! names its reason, so every serve of a bare value that goes through
//! this module is greppable, and each reason appears in the DESIGN.md
//! pipeline table. A new unvetted serve must add
//! its row there; a serve that carries bug data must not use the hatch,
//! except the documented bug_history passthrough.
//! A test pins this (`every_unvetted_serve_reason_is_in_the_design_table`):
//! every hatch reason in `src/` must appear in the table, and every
//! reason the table names must appear in `src/`.
//!
//! The pipelines themselves live here too, as methods on [`BugWarden`]:
//! [`BugWarden::guarded_update`] owns the seven update tools' shared
//! gate → write → serve path, [`BugWarden::serve_bugs`] covers bug_info,
//! [`BugWarden::serve_history`] covers bug_history, and
//! [`BugWarden::serve_comments`] / [`BugWarden::serve_comment_summary`]
//! share the comment pipeline, [`BugWarden::serve_quicksearch`] covers
//! bugs_quicksearch, [`BugWarden::serve_attachments`] covers
//! list_attachments, and [`BugWarden::serve_attachment_download`] covers
//! download_attachment. Handlers keep only request parsing, the
//! zero-request refusals, payload building, and the call into one of
//! these; they cannot reorder or skip a guard step, because the steps
//! are not theirs to run.
//!
//! This module is a child of `server`, so it sees the server's private
//! helpers; the server cannot see this module's private items —
//! [`ok_json`] in particular is unreachable from the handlers.

use std::collections::{BTreeMap, BTreeSet};

use bugwarden_core::custom_fields::CustomFieldKind;
use bugwarden_core::guard::Guard;
use bugwarden_core::policy::{Access, Capability};
use bugwarden_core::quoted::QuotedError;
use jiff::Timestamp;
use rmcp::model::{CallToolResult, ContentBlock, ResourceContents};
use serde_json::{json, Value};

use crate::audit::Verdict;

use super::{
    access_rule, assemble_bug_info, cap_comment_text, decode_attachment_text, decoded_len,
    err_text, group_bugs, id_list_advisory, is_inline_image, is_windowable_text, note_code,
    project_fields, read_refusal, strip_comment_count, strip_detail_fields, upstream_refusal,
    window_list, window_text, BugWarden, CallScope, DownloadAttachmentParams, QuicksearchParams,
    SearchRequest, SearchWindow, UpstreamReach,
};

/// A tool result that has passed its guard pipeline, in the order the
/// DESIGN.md pipeline table records for its tool.
///
/// The inner blocks are private to this module. Only the guard-pipeline
/// functions in this module construct a `Vetted`; handlers serve one
/// through [`serve`] and never build one.
pub(crate) struct Vetted(Vec<ContentBlock>);

impl Vetted {
    /// Build a vetted result from a JSON value: one compact-JSON text
    /// block, the same shape [`ok_json`] used to produce.
    fn json(value: Value) -> Self {
        Self(vec![ContentBlock::text(
            serde_json::to_string(&value).unwrap_or_else(|_| value.to_string()),
        )])
    }

    /// Build a vetted result from plain text: one text block, the shape
    /// the summarization prompt serves in.
    fn text(text: String) -> Self {
        Self(vec![ContentBlock::text(text)])
    }

    /// Build a vetted result from ready blocks: the shape
    /// download_attachment serves in (a JSON summary block, then the
    /// attachment itself). The blocks are assembled by the pipeline,
    /// after both attachment gates and the size re-check.
    fn blocks(blocks: Vec<ContentBlock>) -> Self {
        Self(blocks)
    }
}

/// The success constructor for vetted bug data.
///
/// Takes a [`Vetted`] — which only the guard-pipeline functions in this
/// module can build — and answers with its blocks. Handlers whose
/// pipelines live here serve bug data through this, or through the
/// documented hatch where the table says so.
pub(crate) fn serve(vetted: Vetted) -> CallToolResult {
    CallToolResult::success(vetted.0)
}

/// The explicit, greppable escape hatch for serves that carry no bug
/// data, and for bug_history's non-array passthrough.
///
/// `reason` names the documented exception (it appears in the DESIGN.md
/// pipeline table); it is a static string, never client data. The hatch
/// is the only way to serve a bare [`serde_json::Value`], so a search for
/// this function lists every remaining serve of a bare value in the binary.
pub(crate) fn serve_unvetted_documented(reason: &'static str, value: Value) -> CallToolResult {
    tracing::debug!(
        reason,
        "serving unvetted value through the documented escape hatch"
    );
    ok_json(value)
}

/// [`serve_unvetted_documented`] for serves that are plain text, not JSON:
/// the quicksearch documentation page.
pub(crate) fn serve_unvetted_text_documented(reason: &'static str, text: String) -> CallToolResult {
    tracing::debug!(
        reason,
        "serving unvetted text through the documented escape hatch"
    );
    CallToolResult::success(vec![ContentBlock::text(text)])
}

/// Success result: ONE text block containing compact JSON.
///
/// Compact, not pretty-printed: the block is parsed as JSON by clients, and
/// the whitespace difference is ~15-25% of a bug payload's size — context
/// the model pays for on every call.
///
/// Private to this module: the handlers cannot reach it, so no handler
/// can serve a bare [`Value`] through this function. The pipeline
/// functions build [`Vetted`] through [`Vetted::json`]; the hatch
/// builds through this.
fn ok_json(value: Value) -> CallToolResult {
    let text = serde_json::to_string(&value).unwrap_or_else(|_| value.to_string());
    CallToolResult::success(vec![ContentBlock::text(text)])
}

/// Serve a `Bug.update` result naming no bug but those in `assessed`,
/// the ids this call checked. Any other id is blanked with no request
/// and no policy lookup, so the bytes cannot tell a hidden bug from a
/// visible one. `kinds` judges `cf_` changes as the call already learned
/// them; a field of unknown kind is split like a list, the most
/// restrictive reading.
///
/// A guard-pipeline function: the I14 scrub runs here, so the scrubbed
/// result is [`Vetted`] and the caller serves it through [`serve`].
fn update_response(
    mut result: Value,
    base_url: &str,
    assessed: &[u64],
    kinds: &BTreeMap<String, CustomFieldKind>,
) -> Vetted {
    let nameable: BTreeSet<u64> = assessed.iter().copied().collect();
    Guard::scrub_update_changes(&mut result, base_url, &nameable, kinds);
    Vetted::json(result)
}

/// How a guarded update writes: the two shapes the seven update tools
/// use. The pipeline runs the gates first and the write only after every
/// gate passes, so the shape carries no guard decision of its own.
pub(crate) enum UpdateWrite {
    /// A `Bug.update` PUT with this payload object.
    UpdateBug(Value),
    /// An `add_comment` POST with this body and privacy flag.
    AddComment { comment: String, is_private: bool },
}

/// The inputs to [`BugWarden::guarded_update`], as named fields: two of
/// them — the after-cap and pre-write refusals — share a type, and
/// swapping them positionally would silently reorder the refusals, so
/// they ride a struct rather than an argument list.
pub(crate) struct GuardedUpdate<'a> {
    /// Tool name, for the upstream refusal's hint table.
    pub tool: &'static str,
    /// The bug being updated; must grant [`GuardedUpdate::cap`].
    pub bug_id: u64,
    /// The capability the bug itself must grant.
    pub cap: Capability,
    /// Link targets; each must grant at least `Summary`.
    pub targets: &'a [u64],
    /// How the write happens.
    pub write: UpdateWrite,
    /// How far the write reaches into unassessed bugs (hint gating).
    pub reach: UpstreamReach,
    /// Custom-field kinds, as the caller already learned them, for the
    /// scrub.
    pub kinds: &'a BTreeMap<String, CustomFieldKind>,
    /// Answered after the capability gate passes but before the target
    /// checks (update_bug_fields' unassessable-field refusal).
    pub after_cap: Option<CallToolResult>,
    /// Answered after every gate passes but before the write (the
    /// self-reference refusals).
    pub pre_write: Option<CallToolResult>,
    /// Tracing line for a denied target, when the tool logs one: the
    /// fields and dependencies tools name the target kind,
    /// mark_as_duplicate logs nothing there.
    pub target_denied_log: Option<&'static str>,
}

/// The windowing a comment serve applies: keep the first `head` and last
/// `tail` comments, and cap each comment's text at `max_comment_chars`.
/// One struct, not three positional `Option<u32>`s, because swapping two
/// of them would compile and silently re-window the thread.
pub(crate) struct CommentWindow {
    /// Keep only the first N comments.
    pub head: Option<u32>,
    /// Keep only the last N comments.
    pub tail: Option<u32>,
    /// Cap each comment's text at this many characters.
    pub max_comment_chars: Option<u32>,
}

/// Note a `Refused` verdict on the scope's audit cell, if any: the
/// pipeline-local form of the server's `note_refused`, which reads the
/// cell from the request context the pipelines no longer take.
fn note_refused(scope: &CallScope<'_>) {
    if let Some(cell) = scope.audit() {
        cell.note_verdict(Verdict::Refused);
    }
}

impl BugWarden {
    /// The shared write path for the seven bug-update tools: assess the
    /// bug and its link targets once, gate, write, and serve the scrubbed
    /// result — or the upstream refusal.
    ///
    /// The inputs ride one struct ([`GuardedUpdate`]): the after-cap and
    /// pre-write refusals share a type, and swapping them positionally
    /// would silently reorder the refusals.
    ///
    /// `cap` is the capability the bug itself must grant; every id in
    /// `targets` must grant at least `Summary` — a link target, a
    /// dependency, or `duplicate_of`. For mark_as_duplicate the target
    /// list holds `duplicate_of` even when it equals the bug, so the
    /// Summary check still runs there before the self-duplicate refusal.
    /// `kinds` judges `cf_` changes as the caller already learned them.
    /// `after_cap` is answered after the capability gate passes but
    /// before the target checks (update_bug_fields' unassessable-field
    /// refusal); `pre_write` is answered after every gate passes but
    /// before the write (the self-reference refusals). Both are pure
    /// functions of the request, built by the caller before the
    /// assessment, so answering them here preserves the order the
    /// handlers used to answer them in.
    pub(crate) async fn guarded_update(
        &self,
        scope: &CallScope<'_>,
        update: GuardedUpdate<'_>,
    ) -> CallToolResult {
        let GuardedUpdate {
            tool,
            bug_id,
            cap,
            targets,
            write,
            reach,
            kinds,
            after_cap,
            pre_write,
            target_denied_log,
        } = update;
        let mut assessed: Vec<u64> = vec![bug_id];
        assessed.extend(targets.iter().copied());
        let mut seen = BTreeSet::new();
        assessed.retain(|id| seen.insert(*id));
        let assessments = self.assess(scope, &assessed).await;
        let note = |id: u64, verdict: Verdict| {
            if let Some(cell) = scope.audit() {
                match assessments.get(&id) {
                    Some((access, _)) => cell.note_verdict_rule(verdict, access_rule(access)),
                    None => cell.note_verdict(verdict),
                }
            }
        };
        let cap_ok = assessments
            .get(&bug_id)
            .is_some_and(|(access, _)| access.allows(cap));
        if !cap_ok {
            tracing::info!(bug_id, capability = ?cap, "guard denied operation");
            note(bug_id, Verdict::Denied);
            return err_text(Guard::denial(bug_id));
        }
        if let Some(refusal) = after_cap {
            note_refused(scope);
            return refusal;
        }
        for &id in targets {
            let target_ok = assessments
                .get(&id)
                .is_some_and(|(access, _)| access.allows(Capability::Summary));
            if !target_ok {
                if let Some(line) = target_denied_log {
                    tracing::info!(bug_id = id, "{line}");
                }
                note(id, Verdict::Denied);
                return err_text(Guard::denial(id));
            }
        }
        if let Some(refusal) = pre_write {
            note_refused(scope);
            return refusal;
        }
        note(bug_id, Verdict::Served);
        match match write {
            UpdateWrite::UpdateBug(payload) => {
                self.bz.update_bug(scope.key(), bug_id, payload).await
            }
            UpdateWrite::AddComment {
                comment,
                is_private,
            } => {
                self.bz
                    .add_comment(scope.key(), bug_id, &comment, is_private)
                    .await
            }
        } {
            Ok(result) => serve(update_response(
                result,
                self.bz.base_url(),
                &assessed,
                kinds,
            )),
            Err(e) => upstream_refusal(tool, bug_id, reach, &e, scope.audit()),
        }
    }

    /// The bug_info pipeline: assess, fetch bodies for Read-granted ids,
    /// assemble with its re-check, project, disclose links, scrub, serve.
    ///
    /// The scope threads one caller identity through every
    /// classification — the assessment, the assemble re-check and the
    /// link disclosure — so one verdict cannot be made with the identity
    /// and another without it.
    pub(crate) async fn serve_bugs(
        &self,
        scope: &CallScope<'_>,
        ids: &[u64],
        projection: &Option<BTreeSet<String>>,
        detail: Option<bool>,
    ) -> CallToolResult {
        let assessments = self.assess(scope, ids).await;

        // Full fetch only for Read-granted ids.
        let read_ids: Vec<u64> = ids
            .iter()
            .copied()
            .filter(|id| {
                assessments
                    .get(id)
                    .is_some_and(|(access, _)| access.allows(Capability::Read))
            })
            .collect();
        let mut full: BTreeMap<u64, Value> = BTreeMap::new();
        if !read_ids.is_empty() {
            match self.bz.get_bugs(scope.key(), &read_ids, None).await {
                Ok(envelope) => {
                    if let Some(arr) = envelope.get("bugs").and_then(Value::as_array) {
                        for bug in arr {
                            if let Some(id) = bug.get("id").and_then(Value::as_u64) {
                                full.insert(id, bug.clone());
                            }
                        }
                    }
                }
                Err(e) => {
                    // Server-side only. Bugzilla's own message names the bug
                    // and says whether it exists ("Bug #N does not exist."),
                    // so forwarding it would hand the client the very
                    // distinction I2 exists to erase. The ids simply stay
                    // absent from `full` and fall to the uniform denial
                    // below, which is also what a fetch failure should look
                    // like (I4) — one bad body no longer voids the call.
                    tracing::warn!(error = ?QuotedError(&e), "bug_info: body fetch failed");
                }
            }
        }

        // The bodies name other bugs through blocks/depends_on/dupe_of/
        // see_also/url. Those ids come from Bugzilla, not the client, so one
        // batched assessment covers them all; anything that fails to earn a
        // summary is removed before the body is served (I2, and the same bar
        // update_bug_dependencies applies before WRITING such a link).
        let mut envelope =
            assemble_bug_info(&self.guard, ids, &assessments, &full, scope.caller().await);
        // Projection is the last step before link scrubbing and serving: it
        // runs on the bodies the guard just re-checked (I4/I8), so a field
        // the client did not ask for is never assessed and never served —
        // and a link field the projection drops costs no disclosure
        // assessment below.
        if projection.is_some() || detail == Some(false) {
            if let Some(bugs) = envelope.get_mut("bugs").and_then(Value::as_array_mut) {
                for bug in bugs.iter_mut() {
                    if let Some(fields) = projection {
                        *bug = project_fields(bug, fields);
                    } else {
                        strip_detail_fields(bug);
                        strip_comment_count(bug);
                    }
                }
            }
        } else if let Some(bugs) = envelope.get_mut("bugs").and_then(Value::as_array_mut) {
            for bug in bugs.iter_mut() {
                strip_comment_count(bug);
            }
        }
        let base_url = self.bz.base_url();
        // Only ids actually SERVED in this envelope are already answered for.
        // A requested id that was denied must not be whitelisted: asking
        // about a hidden bug would then reveal it through the links of one
        // the client may read.
        let served: BTreeSet<u64> = envelope
            .get("bugs")
            .and_then(Value::as_array)
            .map(|bugs| bugs.iter().filter_map(|b| b["id"].as_u64()).collect())
            .unwrap_or_default();
        let named: BTreeSet<u64> = envelope
            .get("bugs")
            .and_then(Value::as_array)
            .map(|bugs| {
                bugs.iter()
                    .flat_map(|b| Guard::linked_bug_ids(b, base_url))
                    .filter(|id| !served.contains(id))
                    .collect()
            })
            .unwrap_or_default();
        // Always assess, even with nothing to assess: skipping the call when
        // every link is hidden would make "no links" and "links, all hidden"
        // cost different round trips (I2). download_attachment pads the same
        // way.
        let mut allowed = self
            .guard
            .disclosable(&self.bz, scope.key(), &named, scope.caller().await)
            .await;
        allowed.extend(served);
        if let Some(bugs) = envelope.get_mut("bugs").and_then(Value::as_array_mut) {
            for bug in bugs.iter_mut() {
                Guard::scrub_bug_links(bug, base_url, &allowed);
            }
        }
        if let Some(cell) = scope.audit() {
            // One record for the whole call: per-id verdicts merge worst-
            // wins. The envelope is the truth (a re-check flip lands a
            // granted id under `restricted`); rules come from the
            // assessments where the variant matches the outcome. A
            // `restricted` entry is a Denied the client was told about;
            // the suppressed set is the scrubbed LINK ids — the ones the
            // client cannot see at all (I14).
            if let Some(bugs) = envelope.get("bugs").and_then(Value::as_array) {
                for bug in bugs {
                    let redacted = bug.get("_redacted").is_some();
                    let verdict = if redacted {
                        Verdict::ServedFiltered
                    } else {
                        Verdict::Served
                    };
                    let rule = bug
                        .get("id")
                        .and_then(Value::as_u64)
                        .and_then(|id| assessments.get(&id));
                    match rule {
                        Some((Access::Granted { rule, .. }, _)) => {
                            cell.note_verdict_rule(verdict, rule);
                        }
                        _ => cell.note_verdict(verdict),
                    }
                    if redacted {
                        cell.note_redacted("summary_view");
                    }
                }
            }
            if let Some(restricted) = envelope.get("restricted").and_then(Value::as_array) {
                for entry in restricted {
                    let rule = entry
                        .get("id")
                        .and_then(Value::as_u64)
                        .and_then(|id| assessments.get(&id));
                    match rule {
                        Some((Access::Denied { rule }, _)) => {
                            cell.note_verdict_rule(Verdict::Denied, rule);
                        }
                        _ => cell.note_verdict(Verdict::Denied),
                    }
                }
            }
            let hidden_links: Vec<u64> = named.difference(&allowed).copied().collect();
            if !hidden_links.is_empty() {
                cell.note_suppressed(hidden_links);
            }
        }
        serve(Vetted::json(envelope))
    }

    /// The bug_history pipeline: gate, fetch history, learn kinds of named
    /// `cf_` fields, disclose the ids the history names, scrub, window,
    /// serve. A non-array history from upstream is served unchanged
    /// through the documented escape hatch: a presentation control must
    /// not drop an odd shape.
    pub(crate) async fn serve_history(
        &self,
        scope: &CallScope<'_>,
        id: u64,
        new_since: Option<Timestamp>,
        head: Option<u32>,
        tail: Option<u32>,
    ) -> CallToolResult {
        if let Some(denied) = self.deny_unless(scope, id, Capability::History).await {
            return denied;
        }
        match self.bz.bug_history(scope.key(), id, new_since).await {
            Ok(history) => {
                // Dependency, duplicate and see_also changes carry the ids of
                // OTHER bugs in their added/removed values, so history is a
                // way to read out the existence of bugs the policy hides.
                let base_url = self.bz.base_url();
                // So does a Bug ID custom field. Which cf_ fields are of that
                // kind is learned by name, cache first, and only when the
                // history names some; a lookup failure reads as Unknown and
                // fails closed.
                let custom = Guard::history_custom_fields(&history);
                let kinds = if custom.is_empty() {
                    BTreeMap::new()
                } else {
                    self.fields.kinds(&self.bz, scope.key(), &custom).await
                };
                let named = Guard::history_bug_ids(&history, base_url, &kinds);
                let disclosable = self
                    .guard
                    .disclosable(&self.bz, scope.key(), &named, scope.caller().await)
                    .await;
                if let Some(cell) = scope.audit() {
                    let hidden: Vec<u64> = named.difference(&disclosable).copied().collect();
                    if !hidden.is_empty() {
                        cell.note_suppressed(hidden);
                    }
                }
                let scrubbed = Guard::scrub_history(history, base_url, &disclosable, &kinds);
                // A non-array history from upstream is served unchanged:
                // a presentation control must not drop an odd shape. The
                // check runs before the no-window return, so the shape
                // goes through the documented hatch on both paths.
                let entries = match scrubbed {
                    Value::Array(entries) => entries,
                    other => {
                        return serve_unvetted_documented(
                            "bug_history: non-array history served unscrubbed (documented exception)",
                            other,
                        );
                    }
                };
                if head.is_none() && tail.is_none() {
                    return serve(Vetted::json(Value::Array(entries)));
                }
                // The window closes over the scrubbed list (I14), so a
                // dropped entry consumes no slot and names nothing.
                let (shown, omitted) = window_list(entries, head, tail);
                if omitted > 0 {
                    if let Some(cell) = scope.audit() {
                        cell.note_redacted_client_window("history_window");
                    }
                }
                let shown_len = shown.len();
                serve(Vetted::json(json!({
                    "history": shown,
                    "truncation": {
                        "omitted_entries": omitted,
                        "shown_entries": shown_len,
                    },
                })))
            }
            Err(e) => {
                note_code(scope.audit(), &e);
                tracing::warn!(id, error = ?QuotedError(&e), "bug_history: fetch failed");
                err_text("Failed to fetch bug history")
            }
        }
    }

    /// The shared comment pipeline: gate, fetch, filter private, harvest
    /// duplicate-marker ids from the FILTERED list, disclose, scrub.
    /// Returns the scrubbed comments, or the answer to return: the gate
    /// denial, or the caller's own fetch-failure refusal, built by
    /// `on_fetch_error` (bug_comments and summarize_bug refuse a failed
    /// fetch with different texts).
    async fn fetch_scrubbed_comments(
        &self,
        scope: &CallScope<'_>,
        id: u64,
        include_private: bool,
        new_since: Option<Timestamp>,
        on_fetch_error: impl FnOnce(&anyhow::Error) -> CallToolResult,
    ) -> Result<Vec<Value>, CallToolResult> {
        if let Some(denied) = self.deny_unless(scope, id, Capability::Comments).await {
            return Err(denied);
        }
        let comments = match self.bz.bug_comments(scope.key(), id, new_since).await {
            Ok(comments) => comments,
            Err(e) => return Err(on_fetch_error(&e)),
        };
        let total = comments.len();
        let filtered = self.guard.filter_comments(comments, include_private);
        // Bugzilla writes "*** Bug N has been marked as a duplicate
        // of this bug ***" itself, so a hidden bug can name itself in
        // the comments of one the client may read (I2).
        // LOAD-BEARING: harvest from the FILTERED list, never the raw
        // one. A dropped private comment is already counted id-less
        // below; naming its marker id too would put one comment in
        // both tallies, which the record ships as two disjoint
        // fields for a reader to add (#68).
        let named = Guard::duplicate_marker_ids(&filtered);
        let disclosable = self
            .guard
            .disclosable(&self.bz, scope.key(), &named, scope.caller().await)
            .await;
        if let Some(cell) = scope.audit() {
            // Dropped private comments have no bug id: count only.
            // Scrubbed duplicate-marker ids are the hidden bugs.
            cell.note_suppressed_count((total - filtered.len()) as u64);
            let hidden: Vec<u64> = named.difference(&disclosable).copied().collect();
            if !hidden.is_empty() {
                cell.note_suppressed(hidden);
            }
        }
        Ok(Guard::scrub_duplicate_markers(filtered, &disclosable))
    }

    /// The bug_comments pipeline: the shared comment pipeline, then the
    /// window — last, on the post-filter, post-scrub list (I5/I14) — and
    /// the serve.
    pub(crate) async fn serve_comments(
        &self,
        scope: &CallScope<'_>,
        id: u64,
        include_private: bool,
        new_since: Option<Timestamp>,
        window: CommentWindow,
    ) -> CallToolResult {
        let scrubbed = match self
            .fetch_scrubbed_comments(scope, id, include_private, new_since, |e| {
                note_code(scope.audit(), e);
                tracing::warn!(id, error = ?QuotedError(e), "bug_comments: fetch failed");
                err_text("Failed to fetch bug comments")
            })
            .await
        {
            Ok(scrubbed) => scrubbed,
            Err(answer) => return answer,
        };
        // Windowing runs LAST, on the post-filter, post-scrub list
        // (I5/I14): omitted_comments counts only comments the client
        // may see, so it can never leak that a private comment
        // exists. Without any windowing param the response stays the
        // bare array it always was.
        let windowing =
            window.head.is_some() || window.tail.is_some() || window.max_comment_chars.is_some();
        if !windowing {
            return serve(Vetted::json(Value::Array(scrubbed)));
        }
        let (mut comments, omitted) = if window.head.is_some() || window.tail.is_some() {
            window_list(scrubbed, window.head, window.tail)
        } else {
            // max_comment_chars alone caps texts; it does not
            // open a window.
            (scrubbed, 0)
        };
        let capped = window
            .max_comment_chars
            .is_some_and(|cap| cap_comment_text(&mut comments, cap));
        if omitted > 0 || capped {
            if let Some(cell) = scope.audit() {
                cell.note_redacted_client_window("comments_window");
            }
        }
        let shown = comments.len();
        serve(Vetted::json(json!({
            "comments": comments,
            "truncation": {
                "omitted_comments": omitted,
                "shown_comments": shown,
            },
        })))
    }

    /// The summarize_bug pipeline: the shared comment pipeline with
    /// private comments always filtered, then the summarization prompt
    /// built from the scrubbed comments and served as text. The same
    /// scrub as bug_comments: otherwise a client that would be scrubbed
    /// there just asks for a summary instead (I14).
    pub(crate) async fn serve_comment_summary(
        &self,
        scope: &CallScope<'_>,
        id: u64,
    ) -> CallToolResult {
        let comments = match self
            .fetch_scrubbed_comments(scope, id, false, None, |e| {
                super::read_refusal("summarize_bug", e, scope.audit())
            })
            .await
        {
            Ok(comments) => comments,
            Err(answer) => return answer,
        };
        let comments_json = serde_json::to_string(&comments).unwrap_or_else(|_| "[]".to_string());
        let prompt = format!(
            "You are an expert in summarizing bugzilla comments.\n\
             Rules to follow:\n\
             - Summary must be well structured & eye catching\n\
             - Mention usernames & dates wherever relevant.\n\
             - date field must be in human readable format\n\
             - Usernames must be bold italic (***username***) dates must be bold (**date**)\n\
             \n\
             Comments Data:\n\
             {comments_json}"
        );
        serve(Vetted::text(prompt))
    }

    /// The bugs_quicksearch pipeline: scan (the guard classifies
    /// upstream rows locally), project to the requested fields, disclose
    /// and scrub the linked ids, note the scan's accounting, group last,
    /// and serve. The handler keeps the zero-request refusals (a
    /// malformed group_by, a refused query predicate) and builds the
    /// requested and fetch field sets; grouping runs after the audit
    /// block has read the flat projection, so the audit record of a call
    /// is identical whether or not the client asked for groups.
    pub(crate) async fn serve_quicksearch<'a>(
        &self,
        scope: &CallScope<'_>,
        p: &'a QuicksearchParams,
        requested: &BTreeSet<String>,
        fetch_fields: &str,
        group_keys: &Option<Vec<&'a str>>,
    ) -> CallToolResult {
        // `scanned`/`dropped` are the scan's accounting for the audit
        // record only (issue #29); the response is built from `kept`
        // alone, so it stays byte-identical whatever they hold (I3).
        let SearchWindow {
            bugs: kept,
            scanned,
            dropped,
        } = match self
            .guard
            .quicksearch_window(
                &self.bz,
                scope.key(),
                &SearchRequest {
                    query: &p.query,
                    status: &p.status,
                    include_fields: fetch_fields,
                    limit: p.limit,
                    offset: p.offset,
                    changed_since: p.changed_since,
                },
                scope.caller().await,
            )
            .await
        {
            Ok(window) => window,
            // Uniform: a failing search never says which bug or why (I2).
            Err(e) => {
                note_code(scope.audit(), &e);
                tracing::warn!(error = ?QuotedError(&e), "bugs_quicksearch: upstream search failed");
                return err_text("Search failed");
            }
        };
        let mut projected: Vec<Value> = kept
            .iter()
            .map(|bug| project_fields(bug, requested))
            .collect();

        // The client chooses the projection, so it can ask for depends_on,
        // blocks, dupe_of or see_also here and read out the ids of bugs the
        // policy hides — wholesale, rather than one guessed id at a time
        // (I14). Same treatment as bug_info.
        let base_url = self.bz.base_url();
        let served: BTreeSet<u64> = projected.iter().filter_map(|b| b["id"].as_u64()).collect();
        let named: BTreeSet<u64> = projected
            .iter()
            .flat_map(|b| Guard::linked_bug_ids(b, base_url))
            .filter(|id| !served.contains(id))
            .collect();
        let mut allowed = self
            .guard
            .disclosable(&self.bz, scope.key(), &named, scope.caller().await)
            .await;
        allowed.extend(served);
        for bug in projected.iter_mut() {
            Guard::scrub_bug_links(bug, base_url, &allowed);
        }
        if let Some(cell) = scope.audit() {
            cell.note_verdict(Verdict::Served);
            // The window scan's own accounting (issue #29): rows examined
            // and rows dropped by verdict. A dropping scan upgrades the
            // verdict to served_filtered inside note_scan; the dropped
            // ids ride the existing suppressed-ids machinery below —
            // config gate, suppressed_ids_count, and the BTreeSet union
            // with the I14-scrubbed link ids (overlap dedupes, a feature).
            cell.note_scan(u64::from(scanned), dropped.len() as u64);
            if !dropped.is_empty() {
                cell.note_suppressed(dropped.iter().copied());
            }
            // What this site itself sees is the served projection —
            // redacted rows and the linked ids I14 scrubbed out of them.
            for bug in &projected {
                if bug.get("_redacted").is_some() {
                    cell.note_redacted("summary_view");
                }
            }
            let hidden: Vec<u64> = named.difference(&allowed).copied().collect();
            if !hidden.is_empty() {
                cell.note_suppressed(hidden);
            }
        }

        // Grouping is the last step, after the audit block above has already
        // read the flat projection: the audit record of a call is then
        // identical whether or not the client asked for groups.
        let mut envelope = match group_keys {
            Some(keys) => json!({ "groups": group_bugs(projected, keys) }),
            None => json!({ "bugs": projected }),
        };
        // Steering only, computed from the request the client itself sent
        // (query and status) — never from results or verdicts (see
        // id_list_advisory).
        if let Some(note) = id_list_advisory(&p.query, &p.status) {
            envelope["note"] = json!(note);
        }
        serve(Vetted::json(envelope))
    }

    /// The list_attachments pipeline: gate on the owning bug, fetch the
    /// metadata, filter private entries by the same double opt-in as
    /// private comments (I5), count what was filtered, and serve.
    pub(crate) async fn serve_attachments(
        &self,
        scope: &CallScope<'_>,
        bug_id: u64,
        include_private: bool,
    ) -> CallToolResult {
        if let Some(denied) = self
            .deny_unless(scope, bug_id, Capability::Attachments)
            .await
        {
            return denied;
        }
        match self.bz.attachments(scope.key(), bug_id).await {
            Ok(attachments) => {
                // Private attachment metadata is gated by the same double
                // opt-in as private comments (I5): the policy must allow it
                // AND the call must ask for it.
                let items = match attachments {
                    Value::Array(items) => items,
                    // Unexpected envelope shape: fail closed (I4) rather
                    // than passing unfiltered metadata through.
                    _ => Vec::new(),
                };
                let total = items.len();
                let filtered = self.guard.filter_attachments(items, include_private);
                if let Some(cell) = scope.audit() {
                    // Filtered private attachments have no bug id of
                    // their own: count only.
                    cell.note_suppressed_count((total - filtered.len()) as u64);
                }
                serve(Vetted::json(Value::Array(filtered)))
            }
            Err(e) => read_refusal("list_attachments", &e, scope.audit()),
        }
    }

    /// The download_attachment pipeline: metadata first, never the blob —
    /// it names the owning bug for guard assessment and feeds the
    /// private/size gates, all BEFORE any content is pulled (I8). The
    /// blob is re-checked against the same gates on arrival, so an
    /// attachment that turns private (or moves to another bug) between
    /// the two calls cannot be served; windowing runs last, on decoded
    /// text that already passed both gates and the size re-check.
    pub(crate) async fn serve_attachment_download(
        &self,
        scope: &CallScope<'_>,
        p: &DownloadAttachmentParams,
    ) -> CallToolResult {
        // Every refusal on this path is the uniform attachment denial
        // (I2) — a fetch error, an unknown id, a denied owning bug and a
        // private attachment must be indistinguishable.
        let meta = match self.bz.attachment_meta(scope.key(), p.attachment_id).await {
            Ok(Some(meta)) => Some(meta),
            Ok(None) => None,
            Err(e) => {
                tracing::debug!(
                    attachment_id = p.attachment_id,
                    error = ?QuotedError(&e),
                    "attachment metadata fetch failed"
                );
                None
            }
        };
        // Bug id 0 never exists, so the classification below is a pure
        // constant-cost stand-in when there is no metadata. Without it the
        // "no metadata" paths would issue one upstream request and the
        // "metadata found" paths two, letting a client time its calls to
        // learn which attachment ids exist — the very oracle the uniform
        // denial closes (I2).
        let assess_id = meta
            .as_ref()
            .and_then(|m| m.get("bug_id"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        // Resolved whatever `assess_id` turned out to be: the whoami count
        // is a function of the policy alone, never of what the metadata
        // fetch found (I2).
        let assessments = self.assess(scope, &[assess_id]).await;
        let allowed = assessments
            .get(&assess_id)
            .is_some_and(|(access, _)| access.allows(Capability::Attachments));
        if let Some(cell) = scope.audit() {
            // Every uniform-denial path below upgrades this to Denied;
            // the padding assessment against bug id 0 decides nothing,
            // so no rule is attached there.
            match assessments.get(&assess_id) {
                _ if assess_id == 0 => cell.note_verdict(Verdict::Denied),
                Some((access, _)) => cell.note_verdict_rule(
                    if allowed {
                        Verdict::Served
                    } else {
                        Verdict::Denied
                    },
                    access_rule(access),
                ),
                None => cell.note_verdict(Verdict::Denied),
            }
        }

        let Some(meta) = meta.filter(|_| allowed && assess_id != 0) else {
            // Missing metadata, missing bug id, or a denied owning bug: one
            // uniform denial. The bug-level denial text is deliberately NOT
            // reused — it would confirm which bug owns the attachment.
            return err_text(Guard::attachment_denial(p.attachment_id));
        };
        // Withheld content after a granted assessment is still the guard
        // deciding: every refusal below upgrades the noted verdict to
        // Denied (the note changes no response byte).
        let note_denied = || {
            if let Some(cell) = scope.audit() {
                cell.note_verdict(Verdict::Denied);
            }
        };
        if let Some(refusal) = self.guard.attachment_gate(&meta, p.include_private) {
            note_denied();
            return err_text(refusal);
        }

        let attachment = match self.bz.attachment_data(scope.key(), p.attachment_id).await {
            Ok(Some(att)) => att,
            // A failed blob fetch gets the same uniform denial as an unknown
            // id: the upstream status and message would otherwise distinguish
            // the two and disclose server detail.
            Ok(None) => {
                note_denied();
                return err_text(Guard::attachment_denial(p.attachment_id));
            }
            Err(e) => {
                tracing::debug!(
                    attachment_id = p.attachment_id,
                    error = ?QuotedError(&e),
                    "attachment data fetch failed"
                );
                note_denied();
                return err_text(Guard::attachment_denial(p.attachment_id));
            }
        };

        // The gate ran on the metadata response; the bytes come from a second,
        // later request. Re-run it on what actually arrived and re-check the
        // owning bug, so an attachment that turns private (or moves to another
        // bug) between the two calls cannot be served.
        if attachment.get("bug_id").and_then(Value::as_u64) != Some(assess_id) {
            note_denied();
            return err_text(Guard::attachment_denial(p.attachment_id));
        }
        if let Some(refusal) = self.guard.attachment_gate(&attachment, p.include_private) {
            note_denied();
            return err_text(refusal);
        }

        let Some(blob) = attachment
            .get("data")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            note_refused(scope);
            return err_text("Attachment has no data");
        };
        // Defense in depth: the size gate trusted the upstream-REPORTED size;
        // re-check the payload itself so a wrong or lying `size` cannot
        // smuggle an oversized blob past the cap. The decoded length is
        // computed exactly (4 base64 chars per 3 bytes, minus the padding)
        // so the cap stays inclusive, matching the metadata gate.
        let cap = self.guard.policy.global.max_attachment_bytes;
        if cap > 0 && decoded_len(&blob) > cap {
            note_denied();
            return err_text(format!(
                "Attachment {} exceeds the size limit of this server",
                p.attachment_id
            ));
        }

        let mime = attachment
            .get("content_type")
            .and_then(Value::as_str)
            .unwrap_or("application/octet-stream")
            .to_string();
        let file_name = attachment
            .get("file_name")
            .and_then(Value::as_str)
            .unwrap_or("attachment")
            .to_string();
        let mut summary = json!({
            "id": p.attachment_id,
            "bug_id": assess_id,
            "file_name": file_name,
            "content_type": mime,
            "size": attachment.get("size").cloned().unwrap_or(Value::Null),
        });
        // Windowing is a presentation concern and runs LAST, on the decoded
        // text of a payload that already passed both attachment gates and the
        // size re-check (I8) — it never widens what may be fetched, and it is
        // never consulted on a denial path (I2). It applies only to text-ish
        // content the client asked to window: params on an image or binary
        // payload are noted as ignored rather than errored, and no params at
        // all is byte-identical to the un-windowed response.
        let windowed = if p.head_lines.is_some() || p.tail_lines.is_some() || p.max_chars.is_some()
        {
            if is_windowable_text(&mime) {
                match decode_attachment_text(&blob) {
                    Some(full) => Some(window_text(&full, p.head_lines, p.tail_lines, p.max_chars)),
                    // Non-canonical base64: the whole payload ships as a blob.
                    // Say so, or a caller that asked for three lines cannot
                    // tell its window was dropped on the floor.
                    None => {
                        summary["windowing_ignored"] = json!("payload is not valid base64");
                        None
                    }
                }
            } else {
                summary["windowing_ignored"] = json!("not a text content type");
                None
            }
        } else {
            None
        };
        let content = match windowed {
            Some(window) => {
                if window.cut_anything() {
                    if let Some(cell) = scope.audit() {
                        cell.note_redacted_client_window("attachment_window");
                    }
                }
                summary["truncation"] = json!({
                    "total_lines": window.total_lines,
                    "shown_lines": window.shown_lines,
                    "truncated_chars": window.truncated_chars,
                });
                ContentBlock::text(window.text)
            }
            None if is_inline_image(&mime) => ContentBlock::image(blob, mime),
            None => {
                // The uri carries only the attachment id: `file_name` is chosen by
                // whoever uploaded the attachment and may contain `../`, control
                // characters, or query/fragment syntax. It is reported in the
                // summary block above, where it is inert.
                ContentBlock::resource(ResourceContents::BlobResourceContents {
                    uri: format!("bugzilla://attachment/{}", p.attachment_id),
                    mime_type: Some(mime),
                    blob,
                    meta: None,
                })
            }
        };
        serve(Vetted::blocks(vec![
            ContentBlock::text(serde_json::to_string(&summary).unwrap_or_default()),
            content,
        ]))
    }
}
