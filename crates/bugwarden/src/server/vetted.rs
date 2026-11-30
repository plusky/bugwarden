//! Vetted serve values: the choke point between the guard pipelines and
//! the client.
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
//! names its reason, so every unvetted serve is greppable, and each reason
//! appears in the DESIGN.md pipeline table. A new unvetted serve must add
//! its row there; a serve that carries bug data must not use the hatch.
//! A test pins this (`every_unvetted_serve_reason_is_in_the_design_table`):
//! every hatch reason in `src/` must appear in the table, and every
//! reason the table names must appear in `src/`.
//!
//! This module is a child of `server`, so it sees the server's private
//! helpers; the server cannot see this module's private items —
//! [`ok_json`] in particular is unreachable from the handlers.

use std::collections::{BTreeMap, BTreeSet};

use bugwarden_core::custom_fields::CustomFieldKind;
use bugwarden_core::guard::Guard;
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::Value;

/// A tool result that has passed its guard pipeline: assessed, then
/// re-checked, then projected, then scrubbed, in the order the DESIGN.md
/// pipeline table records for its tool.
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
}

/// The only success constructor that can carry bug data.
///
/// Takes a [`Vetted`] — which only the guard-pipeline functions in this
/// module can build — and answers with its blocks. Handlers serve bug
/// data through this and nothing else.
pub(crate) fn serve(vetted: Vetted) -> CallToolResult {
    CallToolResult::success(vetted.0)
}

/// The explicit, greppable escape hatch for serves that carry no bug
/// data, and for bug_history's non-array passthrough.
///
/// `reason` names the documented exception (it appears in the DESIGN.md
/// pipeline table); it is a static string, never client data. The hatch
/// is the only way to serve an unvetted JSON value, so a search for this
/// function lists every remaining unvetted serve in the binary.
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
/// can serve a bare [`Value`]. The pipeline functions build [`Vetted`]
/// through [`Vetted::json`]; the hatch builds through this.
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
pub(crate) fn update_response(
    mut result: Value,
    base_url: &str,
    assessed: &[u64],
    kinds: &BTreeMap<String, CustomFieldKind>,
) -> Vetted {
    let nameable: BTreeSet<u64> = assessed.iter().copied().collect();
    Guard::scrub_update_changes(&mut result, base_url, &nameable, kinds);
    Vetted::json(result)
}
