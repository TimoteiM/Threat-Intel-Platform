r"""How a query is shaped before it reaches `wazuh-alerts-4.x-*`.

Ported from the aSIEMmetry agent platform
(`agents/siem_analyst/src/siem_analyst/domain/siem_queries.py`, ADR-0014),
which has been running these rules against a Wazuh index with the same
template as ours. Every rule here is a failure that platform hit and wrote
down, and **each one is a failure this repository has independently recorded
or has in its backlog**, which is why they were worth taking rather than
admired:

| rule | our own record of the same failure |
|---|---|
| `strip_keyword_suffix` | backlog 55: `term` on `data.win.eventdata.image.keyword` returned 0 while the bare field returned 10 — *"I nearly recorded 'the field is analysed'"* |
| `fix_backslashes` | `event_fields._norm_path`: stored events are doubled-backslash on 1,905 of 1,929 image values (98.8%), body selectors single on 250 of 293 (85.3%) |
| `hoist_body_keys` / `fold_bool_clauses` | — theirs; OpenSearch answers both with `[bool] malformed query, expected [END_OBJECT]`, which names nothing |
| `query_problem` | — theirs; a parse error the caller cannot act on is a retry loop |
| `doc_count` | `a-bounded-read-is-a-sample`: a `size` without a cap is a claim about what you did not see |

**Why this layer exists at all, given `_norm_path`.** `event_fields._norm_path`
collapses backslash runs *on events already retrieved*, to compare a selector
against them. This module fixes the *query*, so the events come back in the
first place. Our templates have never needed it because `SiemSource` filters
on `agent.name` and the principal only — it has never put a path into a query.
The moment backlog 55's prevalence templates land
(`service_prevalence`, `pipe_prevalence`, the SIEM half of `hash_prevalence`),
a path or an account goes into a `term` or `wildcard` and the 98.8% case
silently matches nothing. The two are counterparts, not duplicates: one makes
the query match, the other makes the comparison match.

**These rules rewrite what can be guessed and refuse what cannot**, in words
the caller can act on. A refusal is a `ShapingRefusal`, never a shaped query,
so a caller cannot mistake one for the other.

## What this module deliberately does NOT do

**It does not refuse an unknown field name.** The aSIEMmetry gate does
(`event_fields.foreign_field_problem`), and backlog 55 item 3 proposes it
here. It is left out until the field inventory it would need actually exists:
`event_fields.ALIASES` holds 21 logical groups of *last path segments*, not
the dotted paths a query uses, and the 323 distinct names measured in stored
events have never been resolved into a verified allow-list. A refusal built
on a partial inventory is wrong in the direction that removes a capability
from everyone who reads it — which is exactly how the indicator lookup came
to declare file hashes `out_of_scope` while
`data.win.eventdata.hashes` carried 2,626,536 documents across 190 hosts
(see `absence.COST_NOT_ESTABLISHED`). So: no field refusal until the
inventory is measured, and `unknown_field_note` is advisory only.

Pure functions over query dicts. No I/O, no settings, no client.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from typing import Any

# The hard ceiling on documents one search may return. Matches the
# `max_hits` default `OpenSearchClient.search_all` already applies, so a
# caller cannot shape its way past the client's own bound.
MAX_SEARCH_DOCS = 500

#: The `size` a search gets when the caller named none. OpenSearch's own
#: default, stated here so it is visible rather than inherited.
DEFAULT_SEARCH_DOCS = 10


@dataclass(frozen=True)
class ShapingRefusal:
    """A query that was not run, and what to fix so it can be.

    A type rather than a `None` or a raised string for the reason
    `absence.Absent` is a type: a caller handed one of these has nothing to
    execute, so there is no path by which "refused before it was sent" is
    read as "the index answered with nothing". The two are different claims.
    """

    problem: str

    @property
    def text(self) -> str:
        return f"Query not run: {self.problem} Fix it and run it again."

    def as_json(self) -> dict[str, Any]:
        return {"refused": True, "problem": self.problem, "text": self.text}


# ── .keyword ────────────────────────────────────────────────────────────────
#
# The Wazuh index template maps strings as `keyword` already, so no field has
# a `.keyword` subfield. Anyone arriving from Elasticsearch adds the suffix
# out of habit, and the failure is silent in the worst way: a `term` matches
# nothing and a terms aggregation returns no buckets, both of which read as
# "no activity". Measured here on 2026-10-22 while closing backlog 54: a
# `term` on `data.win.eventdata.image` returned 10 hits, the same `term` on
# `…image.keyword` returned 0, and there is no such subfield in the mapping.

KEYWORD_SUFFIX = ".keyword"

#: Keys whose *value* is a field name rather than a value, so the suffix has
#: to be stripped from the string rather than from the key.
_FIELD_VALUED_KEYS = frozenset({"field", "sort", "_source", "includes", "excludes"})


def strip_keyword_suffix(node: Any, key: str = "") -> Any:
    """`node` with `.keyword` dropped from every field name it carries.

    Three places it hides: an object key (`{"term": {"x.keyword": …}}`), a
    `"field"` value (an aggregation), and the strings in `sort`, `_source`,
    `includes` and `excludes`.
    """
    if isinstance(node, dict):
        return {
            (k.removesuffix(KEYWORD_SUFFIX) if k.endswith(KEYWORD_SUFFIX) else k):
                strip_keyword_suffix(v, k)
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [strip_keyword_suffix(item, key) for item in node]
    if isinstance(node, str) and key in _FIELD_VALUED_KEYS:
        return node.removesuffix(KEYWORD_SUFFIX)
    return node


# ── backslashes ─────────────────────────────────────────────────────────────
#
# Wazuh stores Windows event data with its backslashes escaped: a path or a
# `DOMAIN\account` holds two where Windows has one. Measured on our own
# stored events 2026-10-22: 1,905 of 1,929 `image` values (98.8%) are
# doubled, while the selector read from an alert body carries single ones on
# 250 of 293 (85.3%). So the two sides of a query are encoded differently and
# the query side is the one that must move.
#
# How many backslashes match the two stored ones depends on the query type,
# because a wildcard treats a backslash as its own escape character:
#
#     wildcard   \\\\  (four)   -> two literal backslashes
#     term/terms/prefix  \\     (two)  -> two literal backslashes
#
# Applied only to fields under `data.win.`, because that is where the
# escaping was measured. A FortiGate or syscheck value is not re-escaped on
# a guess.

WINDOWS_FIELD_PREFIX = "data.win."

_BACKSLASH_RUN = re.compile(r"\\+")

#: Query type -> the backslash run that matches Wazuh's two stored ones.
_STORED_BACKSLASHES = {
    "wildcard": "\\" * 4,
    "prefix": "\\" * 2,
    "term": "\\" * 2,
    "terms": "\\" * 2,
}


def _reescape(value: Any, replacement: str) -> Any:
    """Every run of backslashes in `value` replaced by `replacement`.

    A run, not a single character, so a value that already carries the
    doubled form is not doubled again — the function is idempotent, which
    matters because a caller may shape a query twice.
    """
    if isinstance(value, str):
        return _BACKSLASH_RUN.sub(lambda _: replacement, value)
    if isinstance(value, list):
        return [_reescape(item, replacement) for item in value]
    if isinstance(value, dict) and isinstance(value.get("value"), str):
        # The long form: {"wildcard": {"f": {"value": "...", "case_insensitive": true}}}
        return {**value, "value": _reescape(value["value"], replacement)}
    return value


def fix_backslashes(node: Any) -> Any:
    """`node` with every term/terms/prefix/wildcard value on a `data.win.`
    field re-escaped to match what Wazuh stored."""
    if isinstance(node, list):
        return [fix_backslashes(item) for item in node]
    if not isinstance(node, dict):
        return node
    fixed: dict[str, Any] = {}
    for key, value in node.items():
        replacement = _STORED_BACKSLASHES.get(key)
        if replacement and isinstance(value, dict):
            fixed[key] = {
                field: (
                    _reescape(v, replacement)
                    if field.startswith(WINDOWS_FIELD_PREFIX) else v
                )
                for field, v in value.items()
            }
        else:
            fixed[key] = fix_backslashes(value)
    return fixed


# ── body keys nested inside the query clause ────────────────────────────────
#
# `sort`, `size`, `aggs` and friends are keys of the search *body*, beside
# `query`, never inside it. Put inside, OpenSearch answers
# "[bool] malformed query, expected [END_OBJECT] but found [FIELD_NAME]",
# which does not say which key is wrong, so the same shape gets retried.

BODY_KEYS = frozenset({
    "sort", "size", "from", "_source", "aggs", "aggregations",
    "track_total_hits", "search_after", "collapse", "highlight",
    "min_score", "post_filter", "timeout",
})


def hoist_body_keys(body: dict[str, Any]) -> dict[str, Any]:
    """`body` with search keys found inside its `query` moved up beside it.

    A key already set at the top level wins: the caller said it twice and the
    outer one is the one in the right place.
    """
    query = body.get("query")
    if not isinstance(query, dict) or not BODY_KEYS & query.keys():
        return body
    nested = {k: v for k, v in query.items() if k in BODY_KEYS}
    clause = {k: v for k, v in query.items() if k not in BODY_KEYS}
    return {**nested, **body, "query": clause}


# ── bool clauses left beside `bool` ─────────────────────────────────────────

BOOL_CLAUSES = ("must", "filter", "should", "must_not")
BOOL_KEYS = frozenset({*BOOL_CLAUSES, "minimum_should_match"})


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, list) else [value]


def fold_bool_clauses(node: Any) -> Any:
    """Each bool clause left *beside* a `bool` moved into it, at any depth.

    The shape is `{"bool": {"filter": [...]}, "should": [...]}` — one brace
    closed too early. A clause present on both sides keeps both lists.

    **A `should` folded in beside a `filter` or `must` gets
    `minimum_should_match: 1`** unless one was given. This is the rule that
    changes an answer rather than a syntax error: beside a filter, OpenSearch
    makes `should` purely optional, so the query matches every filtered
    document whatever the `should` says — and the caller meant "any of
    these". Left alone it returns a superset and reads as a successful
    search.
    """
    if isinstance(node, list):
        return [fold_bool_clauses(item) for item in node]
    if not isinstance(node, dict):
        return node
    node = {key: fold_bool_clauses(value) for key, value in node.items()}
    inner = node.get("bool")
    stray = BOOL_KEYS & node.keys()
    if not isinstance(inner, dict) or not stray:
        return node
    merged = dict(inner)
    for key in sorted(stray):
        if key in BOOL_CLAUSES:
            merged[key] = _as_list(merged.get(key)) + _as_list(node[key])
        else:
            merged.setdefault(key, node[key])
    if ("should" in stray
            and "minimum_should_match" not in merged
            and (merged.get("filter") or merged.get("must"))):
        merged["minimum_should_match"] = 1
    rest = {k: v for k, v in node.items() if k not in stray and k != "bool"}
    return {**rest, "bool": merged}


# ── what cannot be guessed: refusals ────────────────────────────────────────

#: Never needed to find an event, and easy to get wrong ("Required [script]").
SCRIPT_QUERIES = frozenset({"script", "script_score", "function_score"})


def query_problem(node: Any, path: str = "query") -> str | None:
    """What makes this query clause unusable, in words a caller can act on.

    `None` when nothing does. The path is carried so the answer names *where*
    — "query.bool.filter[2]" rather than "the query".
    """
    if isinstance(node, list):
        for i, item in enumerate(node):
            if problem := query_problem(item, f"{path}[{i}]"):
                return problem
        return None
    if not isinstance(node, dict):
        return None
    for key, value in node.items():
        here = f"{path}.{key}"
        if key in SCRIPT_QUERIES:
            return (
                f"{here}: script queries are not available on this cluster. "
                f"Put the clause itself (a match_phrase, term, wildcard…) "
                f"straight into bool.filter."
            )
        if key == "bool" and isinstance(value, dict):
            for clause in BOOL_CLAUSES:
                items = value.get(clause)
                items = items if isinstance(items, list) else [] if items is None else [items]
                for i, item in enumerate(items):
                    if not isinstance(item, dict):
                        return (
                            f'{here}.{clause}[{i}] is {json.dumps(item)}, not a '
                            f'query object. "must", "filter", "should" and '
                            f'"must_not" are keys of "bool", each holding a list '
                            f'of query objects, e.g. {{"bool": {{"filter": [...], '
                            f'"should": [...], "minimum_should_match": 1}}}}.'
                        )
        if problem := query_problem(value, here):
            return problem
    return None


def has_non_finite(node: Any) -> bool:
    """Whether `Infinity` or `NaN` is anywhere in here. JSON has no such
    literal and OpenSearch rejects the body, so it is caught before the call."""
    if isinstance(node, bool):
        return False
    if isinstance(node, float):
        return not math.isfinite(node)
    if isinstance(node, dict):
        return any(has_non_finite(value) for value in node.values())
    if isinstance(node, list):
        return any(has_non_finite(item) for item in node)
    return False


def non_finite_problem(where: str) -> str:
    return (
        f"{where} holds Infinity or NaN. Write every number explicitly — a "
        f"terms aggregation's size as 50, a search's size as 100."
    )


def doc_count(value: Any) -> int:
    """The `size` a search gets: the caller's, capped at `MAX_SEARCH_DOCS`.

    `Infinity` means "as many as possible", which is the cap. Anything that
    is not a number at all means the caller named none, which is the default
    rather than the cap — asking for 500 documents because a size was
    malformed is the expensive reading of an absence.
    """
    try:
        size = int(value)
    except OverflowError:
        size = MAX_SEARCH_DOCS
    except (TypeError, ValueError):
        size = DEFAULT_SEARCH_DOCS
    return max(0, min(size, MAX_SEARCH_DOCS))


def as_dict(value: Any) -> Any:
    """A JSON string argument as the object it holds; anything else unchanged.

    Unchanged rather than refused: a caller that passed something else gets
    the server's own error, which for a non-JSON argument is clearer than
    anything this module could invent.
    """
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


# ── advisory note, no refusal ───────────────────────────────────────────────

def unknown_field_note(query: Any, known: frozenset[str]) -> str | None:
    """A note naming field paths in `query` that are not in `known`.

    **Advisory, and that is the whole design.** It never refuses, because
    there is no verified field inventory for this index (see the module
    docstring). A caller may log it or show it; nothing may branch on it.
    `known` is passed in rather than read from a module-level list, so there
    is no hand-maintained registry here to fall out of step — this repository
    has nine of those already.
    """
    seen = sorted(_field_paths(query) - known)
    if not seen:
        return None
    return (
        f"NOTE: {', '.join(seen)} — no verified inventory says this index "
        f"carries these fields. If a query on them returns nothing, check the "
        f"spelling against a document before reading it as absence."
    )


def _field_paths(node: Any, inside: bool = False) -> set[str]:
    """Every field name a leaf query clause names."""
    found: set[str] = set()
    if isinstance(node, list):
        for item in node:
            found |= _field_paths(item, inside)
        return found
    if not isinstance(node, dict):
        return found
    for key, value in node.items():
        if key in ("term", "terms", "prefix", "wildcard", "match", "match_phrase", "range"):
            if isinstance(value, dict):
                found |= {k for k in value if isinstance(k, str)}
        elif key == "field" and isinstance(value, str):
            found.add(value)
        else:
            found |= _field_paths(value, inside)
    return found


# ── the one entry point ─────────────────────────────────────────────────────

def shape_query(body: Any) -> dict[str, Any] | ShapingRefusal:
    """A search body, shaped — or a refusal naming what to fix.

    The order is load-bearing and is the one aSIEMmetry's gate uses:

    1. **parse** a JSON string argument into the object it holds;
    2. **hoist** body keys out of the query clause, so later steps see the
       query clause alone and `size` is where it belongs;
    3. **strip** `.keyword`, before anything reads a field name;
    4. **fold** stray bool clauses, before the clause is validated — folding
       can only make a malformed shape well-formed, never the reverse;
    5. **refuse** what is left wrong: non-finite numbers, script queries, a
       bool clause holding something that is not a query object;
    6. **re-escape** backslashes last, because it rewrites *values* and every
       step above reads *structure*. Running it earlier would have the
       structural passes walking values this one has already changed.

    `size` is capped here. It is not removed when absent: a body with no
    `size` is left without one, because `search_all` applies its own
    `page_size`/`max_hits` and a size injected here would override a bound
    the client owns.
    """
    body = as_dict(body)
    if not isinstance(body, dict):
        return ShapingRefusal(
            f"the search body is {type(body).__name__}, not an object. Send a "
            f"JSON object with a \"query\" key."
        )

    if has_non_finite(body):
        return ShapingRefusal(non_finite_problem("the search body"))

    shaped = hoist_body_keys(dict(body))
    shaped = strip_keyword_suffix(shaped)

    if "query" in shaped:
        shaped["query"] = fold_bool_clauses(shaped["query"])
        if problem := query_problem(shaped["query"]):
            return ShapingRefusal(problem)

    if "size" in shaped:
        shaped["size"] = doc_count(shaped["size"])

    return fix_backslashes(shaped)
