"""A small, bounded OpenSearch client for reading logs around an alert.

Written rather than pulled in as `opensearch-py` for the same reasons
`cape_client` is hand-written: this platform talks to one cluster, needs two
query shapes, and needs total control over three things a general client does
not give — what is logged, how much is read, and what happens when a node is
down.

**Credentials never leave this module.** They are read from settings, passed to
httpx as basic auth, and are absent from every string this module produces:
`redact()` scrubs them out of exception text before anything is logged, and no
method returns them. The cluster is reached with an admin account, so a password
in a traceback is a real incident, not an untidy log line.

**An unavailable node is not an unavailable cluster.** Nodes are tried in a
rotating order and a node that fails is skipped for a cooldown. When every node
fails the caller gets `OpenSearchUnavailable`, which the log-context service
treats as missing evidence rather than a failed alert — alert processing must
never stop because a search cluster is down.

**Reads are bounded twice over.** `search_all` pages with `search_after` rather
than `from`/`size`, because deep paging over an index holding 23 million
documents a day is how a search cluster is taken down by a report. Every page is
capped, the total is capped, and the cap being hit is reported in the result
instead of being silently dropped.
"""

from __future__ import annotations

import logging
import random
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

import httpx

logger = logging.getLogger(__name__)


class OpenSearchError(Exception):
    """Any failure talking to OpenSearch."""


class OpenSearchNotConfigured(OpenSearchError):
    """No nodes or no credentials."""


class OpenSearchUnavailable(OpenSearchError):
    """Every configured node failed. The caller carries on without logs."""


@dataclass
class SearchPage:
    hits: list[dict[str, Any]]
    sort_cursor: list[Any] | None
    total: int | None
    node: str


@dataclass
class SearchResult:
    """Hits plus everything needed to say where they came from."""

    hits: list[dict[str, Any]] = field(default_factory=list)
    total_available: int | None = None
    truncated: bool = False
    pages: int = 0
    indices_searched: list[str] = field(default_factory=list)
    nodes_used: list[str] = field(default_factory=list)
    node_failures: list[str] = field(default_factory=list)
    took_ms: int = 0
    # Whether the pages came from one frozen view of the indices or from a live
    # one. Reported rather than assumed, because the answer differs.
    consistent: bool = False
    #: Why not, when `consistent` is False and a PIT was asked for. `None`
    #: means a PIT was never requested, which is a different fact.
    #:
    #: This field exists because `consistent: False` on its own was not
    #: reportable: it conflated "nobody asked for a frozen view" with "the
    #: cluster refused one", and the second means the pages below may have
    #: skipped or duplicated documents while the screen says "related
    #: activity". On a SOC platform "no related activity" is a conclusion
    #: people act on, so a narrower answer than the one claimed has to say so.
    #: Measured 2026-10-15: 0 refusals across 5,948 searches that recorded the
    #: result (3,524 top-level reads plus 2,424 nested follow-ups), with 10
    #: follow-ups unclassified — so this is a latent defect rather than a live
    #: one. But a PIT can also be refused by cluster pressure, a PIT limit or a
    #: timeout, not only by a missing permission, and nothing would have
    #: reported it.
    consistency_absence: dict[str, Any] | None = None
    #: True when a PIT was requested. Separates "not asked" from "refused".
    consistency_requested: bool = False
    #: `"eq"` when `total_available` is exact, `"gte"` when it is a floor
    #: (OpenSearch stops counting at `track_total_hits`'s limit). Meaningless
    #: while `total_available` is None, which is the default: nothing asked.
    total_relation: str = "eq"

    @property
    def coverage(self) -> "Coverage":
        """What this search covered — matched, returned, and whether that is all.

        The reason to read this rather than the fields: `Coverage` cannot be
        read as a bare number, and `total_available` can.
        """
        return Coverage(
            matched=self.total_available,
            relation=self.total_relation,
            returned=len(self.hits),
            truncated=self.truncated,
        )


@dataclass(frozen=True)
class Coverage:
    """How much of what a search matched the caller actually read.

    **Rule 21 as a type.** `a-bounded-read-is-a-sample`: a `limit` without a
    sort or a total is a claim about what you did not see. The platform has
    four recorded instances, and one was the control for another. A caller
    holding `(hits, max_hits)` has to remember to ask whether the population
    was larger; a caller holding this cannot read a count out of it without
    also getting `complete`.

    The precedent this is modelled on is aSIEMmetry's `domain/coverage.py`,
    written after its analyst searched 4,104 script blocks with a window that
    matched 44 events, read the 3 oldest, and answered that no script block
    named the file — a search filtered on the file found it. A sample read as
    a population is a wrong answer, not a partial one.

    `matched` is `None` when nobody asked for a total, which is distinct from
    zero and is the default: `search_all` does not count unless told to,
    because exact totals over 23 million documents a day cost more than the
    answer is usually worth.
    """

    #: Documents matching the query. `None`: not counted — not zero.
    matched: int | None = None
    #: `"eq"` exact, `"gte"` a floor.
    relation: str = "eq"
    #: Documents the caller actually received.
    returned: int = 0
    #: Whether the read stopped at its cap with more left.
    truncated: bool = False

    @property
    def complete(self) -> bool:
        """Whether `returned` is the whole population.

        False whenever that cannot be established — an uncounted total and a
        floor both answer False, because neither supports the claim.
        """
        if self.truncated or self.matched is None or self.relation != "eq":
            return False
        return self.returned >= self.matched

    def matched_value(self) -> Any:
        """`matched` as a number, or an `Absent` saying why it is not one.

        The three answers a caller must not flatten: a count, a floor
        (`lower_bound`), and nobody asked (`check_failed` — the check did not
        run). Returning an int for the first two is how "at least 10" became
        "10 hosts".
        """
        from app.services.absence import CHECK_FAILED, LOWER_BOUND, absent

        if self.matched is None:
            return absent(
                CHECK_FAILED,
                "No total was requested for this search, so how many documents "
                "match is unknown — not zero. Pass track_total to count them.",
            )
        if self.relation != "eq":
            return absent(
                LOWER_BOUND,
                f"At least {self.matched} documents match; the cluster stopped "
                f"counting at that point, so the true number is higher.",
                raw=self.matched,
            )
        return self.matched

    def describe(self) -> str:
        """One line a reader can act on, naming all three facts."""
        if self.matched is None:
            return (
                f"{self.returned} event(s) read; how many match was not counted"
                + (" (the read stopped at its cap)" if self.truncated else "")
            )
        at_least = "at least " if self.relation != "eq" else ""
        if self.complete:
            return f"{self.returned} event(s) read, which is all {at_least}{self.matched} that match"
        return (
            f"{self.returned} event(s) read of {at_least}{self.matched} that "
            f"match — this is a sample, not the population"
        )

    def as_json(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "relation": self.relation,
            "returned": self.returned,
            "truncated": self.truncated,
            "complete": self.complete,
            "description": self.describe(),
        }


@dataclass(frozen=True)
class DistinctValues:
    """The distinct values of one field, and whether that is all of them.

    **A count after grouping can be a floor, and the floor is easy to miss**
    because the number gets small and stops looking like a sample. A `terms`
    aggregation returns at most `limit` buckets; the documents belonging to
    every value that did not fit are summed into `other_docs`. So
    `other_docs > 0` means there are more distinct values than came back —
    "7 hosts" when the honest answer is "at least 7".

    `asked` separates "the aggregation answered, with nothing" from "there was
    nowhere to ask, or it did not come back". Both have an empty `values`, and
    only one of them is a measurement.
    """

    field: str
    #: `(value, doc_count)`, as the cluster ordered them (most documents first).
    values: tuple[tuple[str, int], ...] = ()
    #: Documents belonging to values that did not fit in `limit` buckets.
    other_docs: int = 0
    limit: int = 0
    shards_failed: int = 0
    #: Whether an aggregation actually ran and returned buckets.
    asked: bool = False

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(value for value, _ in self.values)

    @property
    def complete(self) -> bool:
        """Whether `values` is every distinct value there is.

        `other_docs == 0` is the whole test: every matching document sits in a
        returned bucket, so there is no value that failed to fit. A shard that
        did not answer breaks it for the other reason — the documents it held
        were never grouped at all.
        """
        return self.asked and self.other_docs == 0 and self.shards_failed == 0

    def count_value(self) -> Any:
        """How many distinct values, as a number or an `Absent` saying why not."""
        from app.services.absence import CHECK_FAILED, LOWER_BOUND, absent

        if not self.asked:
            return absent(
                CHECK_FAILED,
                f"No aggregation on {self.field} ran, so how many distinct "
                f"values there are is unknown — not zero.",
                raw=self.field,
            )
        if not self.complete:
            reason = (
                f"{self.shards_failed} shard(s) did not answer"
                if self.shards_failed
                else f"{self.other_docs} document(s) belong to values beyond "
                     f"the {self.limit} returned"
            )
            return absent(
                LOWER_BOUND,
                f"At least {len(self.values)} distinct {self.field} values; "
                f"{reason}, so the true number is higher.",
                raw=len(self.values),
            )
        return len(self.values)

    def as_json(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "values": [{"value": v, "documents": n} for v, n in self.values],
            "distinct_returned": len(self.values),
            "other_documents": self.other_docs,
            "limit": self.limit,
            "shards_failed": self.shards_failed,
            "asked": self.asked,
            "complete": self.complete,
        }


# A node that just failed is skipped for this long rather than being retried on
# every query. Long enough to matter during one alert, short enough that a node
# coming back is noticed within a minute.
_NODE_COOLDOWN_SECONDS = 60.0

_cooldowns: dict[str, float] = {}
_cooldown_lock = threading.Lock()


def _node_is_cool(node: str) -> bool:
    with _cooldown_lock:
        until = _cooldowns.get(node)
        if until is None:
            return True
        if time.monotonic() >= until:
            _cooldowns.pop(node, None)
            return True
        return False


def _mark_node_down(node: str) -> None:
    with _cooldown_lock:
        _cooldowns[node] = time.monotonic() + _NODE_COOLDOWN_SECONDS


def reset_node_health() -> None:
    """Forget which nodes are in cooldown. For tests and for operator use."""
    with _cooldown_lock:
        _cooldowns.clear()


def redact(text: Any, *, username: str | None = None, password: str | None = None) -> str:
    """Remove anything credential-shaped from a string bound for a log.

    httpx puts the URL in most of its exception messages and some proxies echo
    the Authorization header back in an error body, so this runs over every
    string this module logs or raises, not only the ones expected to carry one.
    """
    value = str(text)
    for secret in (password, username):
        if secret and len(str(secret)) >= 3:
            value = value.replace(str(secret), "***")
    # basic-auth embedded in a URL: https://user:pass@host
    import re

    value = re.sub(r"(https?://)[^/@\s]+:[^/@\s]+@", r"\1***:***@", value)
    # The optional first token is the scheme: `Authorization: Basic <secret>`
    # otherwise redacts the word "Basic" and leaves the secret in the log.
    value = re.sub(r"(?i)(authorization\s*[:=]\s*)(?:\S+\s+)?\S+", r"\1***", value)
    return value


class OpenSearchClient:
    """One cluster, several nodes, read-only.

    Used as a context manager so the connection pool is closed; a collector that
    leaks pooled connections into a Celery thread pool exhausts the worker long
    before it exhausts the cluster.
    """

    def __init__(self, *, settings: Any = None) -> None:
        if settings is None:
            from app.config import get_settings

            settings = get_settings()
        self.settings = settings

        self._nodes: list[str] = [
            str(node).strip().rstrip("/")
            for node in (
                getattr(settings, "opensearch_node1", ""),
                getattr(settings, "opensearch_node2", ""),
                getattr(settings, "opensearch_node3", ""),
            )
            if str(node or "").strip()
        ]
        self._username = str(getattr(settings, "opensearch_username", "") or "")
        # The one place the password is unwrapped. It is a pydantic SecretStr,
        # so str() on it yields "**********" — which reaches OpenSearch as a
        # wrong password and comes back 401, not as an obvious bug. Anything
        # else that needs it is wrong; nothing else needs it.
        raw_password = getattr(settings, "opensearch_password", "")
        self._password = str(
            raw_password.get_secret_value()
            if hasattr(raw_password, "get_secret_value")
            else (raw_password or "")
        )
        if not self._nodes:
            raise OpenSearchNotConfigured("No OPENSEARCH_NODE* is configured.")
        if not self._username or not self._password:
            raise OpenSearchNotConfigured("OPENSEARCH_USERNAME/PASSWORD are not configured.")

        verify: Any = bool(getattr(settings, "opensearch_verify_tls", True))
        bundle = str(getattr(settings, "opensearch_ca_bundle", "") or "").strip()
        if verify and bundle:
            # Said plainly, because httpx raises a bare FileNotFoundError here
            # and the caller would otherwise report "OpenSearch is not
            # configured" for a cluster that is configured and reachable.
            import os

            if not os.path.exists(bundle):
                raise OpenSearchNotConfigured(
                    f"The CA bundle {bundle} does not exist, so the cluster's certificate "
                    "cannot be verified. Put the internal CA certificate there, or set "
                    "OPENSEARCH_VERIFY_TLS=false to accept an unverified connection "
                    "(which sends the admin password over a connection nobody has checked)."
                )
            verify = bundle
        # Always present, so a reader never has to guess whether a refusal
        # simply was not recorded.
        self._last_pit_refusal: str | None = None
        self._client = httpx.Client(
            timeout=httpx.Timeout(
                float(getattr(settings, "opensearch_request_timeout_seconds", 20) or 20),
                connect=float(getattr(settings, "opensearch_connect_timeout_seconds", 5) or 5),
            ),
            verify=verify,
            follow_redirects=False,
            auth=(self._username, self._password),
        )

    # -- lifecycle -----------------------------------------------------------

    def __enter__(self) -> "OpenSearchClient":
        return self

    def __exit__(self, *_exc: Any) -> bool:
        self.close()
        return False

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:  # noqa: BLE001 — closing must not raise into a caller
            pass

    # -- plumbing ------------------------------------------------------------

    def _scrub(self, text: Any) -> str:
        return redact(text, username=self._username, password=self._password)

    def _candidate_nodes(self) -> list[str]:
        """Healthy nodes first, in a rotated order, then the ones in cooldown.

        Rotated so concurrent alerts do not all land on node 1, and cooled nodes
        are kept as a last resort rather than dropped: a cluster where every node
        recently failed is still worth one attempt before giving up on logs.
        """
        healthy = [n for n in self._nodes if _node_is_cool(n)]
        cooling = [n for n in self._nodes if not _node_is_cool(n)]
        if healthy:
            offset = random.randrange(len(healthy))
            healthy = healthy[offset:] + healthy[:offset]
        return healthy + cooling

    def _request(self, method: str, path: str, *, json_body: dict | None = None,
                 params: dict | None = None) -> tuple[dict[str, Any], str, list[str]]:
        """Try each node until one answers. Returns (payload, node, failures)."""
        failures: list[str] = []
        last: Exception | None = None
        for node in self._candidate_nodes():
            url = f"{node}{path}"
            try:
                response = self._client.request(method, url, json=json_body, params=params)
            except httpx.HTTPError as exc:
                _mark_node_down(node)
                failures.append(f"{node}: {type(exc).__name__}")
                logger.info("OpenSearch node unavailable: %s", self._scrub(exc)[:200])
                last = exc
                continue

            if response.status_code in (401, 403):
                # Not a node problem, and trying the others repeats a failed
                # login twice more — which is how an account gets locked out.
                raise OpenSearchError(
                    f"OpenSearch rejected the credentials ({response.status_code})."
                )
            if response.status_code >= 500:
                _mark_node_down(node)
                failures.append(f"{node}: HTTP {response.status_code}")
                last = OpenSearchError(f"HTTP {response.status_code}")
                continue
            if response.status_code >= 400:
                raise OpenSearchError(
                    f"OpenSearch refused the query (HTTP {response.status_code}): "
                    f"{self._scrub(response.text)[:300]}"
                )
            try:
                return response.json(), node, failures
            except ValueError as exc:
                failures.append(f"{node}: malformed response")
                last = exc
                continue

        raise OpenSearchUnavailable(
            "No OpenSearch node answered: " + "; ".join(failures or ["no nodes tried"])
        ) from (last if isinstance(last, Exception) else None)

    # -- reads ---------------------------------------------------------------

    def ping(self) -> dict[str, Any]:
        payload, node, _ = self._request("GET", "/")
        return {
            "node": node,
            "cluster": payload.get("cluster_name"),
            "version": (payload.get("version") or {}).get("number"),
        }

    def concrete_indices(self, pattern: str) -> list[str]:
        """The indices a pattern currently resolves to, newest last.

        Asked for so a 20-minute window can name the two or three daily indices
        it actually needs. Searching `wazuh-alerts-4.x-*` puts 120 indices into
        every query when the window spans at most two of them.
        """
        payload, _, _ = self._request(
            "GET", "/_cat/indices/" + pattern, params={"format": "json", "h": "index"}
        )
        if not isinstance(payload, list):
            return []
        return sorted(str(row.get("index")) for row in payload if row.get("index"))

    def open_pit(self, indices: Sequence[str], *, keep_alive: str = "2m") -> str | None:
        """A Point in Time over these indices, or None if the cluster declines.

        Without one, `search_after` pages walk a live index: this cluster takes
        about 274 documents a second, and a refresh between page 2 and page 3
        shifts every document after the cursor. A PIT freezes the view so the
        pages compose into one consistent answer.

        Returning None rather than raising is deliberate — a PIT is an
        improvement to consistency, not a precondition for reading logs, and a
        cluster that will not open one should still be queried.
        """
        try:
            payload, _, _ = self._request(
                "POST", f"/{','.join(indices)}/_search/point_in_time",
                params={"keep_alive": keep_alive},
            )
        except OpenSearchError as exc:
            # WARNING, not INFO. This is a degradation in the correctness of
            # every page that follows, and INFO is where it went unseen.
            reason = self._scrub(exc)[:200]
            logger.warning(
                "PIT refused; paging a LIVE index instead, so pages may skip "
                "or duplicate documents: %s", reason,
            )
            self._last_pit_refusal = reason
            return None
        self._last_pit_refusal = None
        return payload.get("pit_id") or payload.get("id")

    def close_pit(self, pit_id: str) -> None:
        """Release a PIT. Leaking them pins segments and costs the cluster disk."""
        try:
            self._request("DELETE", "/_search/point_in_time", json_body={"pit_id": [pit_id]})
        except Exception as exc:  # noqa: BLE001 — a leaked PIT expires on its own
            logger.info("Could not close PIT: %s", self._scrub(exc)[:160])

    def distinct_values(
        self,
        *,
        indices: Sequence[str],
        query: dict[str, Any],
        field: str,
        limit: int = 50,
    ) -> "DistinctValues":
        """The distinct values of `field` among matching documents.

        A `terms` aggregation with `size: 0` documents, so nothing is fetched.
        Chosen over `cardinality` deliberately: `cardinality` is HyperLogLog++
        and returns an **approximation** with no way for the reader to tell how
        far off it is, which is a number that cannot carry its own error.
        `terms` returns the values themselves — the host names, which are what
        an analyst acts on — and `sum_other_doc_count` says exactly whether
        anything was left out.

        Populations here are small enough for that to be the better trade:
        backlog 55 sizes `service_prevalence` at 207 events and
        `pipe_prevalence` at 1,005.
        """
        empty = DistinctValues(field=field, limit=limit)
        if not indices:
            # Nowhere to ask. Not "no distinct values".
            return empty
        target = ",".join(indices)
        payload, _node, _failures = self._request(
            "POST", f"/{target}/_search",
            json_body={
                "size": 0,
                "query": query,
                "track_total_hits": False,
                "aggs": {"values": {"terms": {"field": field, "size": max(1, int(limit))}}},
            },
            params={"ignore_unavailable": "true", "allow_no_indices": "true"},
        )
        agg = (payload.get("aggregations") or {}).get("values") or {}
        buckets = agg.get("buckets")
        if not isinstance(buckets, list):
            # The aggregation did not come back at all. Distinct from an empty
            # one, which is a real answer about a real population.
            return empty
        shards = payload.get("_shards") or {}
        return DistinctValues(
            field=field,
            values=tuple(
                (str(b.get("key")), int(b.get("doc_count") or 0))
                for b in buckets if isinstance(b, dict) and b.get("key") is not None
            ),
            other_docs=int(agg.get("sum_other_doc_count") or 0),
            limit=limit,
            shards_failed=int(shards.get("failed") or 0),
            asked=True,
        )

    def count(
        self,
        *,
        indices: Sequence[str],
        query: dict[str, Any],
    ) -> Coverage:
        """How many documents match, without reading any of them.

        **This is the method backlog 55 calls "the whole of the real work".**
        Every estate-wide question — service prevalence, pipe prevalence, the
        SIEM half of hash prevalence — is a count, and until now the only way
        to ask was `search_all`, which reports no total at all
        (`track_total_hits: False`, for a good reason: exact totals over
        billions of documents cost more than the answer is usually worth). So
        every prevalence answer this platform could give was a floor presented
        as a number, which is the defect `(rows, total, complete)` exists for.

        `_count` is the right primitive because it returns no documents: the
        cost is the matching, not the fetching or the sorting. It is still not
        free — a broad query over 120 indices is a broad query — so it is a
        separate call a caller opts into, never folded into `search_all`.

        **A partial count is a floor, and says so.** `_count` reports its
        shards; if any failed, the number is what the surviving shards hold
        and the true one is higher. That arrives as `relation="gte"`, so
        `matched_value()` hands back a `lower_bound` absence rather than an
        int. Before this, a shard failure would have read as a smaller
        population.
        """
        if not indices:
            # Not zero. Nothing was asked, because there was nowhere to ask.
            return Coverage(matched=None)
        target = ",".join(indices)
        payload, _node, _failures = self._request(
            "POST", f"/{target}/_count",
            json_body={"query": query},
            params={"ignore_unavailable": "true", "allow_no_indices": "true"},
        )
        shards = payload.get("_shards") or {}
        failed = int(shards.get("failed") or 0)
        return Coverage(
            matched=int(payload.get("count") or 0),
            relation="gte" if failed else "eq",
            returned=0,
        )

    def search_all(
        self,
        *,
        indices: Sequence[str],
        query: dict[str, Any],
        sort: list[dict[str, Any]],
        source_fields: Sequence[str] | None = None,
        page_size: int = 100,
        max_hits: int = 500,
        use_pit: bool = True,
        pit_keep_alive: str = "2m",
        track_total: bool | int = False,
    ) -> SearchResult:
        """Every matching hit up to `max_hits`, paged with `search_after`.

        `sort` must end in a tiebreaker that is unique per document, or paging
        can loop or skip. The caller passes `_id`; this is not enforced here
        because a caller may have a better one, but it is the reason `_id` is in
        every sort this module is given.

        `track_total` asks the cluster how many documents match, so the result
        can say whether what came back is the population or a sample. It is
        **off by default and that default is deliberate** — it is what every
        existing caller has been getting, and turning it on globally would
        change the cost of every alert's log window to fix a claim only the
        prevalence callers make. Pass `True` for an exact count, or an int for
        a bounded one (`10_000` counts to ten thousand and then reports a
        floor). Read the answer through `result.coverage`, not through
        `total_available`: the first cannot be mistaken for a plain number.
        """
        result = SearchResult(indices_searched=list(indices))
        if not indices or max_hits <= 0:
            return result

        target = ",".join(indices)
        seen: set[str] = set()
        cursor: list[Any] | None = None
        started = time.monotonic()

        self._last_pit_refusal = None
        pit_id = self.open_pit(indices, keep_alive=pit_keep_alive) if use_pit else None
        result.consistent = pit_id is not None
        result.consistency_requested = bool(use_pit)
        if use_pit and pit_id is None:
            # On the result, not in a log line. A caller that renders this has
            # nothing to show but the reason; a caller that ignores it is the
            # one case a test can catch.
            from app.services.absence import CHECK_FAILED, absent
            refusal = self._last_pit_refusal or "no reason reported"
            result.consistency_absence = absent(
                CHECK_FAILED,
                f"A consistent (point-in-time) view was requested and the "
                f"cluster refused it, so these events were paged from a live "
                f"index and may have skipped or duplicated documents. This is "
                f"not a complete window: it is as much of one as could be read "
                f"without a frozen view. ({refusal})",
            ).as_json()
        try:
            self._page(
                result=result, target=target, query=query, sort=sort,
                source_fields=source_fields, page_size=page_size, max_hits=max_hits,
                seen=seen, pit_id=pit_id, pit_keep_alive=pit_keep_alive,
                track_total=track_total,
            )
        finally:
            if pit_id:
                self.close_pit(pit_id)

        result.truncated = len(result.hits) >= max_hits
        result.took_ms = int((time.monotonic() - started) * 1000)
        return result

    def _page(
        self, *, result: SearchResult, target: str, query: dict[str, Any],
        sort: list[dict[str, Any]], source_fields: Sequence[str] | None,
        page_size: int, max_hits: int, seen: set[str],
        pit_id: str | None, pit_keep_alive: str,
        track_total: bool | int = False,
    ) -> None:
        cursor: list[Any] | None = None
        while len(result.hits) < max_hits:
            body: dict[str, Any] = {
                "size": min(page_size, max_hits - len(result.hits)),
                "query": query,
                "sort": sort,
                # Exact totals over billions of documents cost more than the
                # answer is worth, so the caller asks for one or does without.
                # Without, `coverage.matched` is None — "not counted", which
                # `matched_value()` reports as an absence rather than as 0.
                "track_total_hits": track_total,
            }
            if source_fields:
                body["_source"] = list(source_fields)
            if cursor is not None:
                body["search_after"] = cursor

            if pit_id:
                # With a PIT the indices come from the PIT, not the path, and
                # the id may be rotated by the cluster on every response.
                body["pit"] = {"id": pit_id, "keep_alive": pit_keep_alive}
                payload, node, failures = self._request("POST", "/_search", json_body=body)
                pit_id = payload.get("pit_id") or pit_id
            else:
                payload, node, failures = self._request(
                    "POST", f"/{target}/_search", json_body=body,
                    params={"ignore_unavailable": "true", "allow_no_indices": "true"},
                )
            result.pages += 1
            if node not in result.nodes_used:
                result.nodes_used.append(node)
            for failure in failures:
                if failure not in result.node_failures:
                    result.node_failures.append(failure)

            # The total, from the first page that reports one. Read once and
            # not overwritten: with a PIT every page reports the same number,
            # and without one a later page's total would silently replace the
            # one the caller's hits were actually drawn from.
            if track_total and result.total_available is None:
                reported = (payload.get("hits") or {}).get("total")
                if isinstance(reported, dict):
                    if isinstance(reported.get("value"), int):
                        result.total_available = reported["value"]
                        result.total_relation = str(reported.get("relation") or "eq")
                elif isinstance(reported, int):
                    result.total_available = reported

            hits = ((payload.get("hits") or {}).get("hits")) or []
            if not hits:
                break

            for hit in hits:
                key = f"{hit.get('_index')}:{hit.get('_id')}"
                if key in seen:
                    continue
                seen.add(key)
                result.hits.append(hit)
                if len(result.hits) >= max_hits:
                    break

            cursor = hits[-1].get("sort")
            if cursor is None:
                # Without a cursor the next page would repeat this one.
                break
            if len(hits) < body["size"]:
                break


def safe_client(settings: Any = None) -> OpenSearchClient | None:
    """A client, or None when the cluster is not configured.

    Returning None rather than raising is deliberate: every caller of this
    module is in an alert path that must complete whether or not logs can be
    read, and a `try/except ImportError`-shaped dance at each call site is how
    one of them ends up not having it.
    """
    try:
        return OpenSearchClient(settings=settings)
    except OpenSearchNotConfigured as exc:
        logger.info("OpenSearch log context unavailable: %s", exc)
        return None
    except Exception as exc:  # noqa: BLE001
        logger.warning("OpenSearch client could not be built: %s", redact(exc)[:200])
        return None


def describe_indices(
    *, pattern: str, start: Any, end: Any, client: OpenSearchClient
) -> list[str]:
    """Daily indices overlapping [start, end], falling back to the pattern.

    Wazuh writes one index per UTC day, named `<prefix>-YYYY.MM.DD`. A window of
    twenty minutes touches one of them, or two when it straddles midnight. The
    fallback matters: an operator who changes the rollover scheme should get a
    slower query, not an empty one.
    """
    from datetime import timedelta

    prefix = pattern.rstrip("*").rstrip("-")
    available = set(client.concrete_indices(pattern))
    if not available:
        return [pattern]

    wanted: list[str] = []
    day = start.replace(hour=0, minute=0, second=0, microsecond=0)
    while day <= end:
        name = f"{prefix}-{day:%Y.%m.%d}"
        if name in available:
            wanted.append(name)
        day += timedelta(days=1)
    return wanted or [pattern]
