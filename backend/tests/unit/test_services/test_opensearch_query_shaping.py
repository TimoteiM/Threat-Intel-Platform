r"""Query shaping: what reaches `wazuh-alerts-4.x-*` after the rules run.

Ported with the rules from the aSIEMmetry agent platform, and the assertions
are aimed at **our** recorded failures rather than at the functions' shapes:
the `.keyword` probe that returned 0 while the bare field returned 10
(backlog 55), and the 98.8% doubled-backslash encoding measured over 1,929
stored image values.

Each rewrite has two tests: one that it fixes the broken shape, and one that
it leaves a correct query alone. The second is the one that matters — a
rewriter with no acceptance test can pass every repair test while mangling
everything handed to it.
"""

from __future__ import annotations

from app.services import opensearch_query_shaping as qs


# --- .keyword ----------------------------------------------------------------

def test_the_keyword_suffix_is_stripped_from_a_term_field():
    r"""Measured 2026-10-22 (backlog 55): `term` on `data.win.eventdata.image`
    returned 10 hits; the same `term` on `…image.keyword` returned 0, because
    the Wazuh template maps strings as keyword and there is no such subfield.
    A zero from a wrong field name reads exactly like an absence of activity.
    """
    shaped = qs.shape_query({
        "query": {"term": {"data.win.eventdata.image.keyword": "C:/x.exe"}}
    })
    assert shaped["query"] == {"term": {"data.win.eventdata.image": "C:/x.exe"}}


def test_the_keyword_suffix_is_stripped_from_an_aggregation_field_and_sort():
    """The other two hiding places: a `field` value and a sort entry. An
    aggregation on a `.keyword` field returns no buckets, which is the version
    of this failure that reads as "no activity" over matching documents."""
    shaped = qs.shape_query({
        "query": {"match_all": {}},
        "aggs": {"hosts": {"terms": {"field": "agent.name.keyword", "size": 50}}},
        "sort": ["timestamp.keyword"],
    })
    assert shaped["aggs"]["hosts"]["terms"]["field"] == "agent.name"
    assert shaped["sort"] == ["timestamp"]


def test_a_field_that_merely_contains_keyword_is_left_alone():
    """The acceptance control. Only a *suffix* is a subfield; a field whose
    name has the word inside it is a real field and must survive."""
    shaped = qs.shape_query({
        "query": {"term": {"data.win.eventdata.keywordList": "x"}}
    })
    assert shaped["query"] == {"term": {"data.win.eventdata.keywordList": "x"}}


# --- backslashes -------------------------------------------------------------

def test_a_wildcard_on_a_windows_path_is_escaped_to_match_what_wazuh_stored():
    r"""Stored events carry two backslashes where Windows has one — 1,905 of
    1,929 image values (98.8%), measured 2026-10-22. In a wildcard a backslash
    is itself an escape, so matching those two takes four. Written as the
    caller means it, the query matches nothing and the template looks like it
    works.
    """
    shaped = qs.shape_query({
        "query": {"wildcard": {"data.win.eventdata.image": r"*\powershell.exe"}}
    })
    value = shaped["query"]["wildcard"]["data.win.eventdata.image"]
    assert value == "*" + "\\" * 4 + "powershell.exe", repr(value)


def test_a_term_on_a_windows_account_gets_two_not_four():
    r"""A `term` is not a pattern, so the run that matches the stored two is
    two. Taking the wildcard rule everywhere would break the commoner case."""
    shaped = qs.shape_query({
        "query": {"term": {"data.win.eventdata.targetUserName": r"CORP\jdoe"}}
    })
    value = shaped["query"]["term"]["data.win.eventdata.targetUserName"]
    assert value == "CORP" + "\\" * 2 + "jdoe", repr(value)


def test_re_escaping_is_idempotent():
    r"""A caller may shape a query twice — and a value already in the stored
    form must not become four, then eight. Runs are replaced, not characters.
    """
    once = qs.shape_query({
        "query": {"term": {"data.win.eventdata.image": "C:" + "\\" * 2 + "x.exe"}}
    })
    twice = qs.shape_query(once)
    assert twice == once, "shaping a shaped query must change nothing"


def test_a_non_windows_field_is_not_re_escaped():
    r"""The acceptance control. The doubling was measured under `data.win.`;
    a FortiGate or syscheck value is not re-escaped on a guess, because adding
    a backslash to a value that never had one makes a working query fail."""
    shaped = qs.shape_query({
        "query": {"term": {"syscheck.path": r"C:\temp\x.txt"}}
    })
    assert shaped["query"]["term"]["syscheck.path"] == r"C:\temp\x.txt"


# --- misplaced body keys -----------------------------------------------------

def test_body_keys_nested_in_the_query_are_hoisted_out():
    """OpenSearch answers this with "[bool] malformed query, expected
    [END_OBJECT] but found [FIELD_NAME]", which names no key, so the same
    shape gets retried until a budget runs out."""
    shaped = qs.shape_query({
        "query": {
            "bool": {"filter": [{"term": {"agent.name": "H1"}}]},
            "sort": [{"timestamp": "asc"}],
            "size": 5,
        }
    })
    assert shaped["sort"] == [{"timestamp": "asc"}]
    assert shaped["size"] == 5
    assert shaped["query"] == {"bool": {"filter": [{"term": {"agent.name": "H1"}}]}}


def test_an_outer_body_key_wins_over_a_nested_one():
    """Said twice, the one in the right place is the one meant."""
    shaped = qs.shape_query({
        "query": {"bool": {"filter": []}, "size": 5},
        "size": 100,
    })
    assert shaped["size"] == 100


# --- stray bool clauses ------------------------------------------------------

def test_a_should_left_beside_bool_is_folded_in_with_minimum_should_match():
    """The rule that changes an answer rather than a syntax error. Beside a
    filter, OpenSearch makes `should` optional, so the query matches every
    filtered document whatever the `should` says — a superset returned as a
    successful search. The caller meant "any of these"."""
    shaped = qs.shape_query({
        "query": {
            "bool": {"filter": [{"term": {"agent.name": "H1"}}]},
            "should": [{"wildcard": {"data.win.eventdata.commandLine": "* -enc *"}}],
        }
    })
    bool_query = shaped["query"]["bool"]
    assert len(bool_query["filter"]) == 1
    assert len(bool_query["should"]) == 1
    assert bool_query["minimum_should_match"] == 1


def test_a_should_without_a_filter_does_not_get_minimum_should_match():
    """The acceptance control. A bool holding only `should` already means
    "any of these"; adding the key would change nothing, and the rule is
    narrow on purpose."""
    shaped = qs.shape_query({
        "query": {"bool": {}, "should": [{"term": {"agent.name": "H1"}}]}
    })
    assert "minimum_should_match" not in shaped["query"]["bool"]


def test_a_clause_on_both_sides_keeps_both():
    """Folding must not drop evidence: two filters stay two filters."""
    shaped = qs.shape_query({
        "query": {
            "bool": {"filter": [{"term": {"a": 1}}]},
            "filter": [{"term": {"b": 2}}],
        }
    })
    assert len(shaped["query"]["bool"]["filter"]) == 2


# --- refusals ----------------------------------------------------------------

def test_a_bool_clause_holding_a_string_is_refused_with_the_shape_to_use():
    """What cannot be guessed is refused in words, because the server's own
    parse error does not say which clause is wrong."""
    refusal = qs.shape_query({
        "query": {"bool": {"filter": ["agent.name:H1"]}}
    })
    assert isinstance(refusal, qs.ShapingRefusal)
    assert "filter[0]" in refusal.problem
    assert "minimum_should_match" in refusal.problem, (
        "the refusal must show the shape to use, not only name the fault"
    )
    assert refusal.text.startswith("Query not run:")


def test_infinity_is_refused_before_the_call():
    """JSON has no Infinity literal; the cluster rejects the body with an error
    about parsing rather than about the number."""
    refusal = qs.shape_query({"query": {"match_all": {}}, "size": float("inf")})
    assert isinstance(refusal, qs.ShapingRefusal)
    assert "Infinity" in refusal.problem


def test_a_script_query_is_refused_with_the_alternative():
    refusal = qs.shape_query({
        "query": {"bool": {"filter": [{"script": {"source": "doc['x'].value > 1"}}]}}
    })
    assert isinstance(refusal, qs.ShapingRefusal)
    assert "bool.filter" in refusal.problem


def test_a_refusal_is_not_a_query():
    """A refusal and a shaped query must not be confusable by a caller — the
    same reason `absence.Absent` is a type. A caller that forgets to check
    gets an AttributeError, not a query with no clauses."""
    refusal = qs.shape_query("not json at all")
    assert isinstance(refusal, qs.ShapingRefusal)
    assert not isinstance(refusal, dict)


# --- size --------------------------------------------------------------------

def test_size_is_capped_but_a_missing_size_is_not_invented():
    """`search_all` owns `page_size` and `max_hits`. A size injected here
    would override a bound the client owns, so an absent size stays absent."""
    assert qs.shape_query({"query": {"match_all": {}}, "size": 99999})["size"] == qs.MAX_SEARCH_DOCS
    assert "size" not in qs.shape_query({"query": {"match_all": {}}})


def test_a_malformed_size_is_the_default_not_the_cap():
    """Reading "I could not parse this" as "give me the maximum" is the
    expensive direction of an absence-as-value."""
    assert qs.shape_query({"query": {"match_all": {}}, "size": "lots"})["size"] == (
        qs.DEFAULT_SEARCH_DOCS
    )


# --- the whole pipeline ------------------------------------------------------

def test_a_correct_query_passes_through_unchanged():
    """The acceptance test for the module as a whole. Every rule above is a
    rewrite, and a rewriter with no identity case can pass all of them while
    quietly altering queries that were already right.

    This is one of the aSIEMmetry hunts (`encoded-powershell`), reduced: it is
    the shape our own prevalence templates will take.
    """
    query = {
        "query": {
            "bool": {
                "filter": [
                    {"term": {"agent.name": "EXPDC001"}},
                    {"term": {"data.win.system.eventID": "1"}},
                    {"range": {"timestamp": {"gte": "2026-10-22T00:00:00Z",
                                             "lte": "2026-10-22T01:00:00Z"}}},
                ],
                "should": [{"match_phrase": {"data.win.eventdata.commandLine": "-enc"}}],
                "minimum_should_match": 1,
            }
        },
        "sort": [{"timestamp": "asc"}, {"_id": "asc"}],
        "size": 5,
    }
    import copy
    assert qs.shape_query(copy.deepcopy(query)) == query


def test_the_unknown_field_note_is_advisory_and_never_refuses():
    """It names what no inventory covers and returns a note. It must not be a
    refusal: there is no verified field inventory for this index, and a
    refusal built on a partial one removes a capability from everyone who
    reads it — how file hashes came to be declared out of scope while
    `data.win.eventdata.hashes` held 2,626,536 documents.
    """
    note = qs.unknown_field_note(
        {"term": {"data.win.eventdata.notAThing": "x"}},
        known=frozenset({"agent.name"}),
    )
    assert note is not None and "notAThing" in note
    assert "absence" in note

    assert qs.unknown_field_note(
        {"term": {"agent.name": "H1"}}, known=frozenset({"agent.name"})
    ) is None
