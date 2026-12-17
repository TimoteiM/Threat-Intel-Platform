"""
Accepting a SIEM alert document as the request body.

The sample mirrors what Wazuh/OpenSearch posts: flattened dotted keys, the raw
Sysmon text in `data.win.system.message`, and a `_source` field that repeats the
entire document.
"""

import json
import os

import pytest

os.environ.setdefault("OPENAI_API_KEY", "test-key")

from app.services import alert_payload_service as svc

MESSAGE = (
    '"Process Create:\r\nRuleName: -\r\nUtcTime: 2026-08-04 14:28:29.045\r\n'
    "ProcessId: 22636\r\nImage: C:\\Program Files\\Git\\usr\\bin\\bash.exe\r\n"
    "CommandLine: bash.exe -c \"powershell -NoProfile -Command whoami\"\r\n"
    "User: INT\\tradoi\r\nIntegrityLevel: Medium\r\n"
    "Hashes: SHA256=ACF4ECB52E601F7B4A37DB51B07650B5D0315EAFD010590E98079FA026DA4B7B\r\n"
    'ParentImage: C:\\Program Files\\Git\\usr\\bin\\bash.exe"'
)

WAZUH_ALERT = {
    "_id": "fWMtzZ8BGK5kUh3TKZB2",
    "_index": "wazuh-alerts-4.x-2026.08.04",
    "title": "EXP-D0MY264 - Possible Remote Lateral Movement Activity",
    "severity": "2",
    "agent.name": "EXP-D0MY264",
    "agent.ip": "192.168.50.129",
    "data.win.system.computer": "EXP-D0MY264.int.expertware.net",
    "data.win.system.eventID": "1",
    "data.win.system.message": MESSAGE,
    "data.win.eventdata.image": "C:\\\\Program Files\\\\Git\\\\usr\\\\bin\\\\bash.exe",
    "manager.name": "Siembiot",
    "rule.description": "Remote execution command — possible lateral movement",
    "rule.id": "110145",
    "rule.level": "10",
    "rule.mitre.id": "{0=T1021.006}",
    "rule.mitre.tactic": "{0=Lateral Movement}",
    "timestamp": "2026-08-04T14:28:30.004+0000",
    "_source": "{the whole document repeated}",
}


def test_a_wazuh_document_is_recognised_as_someone_elses_alert():
    assert svc.looks_like_siem_alert(WAZUH_ALERT) is True
    # Our own request shape must be left alone.
    assert svc.looks_like_siem_alert({"alert_body": "text", "title": "x"}) is False
    assert svc.looks_like_siem_alert("plain text") is False


def test_the_alert_document_becomes_a_readable_body():
    result = svc.normalize_alert_payload(WAZUH_ALERT)
    body = result["alert_body"]

    assert result["title"] == "EXP-D0MY264 - Possible Remote Lateral Movement Activity"
    assert result["external_ref"] == "fWMtzZ8BGK5kUh3TKZB2"
    # Header: what fired, where, when.
    assert "Rule: 110145" in body
    assert "MITRE: {0=T1021.006} | {0=Lateral Movement}" in body
    assert "Agent IP: 192.168.50.129" in body
    assert "Computer: EXP-D0MY264.int.expertware.net" in body
    # The Sysmon message is passed through with real line breaks so the event
    # parser sees an event, not two literal characters.
    assert "\nProcess Create:" in body
    assert "\\r\\n" not in body
    assert "ProcessId: 22636" in body


def test_the_source_duplicate_is_left_out():
    """`_source` repeats the whole document — including it doubles everything."""
    body = svc.normalize_alert_payload(WAZUH_ALERT)["alert_body"]
    assert "the whole document repeated" not in body
    assert "_index" not in body


def test_nested_documents_flatten_the_same_way():
    nested = {
        "title": "Nested shipper",
        "rule": {"id": "110145", "description": "Remote execution command"},
        "agent": {"name": "EXP-D0MY264", "ip": "192.168.50.129"},
        "data": {"win": {"system": {"message": MESSAGE, "computer": "host.expertware.net"}}},
    }
    body = svc.normalize_alert_payload(nested)["alert_body"]

    assert "Rule: 110145" in body
    assert "Agent IP: 192.168.50.129" in body
    assert "Computer: host.expertware.net" in body
    assert "Process Create:" in body


def test_a_document_without_any_message_still_yields_its_fields():
    body = svc.normalize_alert_payload(
        {"title": "Odd alert", "some.field": "value", "src_ip": "8.8.8.8"}
    )["alert_body"]
    assert "Alert: Odd alert" in body
    assert "src_ip: 8.8.8.8" in body


def test_a_plain_string_is_already_an_alert_body():
    result = svc.normalize_alert_payload("User clicked https://evil.com")
    assert result["alert_body"] == "User clicked https://evil.com"
    assert result["title"] is None


# ─── A backslash-n on a Windows path is a separator, not a line break ───
#
# The unescaping was unconditional, and these are the names it severed. Read
# off the stored corpus on 2026-12-17: 4,546 of 29,374 bodies carry a severed
# path, led by 3,950 readings of `ntdll.dll` as `tdll.dll`.
SEVERED_NAMES = (
    ("C:\\Program Files (x86)\\Nmap\\nmap.exe", "nmap.exe"),
    ("C:\\Windows\\System32\\ntdll.dll", "ntdll.dll"),
    ("C:\\Windows\\System32\\net.exe", "net.exe"),
    ("C:\\Windows\\System32\\netsh.exe", "netsh.exe"),
    ("C:\\Windows\\System32\\ntdsutil.exe", "ntdsutil.exe"),
    ("C:\\Windows\\System32\\notepad.exe", "notepad.exe"),
)


@pytest.mark.parametrize("path,leaf", SEVERED_NAMES)
def test_a_path_whose_leaf_starts_with_n_survives_the_message_cleaner(path, leaf):
    """The dangerous direction: the whole path must still be one line.

    `\\nmap.exe` is a separator and a filename. Replacing it with a newline ate
    the backslash and left `map.exe` — a file that does not exist, on a line
    with no key in front of it.
    """
    message = f"Process Create:\r\nImage: {path}\r\nUser: INT\\tradoi"
    cleaned = svc._clean_message(message)

    assert f"Image: {path}" in cleaned
    assert path in cleaned
    # The leaf must not be orphaned onto a line of its own.
    assert leaf[1:] not in cleaned.split("\n")
    # The real breaks are still breaks.
    assert cleaned.startswith("Process Create:\n")
    assert "\r" not in cleaned


def test_a_message_with_no_real_break_still_has_its_escapes_unwrapped():
    """The complement: the replacement must still fire where it is the only
    thing that can make the text readable.

    A single-line message whose breaks are the two characters `\\` and `n` has
    no other reading — there is no break for a path separator to sit beside.
    Without this the cleaner would be a no-op and the Sysmon parser would see
    one 400-character line.
    """
    message = "Process Create:\\r\\nImage: C:\\Windows\\cmd.exe\\r\\nUser: INT\\tradoi"
    cleaned = svc._clean_message(message)

    assert cleaned.split("\n")[0] == "Process Create:"
    assert "User: INT\\tradoi" in cleaned
    assert "\\r\\n" not in cleaned


def test_the_pasted_sysmon_alert_keeps_the_tool_it_names():
    """The document this was found on: a Sysmon process-creation alert for an
    Nmap run, posted as the sender's own Wazuh document.

    `nmap.exe` is the whole point of the alert. Asserted end to end through
    `normalize_alert_payload`, not through the cleaner alone, because the body
    the pipeline stores is what an analyst and the model read.
    """
    document = {
        **WAZUH_ALERT,
        "data.win.system.message": (
            "Process Create:\r\n"
            "Image: C:\\Program Files (x86)\\Nmap\\nmap.exe\r\n"
            "CommandLine: \"C:\\Program Files (x86)\\Nmap\\nmap.exe\" -sT -Pn -p 3389\r\n"
            "ParentImage: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.EXE\r\n"
            "User: INT\\tradoi"
        ),
    }
    body = svc.normalize_alert_payload(document)["alert_body"]

    assert "C:\\Program Files (x86)\\Nmap\\nmap.exe" in body
    assert "map.exe" not in body.split("\n")
    # Both places the path appears — the image and the command line.
    assert body.count("Nmap\\nmap.exe") == 2


# ─── A document pasted into the alert-body box ───
#
# The UI has one input, and it sends whatever is in it as an `alert_body`
# string in our own schema — so the document path never ran for a paste. On
# the Winlogon alert of 2026-12-17 that cost the run its log context: the
# selectors read `ASIEM-VICTIM.APPSEC.COM,` and `APPSEC\user1}`, both with
# punctuation from the `_source` blob, and OpenSearch matched nothing.


def test_a_pasted_document_is_recognised_and_normalised():
    body = json.dumps(WAZUH_ALERT)
    rescued = svc.document_in_text(body)

    assert rescued is not None
    assert "Rule: 110145" in rescued["alert_body"]
    assert rescued["title"] == "EXP-D0MY264 - Possible Remote Lateral Movement Activity"
    assert rescued["external_ref"] == "fWMtzZ8BGK5kUh3TKZB2"
    assert rescued["detection_rule_id"] == "110145"


def test_the_source_blob_no_longer_reaches_the_extractor():
    """The specific defect: `_source` is the whole document repeated as a
    Java `toString`, and `_KV` terminates on neither `, ` nor `}`.

    Normalising drops it, which is why the selectors come out clean.
    """
    from app.services.alert_field_service import entity_of, extract_alert_fields

    document = {
        **WAZUH_ALERT,
        "_source": (
            "{input={type=log}, agent={ip=192.168.21.19, "
            "name=ASIEM-VICTIM, id=1793}, data={win={eventdata={"
            "user=APPSEC\\user1}}}, "
            "computer=ASIEM-VICTIM.APPSEC.COM, provider=Microsoft-Windows-Sysmon}"
        ),
        "data.win.system.computer": "ASIEM-VICTIM.APPSEC.COM",
        "agent.name": "ASIEM-VICTIM",
        "agent.id": "1793",
    }
    raw = json.dumps(document)

    # The dangerous direction: as pasted text, the punctuation comes through.
    before = extract_alert_fields(raw)
    host_before, user_before = entity_of(before)
    assert host_before is not None and host_before.endswith(","), (
        "if this no longer ends in a comma the defect has moved and the test "
        "below is no longer measuring the fix"
    )

    # And rescued, it does not.
    rescued = svc.document_in_text(raw)
    after = extract_alert_fields(rescued["alert_body"])
    host_after, user_after = entity_of(after)

    assert host_after == "ASIEM-VICTIM"
    assert not host_after.endswith(",")
    assert user_after is None or not user_after.endswith("}")
    assert "_source" not in rescued["alert_body"]


def test_a_plain_text_alert_is_left_completely_alone():
    """The control, and the common case: almost every body is plain text and
    must not be touched, parsed, or reshaped."""
    assert svc.document_in_text("[ALERT] Suspicious outbound connection\nhost: WKS-1") is None
    assert svc.document_in_text("") is None
    assert svc.document_in_text(None) is None


def test_text_that_merely_looks_like_json_is_not_rescued():
    """Brace-wrapped text that is not a document stays as it is, rather than
    being discarded by a failed parse."""
    assert svc.document_in_text("{not json at all") is None
    assert svc.document_in_text("{}") is None
    # Valid JSON, but our own request shape — not somebody's alert.
    assert svc.document_in_text(json.dumps({"alert_body": "text"})) is None
    # Valid JSON, but a list.
    assert svc.document_in_text(json.dumps([1, 2, 3])) is None


def test_a_document_with_no_readable_alert_is_left_as_pasted():
    """Returning an empty body here would discard the analyst's paste, which
    is worse than storing text nobody normalised."""
    assert svc.document_in_text(json.dumps({"unrelated": {"nested": None}})) is None


def test_an_oversized_paste_is_not_walked():
    big = "{" + '"k":"' + ("x" * (svc.MAX_PASTED_DOCUMENT_CHARS + 10)) + '"}'
    assert svc.document_in_text(big) is None
