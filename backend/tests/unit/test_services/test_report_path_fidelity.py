r"""Putting separators back into paths the model ran together.

The failing case, verbatim from a live run of 2026-12-18: the alert body said
`TargetObject: HKLM\SOFTWARE\WOW6432Node\Microsoft\AMSI\Providers\{GUID}` and
`Image: C:\Program Files\CrowdStrike\CSFalconService.exe`, and GPT-6-sol wrote
`HKLMSOFTWAREWOW6432NodeMicrosoftAMSIProviders\{GUID}` and
`C:\Program FilesCrowdStrike\CSFalconService.exe`.

The safety property is the one worth testing hardest: this may only ever
restore a value the alert body already contains. A corrector that can invent a
plausible path is worse than the mangling, because the mangling is visible.
"""

import pytest

from app.services.report_path_fidelity import repair, true_paths

KEY = r"HKLM\SOFTWARE\WOW6432Node\Microsoft\AMSI\Providers\{0109FB5F-BE4B-4B37-B5B4-3C360A0EE40B}"
EXE = r"C:\Program Files\CrowdStrike\CSFalconService.exe"
BODY = f"Alert: tampering\nTargetObject: {KEY}\nImage: {EXE}\nUser: NT AUTHORITY\\SYSTEM\n"


# ── reading the truth out of the alert ──────────────────────────────────────

def test_a_path_with_a_space_in_it_is_found():
    """`Program Files` is where the separator goes missing most often.

    The first version of this pattern excluded whitespace from a segment, so
    it matched `C:\\Program`, fell under the length floor, and found nothing —
    the extractor silently had no opinion about the one path that mattered.
    """
    assert EXE in true_paths(BODY)


def test_a_clsid_keeps_its_closing_brace():
    """The first version excluded `}` and clipped every GUID.

    A key that stops one character short still looks right in a report and
    matches nothing in a console.
    """
    found = [p for p in true_paths(BODY) if p.startswith("HKLM")]
    assert found == [KEY]
    assert found[0].endswith("}")


def test_doubled_separators_are_collapsed_to_the_readable_form():
    """The same alert carries both spellings — `TargetObject:` single and
    `data.win.eventdata.targetObject:` doubled. A report should quote the one
    a person can read."""
    doubled = BODY + r"data.win.eventdata.targetObject: HKLM\\SOFTWARE\\WOW6432Node\\x" + "\n"
    assert all("\\\\" not in path for path in true_paths(doubled))


def test_a_bare_drive_letter_is_not_a_path():
    """Otherwise `C:` matches almost anything and the repair runs wild."""
    assert true_paths("the disk is C: and that is all") == []


# ── the repair ──────────────────────────────────────────────────────────────

def test_a_fully_run_together_registry_key_is_restored():
    report = r"The key `HKLMSOFTWAREWOW6432NodeMicrosoftAMSIProviders\{0109FB5F-BE4B-4B37-B5B4-3C360A0EE40B}` was deleted."
    out = repair(report, alert_body=BODY)
    assert KEY in out.text
    assert "HKLMSOFTWARE" not in out.text
    assert out.count == 1


def test_a_partially_run_together_path_is_restored():
    """One separator missing, the rest intact — the real shape of the defect.

    `C:\\Program FilesCrowdStrike\\CSFalconService.exe` kept two backslashes
    and lost one, so a repair that only recognised the fully-stripped form
    would have walked past it.
    """
    report = r"written by `C:\Program FilesCrowdStrike\CSFalconService.exe` at 14:02"
    out = repair(report, alert_body=BODY)
    assert EXE in out.text
    assert out.count == 1
    assert out.repairs[0][1] == EXE


def test_every_occurrence_is_repaired_not_just_the_first():
    """The live report named the binary four times and the key once."""
    report = "\n".join([r"a C:\Program FilesCrowdStrike\CSFalconService.exe"] * 4)
    out = repair(report, alert_body=BODY)
    assert out.count == 4
    assert out.text.count(EXE) == 4


def test_a_path_the_model_got_right_is_left_alone_and_not_counted():
    """**The control.** If correct text were counted as a repair the number
    would be meaningless, and the number is the only way anyone sees this
    working."""
    report = f"The key `{KEY}` was deleted by `{EXE}`."
    out = repair(report, alert_body=BODY)
    assert out.text == report
    assert out.count == 0


def test_repairing_twice_changes_nothing():
    report = r"`HKLMSOFTWAREWOW6432NodeMicrosoftAMSIProviders\{0109FB5F-BE4B-4B37-B5B4-3C360A0EE40B}`"
    once = repair(report, alert_body=BODY)
    twice = repair(once.text, alert_body=BODY)
    assert twice.text == once.text
    assert twice.count == 0


# ── it must not invent ──────────────────────────────────────────────────────

def test_a_path_the_alert_never_mentioned_is_left_exactly_as_written():
    """**The dangerous direction.**

    A model that hallucinates `HKLMSYSTEMCurrentControlSetServicesEvil` must
    get it back unchanged, not turned into a well-formed registry key that
    looks like evidence. Nothing vouches for it, so nothing touches it.
    """
    report = r"also `HKLMSYSTEMCurrentControlSetServicesEvil` and `D:\TempThing\x.exe`"
    out = repair(report, alert_body=BODY)
    assert out.text == report
    assert out.count == 0


def test_an_empty_alert_body_repairs_nothing():
    report = r"`HKLMSOFTWAREWOW6432NodeMicrosoftAMSIProviders\{0109FB5F-BE4B-4B37-B5B4-3C360A0EE40B}`"
    assert repair(report, alert_body="").text == report
    assert repair(report, alert_body="").count == 0


def test_a_near_miss_is_not_corrected_towards_the_known_value():
    """One character different is a different path, not a damaged one.

    The comparison is equality after removing separators, never similarity —
    so a GUID that differs in a single digit stays as the model wrote it.
    """
    wrong = r"HKLMSOFTWAREWOW6432NodeMicrosoftAMSIProviders\{0109FB5F-BE4B-4B37-B5B4-3C360A0EE4FF}"
    out = repair(f"see `{wrong}`", alert_body=BODY)
    assert wrong in out.text
    assert out.count == 0


def test_the_repairs_record_both_spellings():
    """Stored so a reader can check the correction rather than trust it."""
    report = r"`C:\Program FilesCrowdStrike\CSFalconService.exe`"
    out = repair(report, alert_body=BODY)
    was, now = out.repairs[0]
    assert was == r"C:\Program FilesCrowdStrike\CSFalconService.exe"
    assert now == EXE


@pytest.mark.parametrize("text", ["", None])
def test_empty_input_is_handled(text):
    assert repair(text, alert_body=BODY).text == ""
