"""Putting back the separators the model drops out of Windows paths.

GPT-6-sol writes `HKLMSOFTWAREWOW6432NodeMicrosoftAMSIProviders\\{GUID}` for a
key the alert spelled `HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\AMSI\\Providers\\{GUID}`,
and `C:\\Program FilesCrowdStrike\\CSFalconService.exe` for the service binary.
A path without its separators cannot be pasted into a console or searched for;
it names nothing. The same alert put through Mistral came back intact, which is
how this was noticed.

**Asked first, and it did not work.** The detailed prompt now carries an
explicit rule — copy paths character for character, six backslashes, here is
the right shape and here is the wrong one. The very next live run produced one
mangled key and four mangled paths and nothing intact. So this stopped being a
prompting problem: the true value is sitting in the alert body, the repair is
decidable, and a model is the wrong tool for a transformation that has exactly
one correct answer.

**It cannot invent a value.** A replacement happens only when some run of
characters in the report is equal, after removing every backslash from both
sides, to a path the alert body itself contains. That is a comparison between
two strings we already hold, so the worst case is that a mangled path stays
mangled — never that a plausible-looking path is manufactured. Repairs are
counted and recorded beside the report, because a silent corrector is
indistinguishable from a model that got it right.

Deliberately not a sanitiser and not on the outbound path: this runs on the
report coming back, after the token boundary has restored real values, which
is the only point at which the true paths and the model's prose are both in
hand.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: A path-shaped run in the **alert body**, where values arrive as
#: `key: value` and run to the end of the line. Spaces are admitted inside a
#: segment on purpose: `C:\Program Files\...` is the single most common place
#: a separator goes missing, and the first version of this pattern excluded
#: whitespace, matched only `C:\Program`, fell under the length floor and
#: found nothing at all. The same version excluded `}` and clipped the closing
#: brace off every CLSID.
_TRUE_PATH = re.compile(
    r"(?:HK(?:LM|CU|EY_LOCAL_MACHINE|EY_CURRENT_USER|EY_CLASSES_ROOT|EY_USERS)"
    r"|[A-Za-z]:)"
    r"(?:\\{1,2}[^\\\n\"'`|,;]{1,90})+",
)

#: Below this a "path" is a bare root, and matching on it would let `C:`
#: collide with anything. The real values here are 89 and 55 characters.
_MIN_LEN = 12


@dataclass(frozen=True)
class Repaired:
    text: str
    #: (as the model wrote it, as the alert spells it) — recorded so a reader
    #: can see what was changed rather than trust that nothing was.
    repairs: tuple[tuple[str, str], ...] = ()

    @property
    def count(self) -> int:
        return len(self.repairs)


def true_paths(alert_body: str) -> list[str]:
    """The path-shaped values the alert body itself contains.

    Doubled separators are collapsed, because the same alert carries both
    (`TargetObject:` single, `data.win.eventdata.targetObject:` doubled) and a
    report should quote the readable one. Longest first, so a path that is a
    prefix of another cannot claim the longer one's text.
    """
    found: set[str] = set()
    for match in _TRUE_PATH.finditer(alert_body or ""):
        value = re.sub(r"\\{2,}", "\\\\", match.group(0)).rstrip(" .,;:")
        if len(value) >= _MIN_LEN and "\\" in value:
            found.add(value)
    return sorted(found, key=len, reverse=True)


def _written_form(value: str) -> re.Pattern[str]:
    """`a\\b\\c` -> a pattern matching `a\\b\\c`, `abc`, `ab\\c`, `a\\bc`.

    Built from the true value rather than from a guess at what a path looks
    like, which is what makes this safe: every separator becomes optional and
    every other character stays literal, so the pattern matches that value
    however many separators were dropped and matches nothing else. The first
    attempt went the other way — a general "path-shaped" pattern over the
    report — and it either stopped at a space or ran on into the prose after
    the path, because where the value ends is exactly what the mangling
    destroys.
    """
    parts = [re.escape(part) for part in value.split("\\") if part != ""]
    return re.compile(r"\\?".join(parts), re.IGNORECASE)


def repair(markdown: str, *, alert_body: str) -> Repaired:
    """Restore separators in any path the alert body can vouch for.

    Never invents: a replacement happens only where the report contains a run
    of characters that is this exact value with some separators missing.
    """
    text = str(markdown or "")
    if not text:
        return Repaired(text)

    repairs: list[tuple[str, str]] = []
    for truth in true_paths(alert_body):
        def _fix(match: re.Match[str], truth: str = truth) -> str:
            written = match.group(0)
            if written == truth:
                return written
            repairs.append((written, truth))
            return truth

        text = _written_form(truth).sub(_fix, text)
    return Repaired(text, tuple(repairs))
