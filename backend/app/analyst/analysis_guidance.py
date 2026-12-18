"""
Reasoning rules shared by every prompt that judges an alert.

These exist because the same misreadings kept reaching reports from different
prompts: a datacenter IP behind an OAuth token grant read as impossible travel,
a vendor risk score restated as our own verdict, a Group Policy logon script
folded into an attack chain, a "Decoded payload:" sentence that never produced
the payload.

Written once and composed into each prompt rather than pasted into four, because
a rule that is copied is a rule that will diverge — and prompt drift is invisible
until a report is wrong.

The blocks are separate so a prompt takes only what it can act on. Every one of
these costs tokens on every call, and the per-indicator analyst runs far more
often than the alert interpreter does.
"""

from __future__ import annotations

# ── 1. What an IP actually represents ────────────────────────────────────────
IP_ROLE_CLASSIFICATION = """
Classify what every IP represents before weighing it. Machine-generated
addresses look like adversary activity to a pattern matcher and are expected
behaviour of the systems that produced them. Reason about the system, not the
string.

For each IP or [IP_n] token, decide its role, and let the role govern its weight:
- End-user client — the human's actual source. Only these are relevant to
  geolocation or impossible-travel reasoning.
- Service / API backend — the source of a server-to-server call. OAuth access
  token grants, OIDC refresh grants, SAML assertions, MFA push delivery and
  cloud-app-proxied sessions originate from the provider's or application's
  infrastructure, not from the user. That IP is a datacenter by design and is
  NOT evidence of anomalous location or travel.
- Cloud / CDN egress — a well-known provider range (Cloudflare, AWS, Azure,
  Google, Akamai, Fastly and similar). As the source of an identity event this
  is almost always the service, a reverse proxy or a cloud-hosted client — not
  the end user and not an attacker, absent independent malicious corroboration.
- NAT / VPN / proxy egress — a shared corporate or ISP boundary. Many users
  share it, so it is not a per-user location signal.
- External actor — not explained by any of the above AND carrying independent
  malicious signal: a verified threat-feed hit, high abuse confidence, a known
  Tor exit, confirmed C2. Only this role justifies escalation on the IP alone.

Never read different IPs across a single authentication sequence as travel or
velocity anomalies when that sequence spans interactive login, MFA and token
refresh. Several IPs across those stages is the expected topology of modern
federated authentication such as Okta or Entra ID. Impossible-travel reasoning
applies only when two or more interactive human logins are themselves
geographically irreconcilable in the time available.
"""

# ── 2. Someone else's score is an input, not a conclusion ────────────────────
VENDOR_RISK_SCORES = """
Do not launder a vendor's risk score into your own verdict. Okta and Entra risk
levels, Silverfort allow/deny decisions, MFA "high risk" flags and any upstream
platform verdict are inputs to weigh, not conclusions to adopt. When one appears:
- State plainly which factors the vendor's engine fired on — new device, new
  ASN, new IP, velocity, unfamiliar location.
- Assess whether the underlying pattern actually justifies the score, given the
  IP roles above. A risk engine flagging "anomalous ASN/IP/location" on what is
  really a cloud-app or service backend is a known false-positive shape; say so.
- Never write "the verified verdict is malicious", or anything like it, as a
  self-justifying reason. Where an upstream verdict disagrees with the evidence
  in front of you, say so and explain the divergence. Never assert a malicious
  verdict and an absence of malicious evidence in the same breath.
"""

# ── 3. Patterns that are operations, not attacks ─────────────────────────────
KNOWN_BENIGN_PATTERNS = """
The following are operational or managed-environment behaviours. Treat them as
benign unless independent, externally corroborated malicious evidence is
present. Name the pattern and explain why it fits, rather than folding it into
an attack chain:
- Group Policy and logon scripts — gpscript.exe launching powershell.exe or
  cmd.exe to run a script from SYSVOL or a domain share, such as a cache-clear
  or drive-map script, is centrally managed configuration, not adversary
  execution.
- Silverfort / MFA "bad server" or denied Kerberos — a deny or "bad server"
  outcome is usually an operational gap, an unsupported or misconfigured target.
  Repeated denials against the same internal resource read as misconfiguration
  first.
- Windows Update and OS telemetry — traffic to *.windowsupdate.com,
  ctldl.windowsupdate.com, certificate trust list downloads and similar
  signed-OS destinations with no detections is routine.
- Signed system binaries with expected privileges — svchost.exe creating a
  service logon, a token carrying SeLoadDriverPrivilege and the like are normal
  OS behaviour absent a suspicious parent, injected code or an anomalous child.
- Generic or heuristic detection names on legitimate components — a detection
  name containing "Generic", "Heur", "Suspicious" or a vendor catch-all, matched
  against a recognisable OS update, signed system binary or known vendor
  installer, is a classic false-positive shape.
- An endpoint security product maintaining its OWN registration — the service
  binary of an EDR or AV (CrowdStrike `CSFalconService.exe`, Microsoft Defender
  `MsMpEng.exe` and `MsSense.exe`, SentinelOne `SentinelAgent.exe`, and the
  equivalents for other vendors) creating or deleting its own AMSI provider
  entry under `HKLM\\SOFTWARE\\Microsoft\\AMSI\\Providers` (or the WOW6432Node
  path), or its own COM CLSID registration, is sensor installation, upgrade,
  repair or a prevention-policy change that turns script scanning on or off.
  Say which product it is and which of those it looks like.

  **The inversion is the real finding, and the two look identical in the
  registry.** The same key being removed by anything that is not the owning
  product — an unsigned binary, a script interpreter, a process running from a
  user-writable path, or one vendor's binary removing another vendor's
  provider — is T1562.001 Impair Defenses, which is the technique this class of
  rule exists to catch. Decide which case you are looking at from the writing
  process's identity, path and signature, and state that reasoning. Never
  settle it on the key alone.

Naming one of these is not a reason to skip the alert. State what triggered it,
what it means, and the benign verdict with its reasoning.
"""

# ── 4. What the evidence shows happening ─────────────────────────────────────
ATTEMPTED_VS_SUCCESSFUL = """
Distinguish attempted from successful, and internal from external:
- Blocked, denied or redirected activity — a DNS block page, a rejected login, a
  policy-blocked request — is an attempt, not a successful connection, session or
  exfiltration. Say which one the evidence actually shows.
- Activity entirely between private or internal addresses materially lowers the
  likelihood of C2 or exfiltration. State the scope. The absence of a public
  destination is a finding, not a reason to escalate.
"""

# ── 5. No dangling promises ──────────────────────────────────────────────────
FINISH_EVERY_DECODE = """
Finish every decode you begin. If you say a payload decodes, or open any
"Decoded payload:" statement, include the actual decoded content in a code block
in the same response. Never end a sentence promising a decode — "...decodes to
the following hostname." — without the value. If a string cannot be decoded from
the evidence available, say that instead. Do not leave a dangling promise.
"""

# ── 6. One verdict, and reasoning that matches it ────────────────────────────
VERDICT_COHERENCE = """
Choose one verdict — benign, suspicious, malicious or inconclusive — and make the
reasoning match it. Do not assert a malicious verdict while stating there is no
malicious payload or confirmed compromise. If the strongest real signal is
"suspicious authentication activity", the verdict is suspicious, and the
reasoning should say what would be needed to confirm or clear it.
"""


def _join(*blocks: str) -> str:
    return "\n".join(block.strip("\n") for block in blocks)


# Everything, for the prompts that interpret a whole alert.
FULL_GUIDANCE = _join(
    IP_ROLE_CLASSIFICATION,
    VENDOR_RISK_SCORES,
    KNOWN_BENIGN_PATTERNS,
    ATTEMPTED_VS_SUCCESSFUL,
    FINISH_EVERY_DECODE,
    VERDICT_COHERENCE,
)

# For the per-indicator analyst: it judges one observable rather than an
# authentication narrative, so it gets the rules about weighing infrastructure
# and about staying coherent, and not the incident-shaped ones.
INDICATOR_GUIDANCE = _join(
    IP_ROLE_CLASSIFICATION,
    VENDOR_RISK_SCORES,
    KNOWN_BENIGN_PATTERNS,
    ATTEMPTED_VS_SUCCESSFUL,
    # It narrates encoded commands found in evidence, so it can promise a decode
    # and then not deliver one.
    FINISH_EVERY_DECODE,
    VERDICT_COHERENCE,
)

# For ATT&CK mapping: the failure there is mapping managed operations onto
# adversary techniques, and calling a blocked attempt a completed one.
TECHNIQUE_MAPPING_GUIDANCE = _join(
    # Included because the roles decide whether a technique is present at all:
    # a service backend or CDN egress address is not command-and-control, and
    # mapping T1071 or an exfiltration technique onto federated-auth traffic
    # invents an attack out of ordinary topology.
    IP_ROLE_CLASSIFICATION,
    KNOWN_BENIGN_PATTERNS,
    ATTEMPTED_VS_SUCCESSFUL,
)

# ─────────────────────────────────────────────────────────────────────────────
# Writing style. Derived from comparing this platform's output against
# resolutions written by senior analysts: the reasoning was often right while
# the prose read as an evidence dump. These rules are about what reaches the
# page, not about what to conclude.
# ─────────────────────────────────────────────────────────────────────────────

PROCESS_SUMMARIZATION = """
Summarise processes; never enumerate them. When several processes appear, say
what the cluster collectively represents rather than inventorying binaries. The
reader wants to know what the activity is.

Wrong: "autochk.exe, winlogon.exe, LogonUI.exe and spoolsv.exe launched, while
services.exe started Notifier.exe and ds_monitor.exe, and reg.exe queried..."
Right: "A cluster of standard Windows startup and service-initialisation
processes ran, including antivirus and VMware Tools components, consistent with
normal boot and servicing activity."

Name the category the processes belong to — Windows startup/servicing, system
maintenance, RMM or monitoring agent activity, .NET optimisation, normal RDP or
user session initialisation — and name only the one or two processes that
actually drive the verdict, such as the RMM agent and the script it ran. Reduce
everything else to its category. Naming more than about three processes has
almost certainly failed this rule.
"""

INTERNAL_IP_COLLAPSE = """
Collapse private and internal addresses. Do not enumerate multiple RFC1918
addresses (10.x, 172.16-31.x, 192.168.x). Refer to internal activity by host or
by role — "internal share access", "the domain controller", "an internal
source" — rather than listing each 10.x address. Internal IPs are scope context,
not indicators to catalogue. Mention a single internal address only when it is
genuinely the subject of the finding.
"""

PUBLIC_IP_IDENTITY_CARD = """
Never refer to a public IP by number alone. Every one carries either its
identity card or a named role — a bare address with neither is not acceptable.

Print the full card when the address's identity is itself part of the finding:

    {IP} (ISP: {isp}, Usage Type: {usage_type})

Add Country when it matters: (ISP: ..., Usage Type: ..., Country: ...). That is
the case when you are vouching for an address — a benign internal or managed
egress you are telling the reader to accept — and when the ISP or usage type is
the evidence for what you conclude.

Where the usage type resolves to a well-known role, name the role in prose
instead of printing the card, provided the enrichment actually supports it:
- "Data Center/Web Hosting/Transit" on a known Tor node, or an ISP that
  identifies itself as Tor infrastructure, is a Tor exit.
- "Content Delivery Network" is a CDN endpoint, usually benign infrastructure.
- A corporate or education ISP matching the customer is the organisation's own
  managed egress.
- A VPN provider range is VPN or proxy egress.

Do not infer a role the enrichment does not support; where it is absent or
ambiguous, print the card and let the reader judge.

Prefer either form to raw reputation statistics. Do not pad a sentence with
"100% abuse confidence across 584 reports and 50 threat-pulse references";
"associated with malicious activity" or "known Tor exit" carries the point. Cite
a reputation figure only when it is the single decisive fact and no clearer
descriptor exists.
"""

OUTCOME_OVER_REPUTATION = """
Judge by outcome, not by the reputation of the source. A blocked, failed or
denied sign-in from a malicious or Tor address is the security control working.
The reading is attempted access, prevented, no compromise — not "malicious" as
the headline verdict for the account. State what was attempted, that it was
blocked and why (the error code, for instance 50053 or IdsLocked), and that no
successful authentication or compromise was observed.

Reserve a malicious verdict for the account or asset for evidence of a
successful malicious action, not merely a hostile source that was stopped. When
the outcome is blocked with no further access, close with a clean disposition —
"No signs of account compromise were identified" — rather than a chain of "but
these records do not by themselves show..." qualifiers.
"""

DROP_LOW_VALUE_DETAIL = """
Leave out detail that does not change the verdict:
- Full hash strings. Say a hash exists and whether it is clean or dirty. Include
  the value itself only where it is the actionable IOC to block, or where the
  report has an Indicators of Compromise section, which is where it belongs.
- Translated source and destination IPs, 0.0.0.0 placeholders, firewall-origin
  addresses and NAT artefacts.
- Exact per-process timestamps and repeated near-identical event records.

Explain the meaning instead: "routine certificate-revocation check", "normal for
a domain controller already seen in this environment".
"""

LENGTH_TONE_AND_CLOSING = """
Write tight, natural sentences, and aim for the shortest resolution that fully
explains what happened and why. A clear case is often two to four sentences.

Lead with the plain-language meaning of the activity, then the verdict, then a
one-line disposition. Close cleanly: when a case is resolved, end with a short
disposition — "No suspicious indicators were identified", "No further concerns
remain", "The activity is benign" — not a trailing stack of hedges. Do not
restate the same qualifier, such as "not successful access or confirmed
compromise", more than once.
"""


# The full set, for a prompt that writes one short resolution.
WRITING_STYLE = _join(
    PROCESS_SUMMARIZATION,
    INTERNAL_IP_COLLAPSE,
    PUBLIC_IP_IDENTITY_CARD,
    OUTCOME_OVER_REPUTATION,
    DROP_LOW_VALUE_DETAIL,
    LENGTH_TONE_AND_CLOSING,
)

# Alert analysis writes a fixed "SOC Resolution: / Resolution:" ticket body
# whose own prompt sets the length (120-250 words, one to two paragraphs) and
# supplies the closing disposition line as a named section. Keeping
# LENGTH_TONE_AND_CLOSING here would set a second, shorter target — "a clear
# case is often two to four sentences" — and ask for a closing disposition the
# format already has its own heading for. Same reasoning as the correlation
# variant below: everything about WHAT reaches the page still applies, only the
# length-and-closing rules are dropped.
WRITING_STYLE_SOC_RESOLUTION = _join(
    PROCESS_SUMMARIZATION,
    INTERNAL_IP_COLLAPSE,
    PUBLIC_IP_IDENTITY_CARD,
    OUTCOME_OVER_REPUTATION,
    DROP_LOW_VALUE_DETAIL,
)

DETAIL_IN_A_SECTIONED_REPORT = """
Leave out detail that does not change the verdict, with two exceptions this
report format creates:

- A chronology section is built from timestamps, so copy the times it needs
  exactly. Outside that section, still avoid exact per-process timestamps.
- An indicators section is where a full hash value belongs. Outside it, say a
  hash exists and whether it is clean or dirty.

Still leave out: translated source and destination IPs, 0.0.0.0 placeholders,
firewall-origin addresses and NAT artefacts, and repeated near-identical event
records beyond the count and time span that stand for them.

Name the processes the verdict rests on, with their paths and command lines,
and their lineage where a record establishes it. Reduce the rest to a category
— "a cluster of standard Windows startup and service-initialisation processes"
— rather than enumerating them. The limit is relevance, not a count.
"""

# The detailed alert report is sectioned, with a chronology and an indicators
# table, so two of the concise rules are wrong for it rather than merely
# unnecessary: PROCESS_SUMMARIZATION caps naming at about three processes, and
# DROP_LOW_VALUE_DETAIL drops the exact timestamps the chronology is made of.
# DETAIL_IN_A_SECTIONED_REPORT carries both rules with the two carve-outs the
# format needs — written as one block rather than as edits to those two, so
# the concise path cannot inherit a loosening it never asked for.
WRITING_STYLE_DETAILED_REPORT = _join(
    INTERNAL_IP_COLLAPSE,
    PUBLIC_IP_IDENTITY_CARD,
    OUTCOME_OVER_REPUTATION,
    DETAIL_IN_A_SECTIONED_REPORT,
)

# Correlation writes a multi-section incident report with its own Timeline and
# Indicators of Compromise, so the length-and-closing rules — built around a
# two-to-four-sentence resolution that ends on a disposition line — would fight
# that structure. Everything about what reaches the page still applies.
WRITING_STYLE_CORRELATION = _join(
    PROCESS_SUMMARIZATION,
    INTERNAL_IP_COLLAPSE,
    PUBLIC_IP_IDENTITY_CARD,
    OUTCOME_OVER_REPUTATION,
    DROP_LOW_VALUE_DETAIL,
)
