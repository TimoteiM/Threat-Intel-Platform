"use client";

/**
 * The alert report, as the document that will be exported.
 *
 * Renders `alert_report_document_service`'s section model — the same model
 * `alert_report.html` renders to PDF — so the preview an analyst reviews and
 * the file they send are the same document. The previous preview was a JSON
 * inspector ("Document 1 · report_type: endpoint_event", raw-JSON toggles),
 * which is the right view for an integrator and the wrong one for anybody
 * deciding whether to send this to a board.
 *
 * Nothing here computes anything. Every count, verdict and caveat is read from
 * the payload; a figure derived in the browser is a second implementation of
 * the pipeline's arithmetic and it is the one that drifts.
 */

import React from "react";

import type {
  AlertReportRendered,
  ReportAbsent,
  ReportIndicator,
  ReportKeyValue,
  ReportRound,
  ReportSection,
  ReportTechnique,
} from "@/lib/types";

const SCORE_COLORS: Record<string, string> = {
  supported: "#3fa66a",
  refuted: "#d9534f",
  weakened: "#d08b26",
  untested: "var(--text-dim)",
  answered: "#3fa66a",
  unanswerable: "var(--text-dim)",
};

const VERDICT_COLORS: Record<string, string> = {
  MALICIOUS: "#d9534f",
  SUSPICIOUS: "#d08b26",
  BENIGN: "#3fa66a",
  INCONCLUSIVE: "var(--text-dim)",
};

function isAbsent(body: ReportSection["body"]): body is ReportAbsent {
  return !!body && typeof body === "object" && !Array.isArray(body) && (body as ReportAbsent).absent === true;
}

function Pill({ value }: { value?: string | null }) {
  const text = String(value || "").toLowerCase();
  if (!text) return null;
  return (
    <span
      style={{
        border: `1px solid ${SCORE_COLORS[text] || "var(--border)"}`,
        color: SCORE_COLORS[text] || "var(--text-dim)",
        borderRadius: 10,
        padding: "1px 7px",
        fontSize: 10,
        textTransform: "uppercase",
        letterSpacing: ".06em",
        whiteSpace: "nowrap",
      }}
    >
      {text}
    </span>
  );
}

/** A missing value, with its reason — never an empty line. */
function Absent({ reason }: { reason: string }) {
  return (
    <div
      style={{
        border: "1px dashed var(--border)",
        borderRadius: 6,
        padding: "8px 10px",
        color: "var(--text-dim)",
        fontSize: 13,
      }}
    >
      Not available — {reason}
    </div>
  );
}

/**
 * Markdown as text, with the two inline marks that would otherwise read as
 * typos resolved: `**bold**` and `` `code` ``. Deliberately not a markdown
 * engine — the PDF has one, and a second renderer here would be a second set
 * of rendering bugs. Headings, tables and lists are kept as written, which is
 * how an analyst reads them in a terminal anyway.
 */
function Prose({ text }: { text: string }) {
  const parts = String(text || "").split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return (
    <div style={{ whiteSpace: "pre-wrap", fontSize: 13, lineHeight: 1.6 }}>
      {parts.map((part, i) => {
        if (/^\*\*[^*]+\*\*$/.test(part)) {
          return <strong key={i}>{part.slice(2, -2)}</strong>;
        }
        if (/^`[^`]+`$/.test(part)) {
          return (
            <code key={i} style={{ fontFamily: "var(--font-mono)", fontSize: 12.5 }}>
              {part.slice(1, -1)}
            </code>
          );
        }
        return <React.Fragment key={i}>{part}</React.Fragment>;
      })}
    </div>
  );
}

function KeyValues({ rows }: { rows: ReportKeyValue[] }) {
  return (
    <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
      <tbody>
        {rows.map((row) => (
          <tr key={row.label} style={{ borderBottom: "1px solid var(--border)" }}>
            <td style={{ padding: "5px 10px 5px 0", color: "var(--text-dim)", width: "34%" }}>
              {row.label}
            </td>
            <td
              style={{
                padding: "5px 0",
                color: row.value ? "var(--text)" : "var(--text-dim)",
                fontStyle: row.value ? "normal" : "italic",
              }}
            >
              {row.value || row.absent_reason || "not recorded"}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Rounds({ rounds }: { rounds: ReportRound[] }) {
  return (
    <>
      {rounds.map((round) => (
        <div
          key={round.ordinal ?? Math.random()}
          style={{
            border: "1px solid var(--border)",
            borderRadius: 6,
            padding: "10px 12px",
            marginBottom: 10,
          }}
        >
          <div
            style={{
              fontSize: 11,
              textTransform: "uppercase",
              letterSpacing: ".07em",
              color: "var(--text-dim)",
              marginBottom: 8,
            }}
          >
            Round {round.ordinal}
          </div>
          {round.hypotheses.map((hypothesis) => (
            <div key={hypothesis.id} style={{ marginBottom: 8 }}>
              <div style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                <Pill value={hypothesis.score} />
                <span style={{ color: "var(--text-dim)", fontSize: 11 }}>
                  {hypothesis.id}
                  {hypothesis.stance ? ` · ${hypothesis.stance}` : ""}
                </span>
              </div>
              <div style={{ fontSize: 13, marginTop: 2 }}>{hypothesis.statement}</div>
              {hypothesis.because && (
                <div style={{ fontSize: 12, color: "var(--text-dim)", marginTop: 2 }}>
                  {hypothesis.because}
                </div>
              )}
            </div>
          ))}
          {round.tests.map((test, i) => (
            <div
              key={i}
              style={{ borderLeft: "2px solid var(--border)", paddingLeft: 10, marginBottom: 8 }}
            >
              <div style={{ display: "flex", gap: 8, alignItems: "baseline", flexWrap: "wrap" }}>
                <Pill value={test.status} />
                {test.role && (
                  <span style={{ color: "var(--text-dim)", fontSize: 11 }}>{test.role}</span>
                )}
                <span style={{ fontSize: 13 }}>{test.question}</span>
              </div>
              <div
                style={{
                  fontSize: 12,
                  color: "var(--text-dim)",
                  marginTop: 2,
                  whiteSpace: "pre-wrap",
                }}
              >
                {test.answer ||
                  (test.scope
                    ? `Not answered. ${test.scope}`
                    : "Not answered, and no source was recorded for it.")}
              </div>
            </div>
          ))}
        </div>
      ))}
    </>
  );
}

function Indicators({ indicators }: { indicators: ReportIndicator[] }) {
  return (
    <>
      {indicators.map((indicator) => (
        <div
          key={indicator.value}
          style={{
            border: "1px solid var(--border)",
            borderRadius: 6,
            padding: "10px 12px",
            marginBottom: 10,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 10 }}>
            <span style={{ fontFamily: "var(--font-mono)", fontSize: 13, wordBreak: "break-all" }}>
              {indicator.value}
            </span>
            <span style={{ display: "flex", gap: 8, alignItems: "baseline", whiteSpace: "nowrap" }}>
              {indicator.classification && (
                <span
                  style={{
                    color: VERDICT_COLORS[indicator.classification.toUpperCase()] || "var(--text-dim)",
                    fontSize: 11,
                    textTransform: "uppercase",
                    letterSpacing: ".06em",
                  }}
                >
                  {indicator.classification}
                </span>
              )}
              {indicator.risk_score !== null && indicator.risk_score !== undefined && (
                <span style={{ color: "var(--text-dim)", fontSize: 11 }}>
                  risk {indicator.risk_score}
                </span>
              )}
            </span>
          </div>
          <div style={{ color: "var(--text-dim)", fontSize: 11, marginTop: 2 }}>
            {indicator.type}
            {indicator.status ? ` · ${indicator.status}` : ""}
          </div>

          {indicator.findings.length > 0 ? (
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5, marginTop: 8 }}>
              <tbody>
                {indicator.findings.map((finding, i) => (
                  <tr key={i} style={{ borderBottom: "1px solid var(--border)" }}>
                    <td style={{ padding: "4px 10px 4px 0", color: "var(--text-dim)", width: "26%" }}>
                      {finding.source}
                    </td>
                    <td style={{ padding: "4px 0" }}>{finding.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <div style={{ marginTop: 8 }}>
              <Absent
                reason={`no source returned a finding${
                  indicator.sources_checked.length
                    ? `; ${indicator.sources_checked.length} source(s) were asked`
                    : ""
                }`}
              />
            </div>
          )}

          {indicator.reasons.length > 0 && (
            <div style={{ fontSize: 12.5, marginTop: 8 }}>
              <span style={{ color: "var(--text-dim)" }}>Why this rating:</span>
              <ul style={{ margin: "4px 0 0", paddingLeft: 18 }}>
                {indicator.reasons.map((reason, i) => (
                  <li key={i}>{reason}</li>
                ))}
              </ul>
            </div>
          )}
          {indicator.errors.length > 0 && (
            <div style={{ fontSize: 12, marginTop: 6, color: "#d9534f" }}>
              Source failures: {indicator.errors.join("; ")}
            </div>
          )}
        </div>
      ))}
    </>
  );
}

function Techniques({ techniques }: { techniques: ReportTechnique[] }) {
  return (
    <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
      <tbody>
        {techniques.map((technique) => (
          <tr key={technique.id} style={{ borderBottom: "1px solid var(--border)" }}>
            <td style={{ padding: "5px 10px 5px 0", width: "34%" }}>
              <span style={{ fontFamily: "var(--font-mono)" }}>{technique.id}</span> {technique.name}
            </td>
            <td style={{ padding: "5px 10px 5px 0", color: "var(--text-dim)", width: "16%" }}>
              {technique.tactic || "—"}
            </td>
            <td style={{ padding: "5px 0" }}>
              <Pill value={technique.status === "corroborated" ? "supported" : "untested"} />
              {technique.explanation && (
                <div style={{ color: "var(--text-dim)", fontSize: 12, marginTop: 2 }}>
                  {technique.explanation}
                </div>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Section({ section }: { section: ReportSection }) {
  return (
    <section style={{ marginBottom: 22 }}>
      <h2
        style={{
          fontSize: 13,
          textTransform: "uppercase",
          letterSpacing: ".07em",
          borderBottom: "1px solid var(--border)",
          paddingBottom: 4,
          marginBottom: 8,
        }}
      >
        {section.title}
      </h2>
      {section.note && (
        <div style={{ fontSize: 12, color: "var(--text-dim)", fontStyle: "italic", marginBottom: 8 }}>
          {section.note}
        </div>
      )}
      {isAbsent(section.body) ? (
        <Absent reason={section.body.reason} />
      ) : section.kind === "keyvalue" ? (
        <KeyValues rows={section.body as ReportKeyValue[]} />
      ) : section.kind === "list" ? (
        <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13, lineHeight: 1.65 }}>
          {(section.body as string[]).map((item, i) => (
            <li key={i} style={{ marginBottom: 5 }}>
              <Prose text={item} />
            </li>
          ))}
        </ul>
      ) : section.kind === "rounds" ? (
        <Rounds rounds={section.body as ReportRound[]} />
      ) : section.kind === "indicators" ? (
        <Indicators indicators={section.body as ReportIndicator[]} />
      ) : section.kind === "attack" ? (
        <Techniques techniques={section.body as ReportTechnique[]} />
      ) : (
        <Prose text={section.body as string} />
      )}
    </section>
  );
}

export default function ReportDocument({ doc }: { doc: AlertReportRendered }) {
  const verdictColor = VERDICT_COLORS[doc.verdict.classification] || "var(--text-dim)";
  return (
    <article
      style={{
        border: "1px solid var(--border)",
        borderRadius: 8,
        padding: "26px 30px",
        fontFamily: "var(--font-sans)",
        maxWidth: 940,
      }}
    >
      <div style={{ borderBottom: "2px solid var(--text)", paddingBottom: 14, marginBottom: 18 }}>
        <div
          style={{
            fontSize: 11,
            letterSpacing: ".14em",
            textTransform: "uppercase",
            color: "var(--text-dim)",
            marginBottom: 6,
          }}
        >
          {doc.header.document_title}
        </div>
        <h1 style={{ fontSize: 22, lineHeight: 1.25, margin: 0 }}>{doc.header.detection}</h1>
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))",
            gap: 12,
            marginTop: 14,
            fontSize: 12.5,
          }}
        >
          {[
            ["System", doc.header.host || "—"],
            ["Account", doc.header.account || "not carried by the alert"],
            ["Event time", doc.header.event_time || "—"],
            ["Report generated", doc.header.generated_at],
          ].map(([label, value]) => (
            <div key={label}>
              <div
                style={{
                  fontSize: 10,
                  letterSpacing: ".08em",
                  textTransform: "uppercase",
                  color: "var(--text-dim)",
                }}
              >
                {label}
              </div>
              <div>{value}</div>
            </div>
          ))}
        </div>
      </div>

      <div
        style={{
          borderLeft: `4px solid ${verdictColor}`,
          background: "var(--surface-2, rgba(127,127,127,0.06))",
          padding: "12px 16px",
          marginBottom: 20,
        }}
      >
        <div style={{ fontSize: 19, fontWeight: 600, color: verdictColor, letterSpacing: ".03em" }}>
          {doc.verdict.classification}
          {doc.verdict.confidence && (
            <span style={{ fontSize: 13, fontWeight: 400, color: "var(--text-dim)" }}>
              {" "}
              — {doc.verdict.confidence} confidence
            </span>
          )}
        </div>
        <div style={{ fontSize: 12.5, color: "var(--text-dim)", marginTop: 3 }}>
          This is {doc.verdict.basis}.
        </div>
        {doc.verdict.others.length > 0 && (
          <div style={{ fontSize: 12, color: "var(--text-dim)", marginTop: 8 }}>
            {doc.verdict.others.map((other, i) => (
              <span key={other.label}>
                {i > 0 && " · "}
                {other.label}: <strong style={{ color: "var(--text)" }}>{other.verdict}</strong>
              </span>
            ))}
          </div>
        )}
        {doc.verdict.disagreement && (
          <div
            style={{
              marginTop: 10,
              padding: "8px 10px",
              border: "1px solid var(--border)",
              borderRadius: 6,
              fontSize: 12,
            }}
          >
            <strong style={{ color: "#d08b26" }}>Read these together.</strong>{" "}
            {doc.verdict.disagreement}
          </div>
        )}
      </div>

      {/* Only when the analysis behind this document did not finish. A banner
          on every report is a banner nobody reads. */}
      {doc.integrity && (
        <div
          style={{
            border: "1.5px solid #d9534f",
            borderRadius: 6,
            padding: "10px 13px",
            marginBottom: 20,
            fontSize: 12.5,
          }}
        >
          <div
            style={{
              color: "#d9534f",
              fontWeight: 600,
              textTransform: "uppercase",
              letterSpacing: ".06em",
              fontSize: 11,
              marginBottom: 3,
            }}
          >
            {doc.integrity.title}
          </div>
          <div>{doc.integrity.detail}</div>
        </div>
      )}

      {doc.sections.map((section) => (
        <Section key={section.id} section={section} />
      ))}

      <div
        style={{
          borderTop: "1px solid var(--border)",
          paddingTop: 10,
          marginTop: 6,
          fontSize: 11,
          color: "var(--text-dim)",
          display: "flex",
          justifyContent: "space-between",
          gap: 12,
          flexWrap: "wrap",
        }}
      >
        <span>{doc.confidentiality}</span>
        <span style={{ fontFamily: "var(--font-mono)" }}>{doc.header.run_id}</span>
      </div>
    </article>
  );
}
