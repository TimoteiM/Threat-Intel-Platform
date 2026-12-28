"use client";

/**
 * The analysis loop, as it happens.
 *
 * An analyst used to wait a median 29 seconds (p90 77) on a spinner and then
 * receive a conclusion with no visible working. This renders the same state
 * the backend publishes onto the run after every stage, so the wait shows what
 * is being asked and what came back — and once it finishes, the same panel is
 * the record of how the verdict was reached.
 *
 * Three rules this component is built around, all of them about not lying
 * during the wait:
 *
 *   1. **A pending stage is drawn, not hidden.** The loop declares all five
 *      stages up front. Showing only what has happened makes a running loop
 *      look finished, which is exactly the misreading a progress view exists
 *      to prevent.
 *   2. **`unanswerable` is not an error.** It is the loop refusing to turn
 *      "nobody looked" into "nothing was found", and it renders with the
 *      scope of the absence — what *was* searched — beside it. Styling it as
 *      a failure would teach analysts to ignore the most careful thing here.
 *   3. **Nothing is computed here.** Counts, durations and verdicts are read
 *      from the payload. A figure derived in the browser is a second
 *      implementation of the loop's arithmetic, and it is the one that drifts.
 */

import React from "react";
import type {
  AlertAnalysisLoop,
  AlertAnalysisPreflightStage,
  AlertAnalysisLoopRound,
  AlertAnalysisLoopStage,
  AlertAnalysisTest,
} from "@/lib/types";

const DIM = "var(--text-dim)";
const BENIGN = "#3fa66a";
const MALICIOUS = "#d9534f";
const WARN = "#d08b26";
const RUNNING = "#2f81f7";

/** The glyph for a stage or test state. Deliberately not an icon font: the
 * state must be readable from the DOM in a test and from the page by someone
 * who has turned images off. */
function Mark({ status }: { status: string }) {
  const map: Record<string, { glyph: string; color: string; label: string }> = {
    complete: { glyph: "✓", color: BENIGN, label: "complete" },
    answered: { glyph: "✓", color: BENIGN, label: "answered" },
    running: { glyph: "◐", color: RUNNING, label: "running" },
    pending: { glyph: "○", color: DIM, label: "not started" },
    empty: { glyph: "—", color: DIM, label: "nothing to do" },
    skipped: { glyph: "—", color: DIM, label: "skipped" },
    unanswerable: { glyph: "?", color: WARN, label: "could not be answered" },
    failed: { glyph: "!", color: MALICIOUS, label: "failed" },
  };
  const it = map[status] || map.pending;
  return (
    <span
      aria-label={it.label}
      title={it.label}
      style={{ color: it.color, fontFamily: "ui-monospace, monospace", width: 14, display: "inline-block" }}
    >
      {it.glyph}
    </span>
  );
}

function Duration({ ms }: { ms?: number | null }) {
  if (ms == null) return null;
  return (
    <span style={{ color: DIM, fontSize: 12, marginLeft: "auto", whiteSpace: "nowrap" }}>
      {(ms / 1000).toFixed(1)} s
    </span>
  );
}

function Test({ test }: { test: AlertAnalysisTest }) {
  const unanswered = test.status === "unanswerable";
  return (
    <li style={{ listStyle: "none", margin: "6px 0 6px 18px" }}>
      <div style={{ display: "flex", gap: 6, alignItems: "baseline" }}>
        <Mark status={test.status} />
        <div>
          <span style={{ color: DIM, fontSize: 12, textTransform: "capitalize" }}>
            {test.role} analyst
          </span>
          <span style={{ color: DIM, fontSize: 12 }}>
            {" · "}
            {test.status === "pending" ? "asking…" : test.status}
          </span>
          <div style={{ fontSize: 13, lineHeight: 1.45 }}>{test.question}</div>
          {test.answer ? (
            <div style={{ fontSize: 13, color: BENIGN, lineHeight: 1.45 }}>
              {test.answer}
            </div>
          ) : null}
          {unanswered ? (
            <div style={{ fontSize: 13, color: WARN, lineHeight: 1.45 }}>
              {test.reason}
              {/* The scope of the absence, beside it. Without this line a
                  reader cannot tell a question that found nothing from one
                  that was never asked. */}
              <div style={{ color: DIM, fontSize: 12 }}>
                Searched: {test.searched || "nothing was searched"}
              </div>
            </div>
          ) : null}
        </div>
      </div>
    </li>
  );
}

function StageBody({ stage }: { stage: AlertAnalysisLoopStage }) {
  if (stage.key === "hypotheses") {
    return (
      <>
        {(stage.hypotheses || []).map((h) => (
          <div key={h.id} style={{ margin: "4px 0 4px 18px", fontSize: 13, lineHeight: 1.45 }}>
            <span style={{ color: h.stance === "benign" ? BENIGN : MALICIOUS }}>
              {h.id} ({h.stance})
            </span>{" "}
            {h.statement}
            <span style={{ color: DIM }}>
              {" · "}
              {(h.tests || []).length} test{(h.tests || []).length === 1 ? "" : "s"}
            </span>
          </div>
        ))}
        {stage.single_stance ? (
          <div style={{ margin: "6px 0 0 18px", fontSize: 12, color: WARN }}>
            Only {stage.single_stance} explanations were proposed — no competing
            account of the same observation was tested.
          </div>
        ) : null}
      </>
    );
  }

  if (stage.key === "enrichment") {
    return (
      <div style={{ margin: "2px 0 2px 18px", fontSize: 13, color: DIM }}>
        {stage.values_checked ?? 0} value{stage.values_checked === 1 ? "" : "s"} checked
        {stage.evidence_refs?.length
          ? ` · evidence ${stage.evidence_refs[0]}–${
              stage.evidence_refs[stage.evidence_refs.length - 1]
            }`
          : ""}
      </div>
    );
  }

  if (stage.key === "testing") {
    return (
      <ul style={{ margin: 0, padding: 0 }}>
        {(stage.tests || []).map((t) => (
          <Test key={t.id} test={t} />
        ))}
      </ul>
    );
  }

  if (stage.key === "playbook") {
    return (
      <div style={{ margin: "2px 0 2px 18px", fontSize: 13, color: DIM }}>
        {stage.status === "empty"
          ? stage.reason
          : `${stage.touched ?? 0} of ${(stage.questions || []).length} playbook questions bear on this round's evidence`}
      </div>
    );
  }

  if (stage.key === "verdict" && stage.status === "complete") {
    return (
      <div style={{ margin: "2px 0 2px 18px", fontSize: 13, lineHeight: 1.5 }}>
        {(stage.scores || []).map((s, i) => (
          <div key={i} style={{ color: DIM }}>
            <span style={{ color: "var(--text)" }}>{s.hypothesis}</span> {s.score}
            {s.because ? ` — ${s.because}` : ""}
          </div>
        ))}
        <div style={{ marginTop: 4 }}>
          Verdict: <strong>{stage.verdict}</strong>
          <span style={{ color: DIM }}> (confidence {stage.confidence})</span>
        </div>
        {stage.reasoning ? <div style={{ color: DIM }}>{stage.reasoning}</div> : null}
        {stage.round_refused ? (
          <div style={{ color: WARN, fontSize: 12, marginTop: 4 }}>
            {stage.round_refused}
          </div>
        ) : null}
      </div>
    );
  }

  if (stage.reason) {
    return (
      <div style={{ margin: "2px 0 2px 18px", fontSize: 13, color: DIM }}>
        {stage.reason}
      </div>
    );
  }
  return null;
}

function Stage({ stage }: { stage: AlertAnalysisLoopStage }) {
  return (
    <div style={{ margin: "10px 0" }}>
      <div style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
        <Mark status={stage.status} />
        <strong style={{ fontSize: 13 }}>{stage.label}</strong>
        <Duration ms={stage.duration_ms} />
      </div>
      <StageBody stage={stage} />
    </div>
  );
}

function Preflight({ stages }: { stages: AlertAnalysisPreflightStage[] }) {
  return (
    <div
      style={{
        borderLeft: "2px solid var(--border)",
        paddingLeft: 14,
        margin: "12px 0",
      }}
    >
      {stages.map((s) => (
        <div key={s.key} style={{ margin: "8px 0" }}>
          <div style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
            <Mark status={s.status} />
            <strong style={{ fontSize: 13 }}>{s.label}</strong>
            <Duration ms={s.duration_ms} />
          </div>
          {s.detail ? (
            <div style={{ margin: "2px 0 0 18px", fontSize: 13, color: DIM }}>
              {s.detail}
            </div>
          ) : null}
        </div>
      ))}
    </div>
  );
}

function Round({ round }: { round: AlertAnalysisLoopRound }) {
  return (
    <div
      style={{
        borderLeft: "2px solid var(--border)",
        paddingLeft: 14,
        margin: "12px 0",
      }}
    >
      <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 2 }}>
        Round {round.ordinal}
      </div>
      {round.stages.map((s) => (
        <Stage key={s.key} stage={s} />
      ))}
    </div>
  );
}

export default function AnalysisLoopPanel({
  loop,
  runActive = false,
  runStatus = null,
}: {
  loop?: AlertAnalysisLoop | null;
  /**
   * Whether the run itself is still going. The loop finishes before the run
   * does — measured at 40 to 47 seconds of an 87-second run, with the report
   * written afterwards — so without this the panel reads "complete" for the
   * last third of the wait while the page is still working.
   */
  runActive?: boolean;
  /**
   * The run's own status. Only `queued` is acted on: until a worker picks the
   * run up there is no loop state to publish, so the panel has nothing — and
   * nothing is indistinguishable from a feature that is not there. Measured at
   * 293 seconds on a worker working through a restart backlog, which is a long
   * time to look broken.
   */
  runStatus?: string | null;
}) {
  // Rendered as soon as the run publishes anything at all. The old guard
  // required `rounds`, which exists only once the loop starts — so the panel
  // was absent for the first 17 to 19 seconds of a measured run, which is the
  // whole of what an analyst sees first.
  if (!loop) {
    if (String(runStatus || "").toLowerCase() !== "queued") return null;
    return (
      <section
        style={{
          border: "1px solid var(--border)",
          borderRadius: 8,
          padding: "14px 16px",
          margin: "16px 0",
        }}
      >
        <div style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
          <Mark status="running" />
          <strong style={{ fontSize: 14 }}>Analyse loop</strong>
          <span style={{ color: DIM, fontSize: 12 }}>queued</span>
        </div>
        <div style={{ color: DIM, fontSize: 13, marginLeft: 16, marginTop: 4 }}>
          Waiting for a worker to pick this run up. Nothing has been asked yet.
        </div>
      </section>
    );
  }
  const preflight = loop.preflight || [];
  const rounds = loop.rounds || [];
  if (!preflight.length && !rounds.length && loop.status !== "failed") return null;

  return (
    <section
      style={{
        border: "1px solid var(--border)",
        borderRadius: 8,
        padding: "14px 16px",
        margin: "16px 0",
      }}
    >
      <div style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
        <Mark status={loop.status === "complete" ? "complete" : loop.status} />
        <strong style={{ fontSize: 14 }}>Analyse loop</strong>
        <span style={{ color: DIM, fontSize: 12 }}>
          {loop.status === "running"
            ? "working…"
            : loop.status === "failed"
            ? "did not finish"
            : `${loop.model_calls ?? 0} model call${loop.model_calls === 1 ? "" : "s"}`}
        </span>
      </div>

      {loop.status === "failed" && loop.error ? (
        <div style={{ color: MALICIOUS, fontSize: 13, marginTop: 6 }}>
          {loop.error}
          {/* Said plainly: a loop that broke did not conclude anything, and
              the report beside it was written without this working. */}
          <div style={{ color: DIM, fontSize: 12 }}>
            The report below was written without the loop&apos;s working.
          </div>
        </div>
      ) : null}

      {preflight.length ? <Preflight stages={preflight} /> : null}

      {rounds.map((r) => (
        <Round key={r.ordinal} round={r} />
      ))}

      {loop.status === "running" && !rounds.length ? (
        <div style={{ color: DIM, fontSize: 13, marginLeft: 16 }}>
          Hypotheses start once the evidence above is in.
        </div>
      ) : null}

      {runActive && loop.status !== "running" ? (
        <div style={{ display: "flex", gap: 8, alignItems: "baseline", marginTop: 8 }}>
          <Mark status="running" />
          <span style={{ fontSize: 13 }}>
            {loop.disabled
              ? "Writing the report…"
              : "Writing the report from this working…"}
          </span>
        </div>
      ) : null}

      {loop.gaps?.length ? (
        <div style={{ marginTop: 10 }}>
          <strong style={{ fontSize: 13 }}>What this could not settle</strong>
          <ul style={{ margin: "4px 0 0 18px", padding: 0, fontSize: 13, color: WARN }}>
            {loop.gaps.map((g, i) => (
              <li key={i} style={{ lineHeight: 1.5 }}>
                {g}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {loop.status !== "running" &&
      (loop.tests_run != null || loop.tests_unanswerable != null) ? (
        <div style={{ color: DIM, fontSize: 12, marginTop: 10 }}>
          {loop.tests_run ?? 0} test{loop.tests_run === 1 ? "" : "s"} answered
          {loop.tests_unanswerable
            ? `, ${loop.tests_unanswerable} could not be`
            : ""}
          .
        </div>
      ) : null}
    </section>
  );
}
