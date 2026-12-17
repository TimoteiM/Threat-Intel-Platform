"use client";

/**
 * The gathering stage, for one alert: what was asked, why, and what answered.
 *
 * Three states, kept distinct on purpose:
 *
 *   never run    the stage costs queries and a model call, so it is triggered
 *                per alert. An empty panel would read as "nothing was found".
 *   running      the step is named, and queries appear as they finish. Against
 *                a real cluster this takes tens of seconds, and "working…"
 *                is not an answer to "where is it now".
 *   finished     every query with its purpose, counts and — when it failed —
 *                the reason, because roughly one search in six on this
 *                deployment returns HTTP 500 and a missing row would otherwise
 *                read as a quiet "nothing there".
 */

import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  getDeepInvestigation,
  startDeepInvestigation,
  type DeepInvestigation,
  type GatheredQuery,
} from "@/lib/api";

const POLL_MS = 2500;

const STATUS_TONE: Record<string, string> = {
  collected: "#4ea97b",
  empty: "var(--text-dim)",
  skipped: "var(--text-dim)",
  check_failed: "#d08b26",
};

function statusLabel(query: GatheredQuery): string {
  if (query.status === "collected") {
    // Both numbers: returned is what the source gave, kept is what survived
    // de-duplication against what the stage already held.
    return `${query.events_returned} returned · ${query.events_kept} kept`;
  }
  if (query.status === "empty") return "nothing matched";
  if (query.status === "skipped") return "skipped";
  if (query.status === "check_failed") return "could not be read";
  return query.status;
}

export default function DeepInvestigationPanel({ runId }: { runId: string }) {
  const [state, setState] = useState<DeepInvestigation | null>(null);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const load = useCallback(async () => {
    try {
      const next = await getDeepInvestigation(runId);
      setState(next);
      return next;
    } catch (e: any) {
      setError(e?.message || String(e));
      return null;
    }
  }, [runId]);

  useEffect(() => {
    void load();
  }, [load]);

  // Poll only while it is actually running. A panel that polls for ever is a
  // request every 2.5s per open tab, for a stage that has finished.
  useEffect(() => {
    if (!state?.started || state.finished) return;
    timer.current = setTimeout(() => void load(), POLL_MS);
    return () => {
      if (timer.current) clearTimeout(timer.current);
    };
  }, [state, load]);

  const start = async () => {
    setStarting(true);
    setError(null);
    try {
      const next = await startDeepInvestigation(runId);
      setState(next);
    } catch (e: any) {
      setError(e?.message || String(e));
    } finally {
      setStarting(false);
    }
  };

  const running = !!state?.started && !state.finished;
  const queries = state?.queries || [];

  return (
    <div>
      <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
        <button
          onClick={start}
          disabled={starting || running}
          style={{
            padding: "8px 14px",
            borderRadius: 6,
            border: "1px solid var(--border)",
            background: running ? "transparent" : "var(--surface-2, #1b2436)",
            color: running ? "var(--text-dim)" : "var(--text)",
            fontFamily: "var(--font-mono)",
            fontSize: 12,
            cursor: starting || running ? "default" : "pointer",
          }}
        >
          {running
            ? "Gathering…"
            : state?.started
              ? "Gather again"
              : "Gather estate context"}
        </button>

        {running && state?.step && (
          <span
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: 11.5,
              color: "var(--accent)",
            }}
          >
            {state.step}
            {queries.length > 0 && ` · ${queries.length} done`}
          </span>
        )}

        {!running && state?.summary && (
          <span
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: 11.5,
              color: "var(--text-dim)",
            }}
          >
            {state.summary}
          </span>
        )}
      </div>

      {error && (
        <div style={{ marginTop: 10, fontSize: 11.5, color: "#d06060" }}>{error}</div>
      )}

      {state?.error && (
        <div style={{ marginTop: 10, fontSize: 11.5, color: "#d06060" }}>
          The gathering failed: {state.error}
        </div>
      )}

      {/* Never run. Said in words rather than shown as an empty list, because
          an empty list is the same shape as "asked and found nothing".

          `queries.length === 0` is not redundant with `!state.started`: the
          POST used to answer in a different shape from the GET, carrying
          neither `started` nor `finished`, and this prose rendered directly
          above three queries it was denying the existence of. The shape is
          fixed at the source, and these two can no longer disagree without
          one of them being wrong — so neither is trusted alone. */}
      {state && !state.started && queries.length === 0 && !error && (
        <p style={{ marginTop: 10, fontSize: 12, color: "var(--text-dim)", lineHeight: 1.6 }}>
          Not run for this alert. This asks the client&apos;s log store a short
          series of questions about the host and account the alert names — what
          else that account did, what ran on that host — and records each one
          with its answer. It costs real queries, so it runs when you ask for it.
        </p>
      )}

      {queries.length > 0 && (
        <div style={{ marginTop: 14, display: "flex", flexDirection: "column", gap: 8 }}>
          {queries.map((query, index) => (
            <div
              key={`${query.template}-${index}`}
              style={{
                border: "1px solid var(--border)",
                borderRadius: 6,
                padding: "9px 12px",
                background: "var(--surface, rgba(255,255,255,0.02))",
              }}
            >
              <div style={{ display: "flex", gap: 10, alignItems: "baseline", flexWrap: "wrap" }}>
                <span
                  style={{
                    fontFamily: "var(--font-mono)",
                    fontSize: 9.5,
                    letterSpacing: "0.04em",
                    textTransform: "uppercase",
                    color: "var(--text-dim)",
                    border: "1px solid var(--border)",
                    borderRadius: 20,
                    padding: "1px 7px",
                  }}
                >
                  {/* Which decided to ask: the fixed row for this event class,
                      or the follow-up hop. They are costed separately. */}
                  {query.origin === "agent" ? "follow-up" : "playbook"}
                </span>
                <span style={{ fontFamily: "var(--font-mono)", fontSize: 12 }}>
                  {query.template}
                </span>
                <span
                  style={{
                    marginLeft: "auto",
                    fontFamily: "var(--font-mono)",
                    fontSize: 11,
                    color: STATUS_TONE[query.status] || "var(--text-dim)",
                  }}
                >
                  {statusLabel(query)}
                </span>
              </div>

              <div style={{ marginTop: 4, fontSize: 11.5, color: "var(--text-dim)", lineHeight: 1.55 }}>
                {query.purpose}
              </div>

              {/* The reason, whenever there is one. On a failure it is the only
                  thing that distinguishes "the cluster refused" from "this
                  host had nothing", which look identical in a count. */}
              {query.reason && (
                <div
                  style={{
                    marginTop: 4,
                    fontSize: 11,
                    fontStyle: "italic",
                    color:
                      query.status === "check_failed" ? "#d08b26" : "var(--text-dim)",
                    lineHeight: 1.5,
                  }}
                >
                  {query.reason}
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* Why a kind of source was never asked at all. A skipped query and an
          absent source are different facts and both leave the list short. */}
      {state?.absences && state.absences.length > 0 && state.finished && (
        <div style={{ marginTop: 12 }}>
          {state.absences.map((absence, index) => (
            <div
              key={index}
              style={{ fontSize: 11, color: "var(--text-dim)", lineHeight: 1.6 }}
            >
              — {absence.reason}
            </div>
          ))}
        </div>
      )}

      {/* What happened to the log events afterwards. The gathering pins the
          events the ranking chose and sends the alert back for analysis with
          them in context — the report changes underneath the reader, and
          without this they cannot tell what changed it. When it did not
          happen, the reason says which nothing it was. */}
      {state?.reanalysis && state.finished && (
        <div
          style={{
            marginTop: 12,
            padding: "9px 12px",
            border: "1px solid var(--border)",
            borderLeft: `2px solid ${
              state.reanalysis.requested ? "var(--accent)" : "var(--border)"
            }`,
            borderRadius: 6,
            fontSize: 11.5,
            color: "var(--text-dim)",
            lineHeight: 1.6,
          }}
        >
          <span
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: 10.5,
              textTransform: "uppercase",
              letterSpacing: 0.4,
              color: state.reanalysis.requested ? "var(--accent)" : "var(--text-dim)",
            }}
          >
            {state.reanalysis.requested ? "Report re-analysed" : "Report unchanged"}
          </span>
          <div style={{ marginTop: 4 }}>{state.reanalysis.reason}</div>
        </div>
      )}

      {state?.notes && state.notes.length > 0 && state.finished && (
        <div style={{ marginTop: 10 }}>
          {state.notes.map((note, index) => (
            <div
              key={index}
              style={{ fontSize: 11, color: "var(--text-dim)", lineHeight: 1.6 }}
            >
              {note}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
