"use client";

/**
 * What the model was actually given, for one analysis.
 *
 * The report says what the model concluded. Nothing said what it had to
 * conclude it from, so "the AI investigated this alert" could equally mean
 * 842 events were read or that none were — and the one line above the report
 * ("8 SIEM log event(s) were in its context") answers neither how many
 * existed nor what happened to the rest.
 *
 * Three questions, in this order, because that is the order an analyst doubts
 * a report in:
 *
 *   1. how much log context existed, and how much of it reached the model;
 *   2. what was masked before it was sent, and whether anything came back
 *      masked — a placeholder on this page is a defect, not a redaction;
 *   3. what the analyst themselves had added to the view.
 *
 * Every number here is read from `log_selection`, which the pipeline has
 * always written. None of it is computed in this component: a figure derived
 * in the browser is a second implementation of the ranking's arithmetic, and
 * it would be the one that drifts.
 */

import React from "react";
import type { AlertAIReport } from "@/lib/types";

const DIM = "var(--text-dim)";
const WARN = "#d08b26";

function Figure({
  value,
  label,
  tone,
}: {
  value: React.ReactNode;
  label: string;
  tone?: string;
}) {
  return (
    <div style={{ minWidth: 104 }}>
      <div
        style={{
          fontFamily: "var(--font-mono)",
          fontSize: 19,
          color: tone || "var(--text)",
          lineHeight: 1.2,
        }}
      >
        {value}
      </div>
      <div style={{ fontSize: 10.5, color: DIM, marginTop: 3, letterSpacing: 0.2 }}>
        {label}
      </div>
    </div>
  );
}

function Line({ children }: { children: React.ReactNode }) {
  return (
    <div style={{ fontSize: 11.5, color: DIM, lineHeight: 1.65 }}>{children}</div>
  );
}

function classCounts(counts: Record<string, number> | undefined): string {
  const entries = Object.entries(counts || {}).filter(([, n]) => n > 0);
  if (entries.length === 0) return "";
  return entries
    .sort((a, b) => b[1] - a[1])
    .map(([name, n]) => `${n} ${name.toLowerCase()}`)
    .join(", ");
}

export default function ModelContextPanel({ report }: { report: AlertAIReport }) {
  const selection = report.log_selection;
  const sanitization = report.sanitization_summary || {};

  // `tokens_unresolved` is a list of strings in a map that is otherwise
  // numbers, so it is read defensively rather than cast.
  const unresolvedRaw = sanitization["tokens_unresolved"];
  const unresolved = Array.isArray(unresolvedRaw) ? unresolvedRaw : [];
  const tokensWritten =
    typeof sanitization["tokens_written"] === "number"
      ? (sanitization["tokens_written"] as number)
      : null;

  const found = selection?.events_found ?? 0;
  const sent = selection?.sent_refs?.length ?? 0;
  const relevant = selection?.relevant_refs?.length ?? 0;
  const omitted = selection?.events_omitted ?? Math.max(0, found - sent);
  const digest = selection?.digest_tokens ?? 0;
  const budget = selection?.budget_tokens ?? 0;
  const masked = classCounts(selection?.identifiers_tokenised);
  const secrets = classCounts(selection?.secrets_redacted);
  const filters = selection?.log_filters || [];
  const extraSent = selection?.extra_fields_sent || [];
  const extraAsked = selection?.extra_fields_requested || [];
  const dropped = selection?.analyst_pinned_dropped || [];

  // No selection block at all means the log stage never ran for this
  // analysis — which is different from running and sending nothing, and the
  // panel must not render the second when it means the first.
  if (!selection) {
    return (
      <Line>
        The alert body was analysed on its own. No log-context stage ran for
        this analysis, so no events from the estate were retrieved, ranked or
        sent — this is not a statement that none exist.
      </Line>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div style={{ display: "flex", gap: 22, flexWrap: "wrap" }}>
        <Figure value={found.toLocaleString()} label="events retrieved" />
        <Figure
          value={relevant.toLocaleString()}
          label="ranked as relevant"
          tone={DIM}
        />
        <Figure
          value={sent.toLocaleString()}
          label="sent to the model"
          tone={sent > 0 ? "#4ea97b" : WARN}
        />
        <Figure
          value={omitted.toLocaleString()}
          label="not sent"
          tone={omitted > 0 ? WARN : DIM}
        />
        {budget > 0 && (
          <Figure
            value={`${digest.toLocaleString()} / ${budget.toLocaleString()}`}
            label="tokens used of budget"
            tone={DIM}
          />
        )}
      </div>

      {sent === 0 ? (
        <Line>
          <strong style={{ color: WARN }}>
            The model read the alert body alone.
          </strong>{" "}
          {found > 0
            ? `${found.toLocaleString()} event(s) were retrieved from OpenSearch and none of them reached the model. Pin the events you want it to read, or re-run the analysis with the log context attached.`
            : "No events were retrieved from OpenSearch for this alert's window."}
        </Line>
      ) : (
        <Line>
          {sent.toLocaleString()} event(s) reached the model
          {selection.events_represented && selection.events_represented > sent
            ? `, standing for ${selection.events_represented.toLocaleString()} after near-identical ones were collapsed`
            : ""}
          {selection.duplicate_groups
            ? ` (${selection.duplicate_groups} group(s) collapsed)`
            : ""}
          . {omitted > 0 ? (
            <>
              The other {omitted.toLocaleString()} were{" "}
              <strong>not examined</strong> — they were ranked below the token
              budget, which is not a finding that they are benign.
            </>
          ) : (
            "Every retrieved event was included."
          )}
        </Line>
      )}

      {dropped.length > 0 && (
        <Line>
          <strong style={{ color: WARN }}>
            {dropped.length} event(s) you pinned did not fit the budget
          </strong>{" "}
          and were not sent.
        </Line>
      )}

      {(filters.length > 0 || extraAsked.length > 0) && (
        <Line>
          {filters.length > 0 && (
            <>
              Filtered to{" "}
              {filters.map((f) => `${f.field}=${f.value}`).join(", ")}.{" "}
            </>
          )}
          {extraAsked.length > 0 && (
            <>
              Extra fields asked for: {extraAsked.join(", ")}
              {extraSent.length < extraAsked.length
                ? ` — ${extraSent.length} of ${extraAsked.length} actually reached the model, because no selected event carried the rest.`
                : ", all of which reached the model."}
            </>
          )}
        </Line>
      )}

      {(masked || secrets) && (
        <Line>
          Before sending:{" "}
          {masked ? `${masked} masked behind placeholders` : "nothing masked"}
          {secrets ? `; ${secrets} replaced with one-way secret markers` : ""}.
          The model reasoned over the placeholders; the values were put back in
          the report above.
        </Line>
      )}

      {unresolved.length > 0 && (
        <Line>
          <strong style={{ color: WARN }}>
            {unresolved.length} placeholder(s) in the report could not be
            resolved
          </strong>{" "}
          {tokensWritten !== null ? `of ${tokensWritten} the model used ` : ""}
          and were replaced with a description of what they stand for. This
          happens when the model writes a placeholder this analysis never
          issued. The unresolved one(s):{" "}
          <code style={{ fontFamily: "var(--font-mono)" }}>
            {unresolved.join(", ")}
          </code>
        </Line>
      )}
    </div>
  );
}
