"use client";

/**
 * A case drawn as what happened.
 *
 * Everything about drawing an entity graph — the layouts, the claimed-versus-
 * corroborated distinction, the bands, the timeline axis, the panels, the
 * export — lives in `EntityGraph`. What is left here is what is true of cases
 * and of nothing else: the fetch, the case number on the export, and what to
 * say when a case cannot be drawn at all, which for 60 of the 61 live keys
 * that no longer derive is not something a wider window can fix.
 *
 * The split happened when the alert page grew a correlation graph. Copying
 * 1,200 lines would have left two renderers to keep in step, and the first
 * thing they would have drifted on is what a claim looks like — the one
 * distinction neither of them may get wrong.
 */

import React, { useEffect, useState } from "react";

import EntityGraph, { type GraphSubject } from "./EntityGraph";
import { getCaseGraph, type CaseGraph as CaseGraphData } from "@/lib/api";

export { labelOf } from "./EntityGraph";

export default function CaseGraph({
  caseKey,
  hours,
}: {
  caseKey: string;
  hours?: number;
}) {
  const [data, setData] = useState<CaseGraphData | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setData(null);
    setError(null);
    void (async () => {
      try {
        const graph = await getCaseGraph(caseKey, hours);
        if (!cancelled) setData(graph);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Could not draw this case.");
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [caseKey, hours]);

  if (error) {
    return <div style={{ fontSize: 12, color: "var(--status-critical)" }}>{error}</div>;
  }
  if (!data) {
    return <div style={{ fontSize: 12, color: "var(--text-muted)" }}>Drawing…</div>;
  }
  if (!data.nodes.length) {
    return <NothingToDraw data={data} hours={hours} />;
  }

  const subject: GraphSubject = {
    noun: "case",
    chainPreamble: "On this case the chain runs",
    exportBase: `case-${data.case_number ?? "graph"}`,
    stampLabel: data.case_number != null ? `Case #${data.case_number}` : null,
  };

  return (
    <EntityGraph
      data={data}
      subject={subject}
      banners={caseBanners(data)}
    />
  );
}

/** Rows that are about this case's record rather than about its drawing. */
function caseBanners(data: CaseGraphData): Array<{ tone: string; text: string }> {
  const rows: Array<{ tone: string; text: string }> = [];
  if (data.duplicate_keys) {
    rows.push({ tone: "#868E96", text: data.duplicate_keys.note });
  }
  (data.earlier_keys || []).forEach((earlier) => {
    // Attributed and dated, and deliberately not folded into this case's own
    // verdict: a conclusion recorded under one key is a judgement about that
    // key's alerts.
    rows.push({ tone: "#4C6EF5", text: earlier.attribution });
  });
  return rows;
}

function NothingToDraw({ data, hours }: { data: CaseGraphData; hours?: number }) {
  const went = data.supersession;
  return (
    <div style={{ fontSize: 12, color: "var(--text-muted)", maxWidth: 620, lineHeight: 1.6 }}>
      {data.note || "Nothing to draw for this case."}
      {data.unreachable?.window_cannot_help ? (
        <div style={{ marginTop: 10, color: "var(--text-subtle, var(--text-muted))" }}>
          Widening the window will not recover this one — <code>?hours=</code> is
          in the address bar, and for this case no value of it helps.
        </div>
      ) : null}
      {went?.continues_as ? (
        <div style={{ marginTop: 10 }}>
          This incident continues as{" "}
          <a
            href={`/detections/cases/${went.continues_as.case_key}?hours=${hours || 720}`}
            style={{ color: "var(--accent)", fontWeight: 600 }}
          >
            case #{went.continues_as.case_number}
          </a>
          , which is where its graph is drawn.
        </div>
      ) : null}
      {went?.chains_through ? (
        <div style={{ marginTop: 10 }}>
          It was merged into case #{went.chains_through.case_number}, whose key does
          not derive either — the trail continues through that row.
        </div>
      ) : null}
      {went?.candidates?.length ? (
        <div style={{ marginTop: 10 }}>
          Possible continuations, none of them certain enough to follow
          automatically:{" "}
          {went.candidates.map((c, i) => (
            <React.Fragment key={c.case_key}>
              {i ? ", " : ""}
              <a
                href={`/detections/cases/${c.case_key}?hours=${hours || 720}`}
                style={{ color: "var(--accent)" }}
              >
                #{c.case_number}
              </a>
            </React.Fragment>
          ))}
        </div>
      ) : null}
      {went?.this_row?.has_analysis ? (
        <div style={{ marginTop: 10, color: "var(--text-subtle)" }}>
          This row&apos;s own analysis is kept
          {went.this_row.closed_at
            ? `, recorded ${went.this_row.closed_at.slice(0, 10)}`
            : ""}
          {went.this_row.resolution
            ? `, concluding ${went.this_row.resolution.replace(/_/g, " ")}`
            : ""}
          .
        </div>
      ) : null}
      {data.sources?.unmapped?.length ? (
        <div style={{ marginTop: 8, color: "var(--text-subtle)" }}>
          Sources in this case:{" "}
          {data.sources.by_source
            .map((s) => `${s.source} (${s.alerts} alert${s.alerts === 1 ? "" : "s"})`)
            .join(", ")}
        </div>
      ) : null}
    </div>
  );
}
