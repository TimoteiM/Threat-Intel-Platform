"use client";

/**
 * One alert's correlation graph.
 *
 * The report says what the alert was. This says what it is a fragment of: the
 * entities it touched, drawn together with the entities of the alerts around
 * it on the same host, so that two observations of one binary collapse into a
 * single node with two witnesses instead of sitting in two reports nobody
 * joins.
 *
 * Three things on this page are easy to get wrong and are deliberately not:
 *
 * * A neighbour's observation never reads as this alert's. Nodes only a
 *   neighbour witnessed are drawn faded, the legend says why, and the side
 *   panel says it again in words.
 * * The window is stated, not implied. ±24h by default, and the selector is
 *   here rather than only in the address bar.
 * * What is missing is on the page. How many alerts were in the window, how
 *   many were read, how many events the investigation folded in, and whether
 *   the clock that window was anchored on agreed with the host's.
 *
 * The drawing itself is `EntityGraph`, shared with the case graph.
 */

import React, { useEffect, useMemo, useState } from "react";

import EntityGraph, { type GraphSubject } from "@/components/detections/EntityGraph";
import {
  getRunCorrelationGraph,
  type CorrelationGraph as CorrelationGraphData,
  type CorrelationScope,
} from "@/lib/api";

/** The windows offered. 24h is the default the endpoint opens on; 72 is there
 *  because an incident that spans two working days is common and 24 cuts it in
 *  half without saying so. */
const WINDOWS = [1, 6, 24, 72] as const;

export default function CorrelationGraph({ runId }: { runId: string }) {
  const [hours, setHours] = useState<number>(24);
  const [scope, setScope] = useState<CorrelationScope>("all");
  const [data, setData] = useState<CorrelationGraphData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    void (async () => {
      try {
        const graph = await getRunCorrelationGraph(runId, { hours, scope });
        if (!cancelled) setData(graph);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Could not draw this alert.");
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [runId, hours, scope]);

  const subject = useMemo<GraphSubject>(() => {
    const host = data?.anchor?.host || "alert";
    const day = data?.anchor?.at ? data.anchor.at.slice(0, 10) : "undated";
    return {
      noun: "window",
      chainPreamble: "Around this alert the chain runs",
      exportBase: `correlation-${host.toLowerCase()}-${day}`,
      stampLabel:
        `${host} · ${day} · ` +
        (scope === "alert" ? "this alert only" : `${hours}h either side`),
    };
  }, [data, hours, scope]);

  const controls = (
    <>
      <Switch
        options={WINDOWS.map((h) => ({ value: h, label: `${h}h` }))}
        value={hours}
        onChange={setHours}
        title="How far either side of this alert to look for related alerts"
      />
      <Switch
        options={[
          { value: "all" as const, label: "with neighbours" },
          { value: "alert" as const, label: "this alert only" },
        ]}
        value={scope}
        onChange={setScope}
        title="Whether to draw the alerts around this one on the same host"
      />
      <span style={{ width: 12 }} />
    </>
  );

  if (error) {
    return <Note tone="var(--status-critical)">{error}</Note>;
  }
  if (loading && !data) {
    return <Note>Drawing…</Note>;
  }
  if (!data) {
    return <Note>Nothing to draw for this alert.</Note>;
  }

  return (
    <div style={{ display: "grid", gap: 12, opacity: loading ? 0.6 : 1 }}>
      <Header data={data} />
      {data.nodes.length ? (
        <EntityGraph
          data={data}
          subject={subject}
          banners={correlationBanners(data)}
          controls={controls}
          footer={<RelatedAlerts data={data} />}
          // One alert's graph is one host by construction, so a band around
          // nearly every node is a box that says nothing.
          bands={false}
        />
      ) : (
        <div style={{ display: "grid", gap: 10 }}>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            {controls}
          </div>
          <Note>
            {data.note ||
              "Nothing could be read from this alert, so there is nothing to draw. " +
                "That is a statement about what this platform can parse from its " +
                "source, not a finding that nothing happened."}
          </Note>
        </div>
      )}
    </div>
  );
}

/** What the picture is of, before anyone reads the picture. */
function Header({ data }: { data: CorrelationGraphData }) {
  const { anchor, coverage, investigation } = data;
  const anchorNodes = data.nodes.filter((n) => n.anchor !== false).length;
  const chips: Array<{ label: string; value: string; title?: string }> = [
    { label: "drawn", value: `${data.nodes.length} nodes · ${data.edges.length} links` },
    {
      label: "this alert",
      value: `${anchorNodes} of ${data.nodes.length}`,
      title:
        "Entities the alert you are looking at witnessed. The rest are from " +
        "other alerts on this host and are drawn faded.",
    },
    {
      label: "corroborated",
      value: `${data.integrity?.nodes_corroborated ?? 0}`,
      title: "Observed in a sensor field, rather than parsed from text or inferred.",
    },
    {
      label: "claimed",
      value: `${data.integrity?.nodes_claimed ?? 0}`,
      title:
        "Parsed from command-line text, or asserted by the detection rule. " +
        "Drawn dashed, and never counted as a finding.",
    },
    {
      label: "stored alerts read",
      value:
        coverage?.not_read
          ? `${coverage.alerts_read} of ${(coverage.same_host_considered ?? 0) + 1}`
          : `${coverage?.alerts_read ?? 1}`,
      title: "Alerts on this host inside the window that went into the drawing.",
    },
  ];
  // Counted apart from the alerts, because they are different evidence: an
  // alert is what fired, a retrieved event is what this platform went and
  // fetched around it.
  if (investigation?.events_read != null) {
    chips.push({
      label: "events from the investigation",
      value: `+${investigation.events_read}${investigation.truncated ? "+" : ""}`,
      title:
        "Retrieved SIEM events the extractor read into this graph alongside the " +
        "alert itself. A trailing + means the retrieval hit its cap, so the " +
        "number is a floor, not the window's total.",
    });
  }
  if (anchor.severity != null) {
    chips.push({
      label: "alert severity",
      value: `${anchor.severity}/100`,
      title: "As the alert's own source states it, normalised to 0-100.",
    });
  }

  return (
    <div style={{ display: "grid", gap: 8 }}>
      <div style={{ fontSize: 13 }}>
        <strong>{anchor.host || "unknown host"}</strong>
        {anchor.account ? (
          <span style={{ color: "var(--text-muted)" }}> · {anchor.account}</span>
        ) : null}
        {anchor.at ? (
          <span style={{ color: "var(--text-muted)" }}>
            {" "}
            · {anchor.at.slice(0, 16).replace("T", " ")} UTC
          </span>
        ) : null}
      </div>
      {anchor.detection ? (
        <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{anchor.detection}</div>
      ) : null}
      <div style={{ display: "flex", gap: 14, flexWrap: "wrap", fontSize: 11 }}>
        {chips.map((chip) => (
          <span key={chip.label} title={chip.title} style={{ color: "var(--text-muted)" }}>
            {chip.label}{" "}
            <strong style={{ color: "var(--text, inherit)" }}>{chip.value}</strong>
          </span>
        ))}
      </div>
    </div>
  );
}

/** Rows about this window rather than about the drawing. */
export function correlationBanners(
  data: CorrelationGraphData,
): Array<{ tone: string; text: string }> {
  const rows: Array<{ tone: string; text: string }> = [];
  const window = data.investigation;

  // The window the retrieved events came from was anchored on a clock that
  // the host disagreed with. 2.9% of runs skew past their own window, and a
  // graph built on the wrong two hours looks exactly like one built on the
  // right two.
  if (window?.host_clock_skewed && window.host_clock_skew_seconds != null) {
    const minutes = Math.round(window.host_clock_skew_seconds / 60);
    rows.push({
      tone: "#F59F00",
      text:
        `The host's own clock and the time this alert was recorded are ${minutes} ` +
        `minutes apart. The events folded in here were retrieved around the ` +
        `recorded time, which is what the log store is indexed by.`,
    });
  }

  if (data.scope === "alert") {
    rows.push({
      tone: "#4C6EF5",
      text:
        "Only this alert's own observations are drawn. Switch to “with " +
        "neighbours” to see what else on this host touched the same entities.",
    });
  } else if (!data.related.length) {
    rows.push({
      tone: "#868E96",
      text:
        `No other alert on this host falls inside ${data.window_hours}h either ` +
        `side of this one, so the drawing is this alert alone. Widening the ` +
        `window is the next thing to try.`,
    });
  }

  if (window && window.events_read == null) {
    rows.push({
      tone: "#868E96",
      text:
        "No log context was collected for this alert, so the graph is drawn " +
        "from the alert body alone. That is a gap in retrieval, not a quiet host.",
    });
  }
  return rows;
}

/** The alerts the drawing was made from, and the ones it left out. */
function RelatedAlerts({ data }: { data: CorrelationGraphData }) {
  if (!data.related.length) return null;
  const left = data.coverage?.not_read || 0;
  return (
    <details style={{ fontSize: 12 }}>
      <summary style={{ cursor: "pointer", color: "var(--text-muted)" }}>
        {data.related.length} other alert{data.related.length === 1 ? "" : "s"} on this
        host went into this drawing
        {left ? `, and ${left} did not` : ""}
      </summary>
      <table style={{ marginTop: 8, borderCollapse: "collapse", width: "100%" }}>
        <tbody>
          {data.related.map((row) => (
            <tr key={row.run_id} style={{ color: "var(--text-muted)" }}>
              <td style={{ padding: "2px 8px 2px 0", whiteSpace: "nowrap" }}>
                {row.at ? row.at.slice(0, 16).replace("T", " ") : "—"}
              </td>
              <td style={{ padding: "2px 8px 2px 0", whiteSpace: "nowrap" }}>
                {row.severity == null ? (
                  <span title="This alert's source states no severity. A gap in coverage, not a quiet alert.">
                    unrated
                  </span>
                ) : (
                  `${row.severity}/100`
                )}
              </td>
              <td style={{ padding: "2px 8px 2px 0" }}>
                <a
                  href={`/alert-investigations/${row.run_id}`}
                  style={{ color: "var(--accent)" }}
                >
                  {row.detection || row.rule_id || row.run_id.slice(0, 8)}
                </a>
              </td>
              <td style={{ padding: "2px 0" }}>{row.verdict || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {left ? (
        <div style={{ marginTop: 6, color: "var(--text-subtle)" }}>
          {left} further alert{left === 1 ? "" : "s"} in this window
          {left === 1 ? " was" : " were"} not read: the most severe are taken first
          and the read stops at its budget.
        </div>
      ) : null}
    </details>
  );
}

function Switch<T extends string | number>({
  options,
  value,
  onChange,
  title,
}: {
  options: Array<{ value: T; label: string }>;
  value: T;
  onChange: (next: T) => void;
  title: string;
}) {
  return (
    <span style={{ display: "inline-flex", gap: 4 }} title={title}>
      {options.map((option) => (
        <button
          key={String(option.value)}
          onClick={() => onChange(option.value)}
          aria-pressed={option.value === value}
          style={{
            fontSize: 11,
            padding: "4px 10px",
            borderRadius: 999,
            border: "1px solid var(--border)",
            cursor: "pointer",
            background: option.value === value ? "var(--accent)" : "transparent",
            color: option.value === value ? "#fff" : "var(--text-muted)",
          }}
        >
          {option.label}
        </button>
      ))}
    </span>
  );
}

function Note({ children, tone }: { children: React.ReactNode; tone?: string }) {
  return (
    <div
      style={{
        fontSize: 12,
        lineHeight: 1.6,
        maxWidth: 620,
        color: tone || "var(--text-muted)",
      }}
    >
      {children}
    </div>
  );
}
