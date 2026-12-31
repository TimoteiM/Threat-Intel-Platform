"use client";

/**
 * The correlation graph for one alert investigation.
 *
 * A sibling of the report page rather than a panel inside the run page: the
 * drawing wants the width, goes fullscreen, and is the kind of thing an
 * analyst keeps open in its own tab beside the report.
 *
 * Cytoscape and its two layout engines are a large bundle and nothing else on
 * the alert pages needs them, so the component is loaded on demand.
 */

import React from "react";
import dynamic from "next/dynamic";
import { useParams, useRouter } from "next/navigation";

import PageHero from "@/components/ui/PageHero";

const CorrelationGraph = dynamic(() => import("@/components/report/CorrelationGraph"), {
  ssr: false,
  loading: () => (
    <div style={{ fontSize: 12, color: "var(--text-muted)" }}>Loading the graph…</div>
  ),
});

export default function CorrelationGraphPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const runId = String(params?.id || "");

  return (
    <div style={{ display: "grid", gap: 18 }}>
      <PageHero
        title="Correlation graph"
        description={
          "What this alert touched, drawn with the alerts around it on the same host. " +
          "Entities are the nodes and alerts are witnesses on them, so two observations " +
          "of one binary are one node. Dashed means claimed — parsed from text or " +
          "asserted by a rule, not observed in a sensor field — and faded means a " +
          "neighbouring alert saw it rather than this one."
        }
        tone="info"
        actions={
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button
              onClick={() => router.push(`/alert-investigations/${runId}`)}
              style={buttonStyle}
            >
              Back to run
            </button>
            <button
              onClick={() => router.push(`/alert-investigations/${runId}/report`)}
              style={buttonStyle}
            >
              Report
            </button>
          </div>
        }
      />
      {runId ? <CorrelationGraph runId={runId} /> : null}
    </div>
  );
}

const buttonStyle: React.CSSProperties = {
  padding: "7px 14px",
  borderRadius: 8,
  border: "1px solid var(--border)",
  background: "var(--bg-elevated)",
  color: "var(--text-secondary)",
  fontSize: 11,
  fontWeight: 600,
  fontFamily: "var(--font-sans)",
  cursor: "pointer",
};
