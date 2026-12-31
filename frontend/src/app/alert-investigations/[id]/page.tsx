"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import { useParams, useRouter } from "next/navigation";

import AnalystFeedbackControl from "@/components/shared/AnalystFeedbackControl";
import ConsoleModule from "@/components/ui/ConsoleModule";
import AnalystVerdictControl from "@/components/report/AnalystVerdictControl";
import EndpointEventCard from "@/components/report/EndpointEventCard";
import { AlertLogContext } from "@/components/report/AlertLogContext";
import DeepInvestigationPanel from "@/components/report/DeepInvestigationPanel";
import FalconHostPanel from "@/components/report/FalconHostPanel";
import InvestigationChain from "@/components/report/InvestigationChain";
import { AlertLogView } from "@/components/report/AlertLogView";
import IndicatorSummaryCard from "@/components/report/IndicatorSummaryCard";
import MarkdownReport from "@/components/report/MarkdownReport";
import ModelContextPanel from "@/components/report/ModelContextPanel";
import AnalysisLoopPanel from "@/components/report/AnalysisLoopPanel";
import PageHero from "@/components/ui/PageHero";
import { MenuItem, OverflowMenu } from "@/components/ui/Primitives";
import { alertInvestigationExportUrl, cancelAlertInvestigation, createAlertExclusion, deleteAlertInvestigation, getAlertInvestigation, getRunCase, getSuppressionCandidate, sandboxAlertIndicators, type AlertExportFormat, getAlertLogContext } from "@/lib/api";
import type {
  AlertAIReport,
  AlertEndpointEventReport,
  AlertFinding,
  AlertIndicatorReport,
  AlertInvestigationRun,
  AlertReport,
  CorrelatedCase,
  SuppressionCandidate,
} from "@/lib/types";

const ACTIVE_STATUSES = ["queued", "processing", "running"];

const VERDICT_COLORS: Record<string, string> = {
  malicious: "#f07050",
  suspicious: "#f0a050",
  benign: "#2ecc71",
  inconclusive: "#94a3b8",
  not_investigated: "#64748b",
};

function verdictColor(verdict?: string | null): string {
  return VERDICT_COLORS[String(verdict || "").toLowerCase()] || "#94a3b8";
}

function riskColor(score: number): string {
  if (score >= 70) return "#f07050";
  if (score >= 35) return "#f0a050";
  return "#2ecc71";
}

export default function AlertInvestigationDetailPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const runId = String(params?.id || "");

  const [run, setRun] = useState<AlertInvestigationRun | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [copied, setCopied] = useState(false);
  const [urlCopied, setUrlCopied] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [sandboxPicks, setSandboxPicks] = useState<Record<string, boolean>>({});
  const [sandboxing, setSandboxing] = useState(false);
  const [sandboxNote, setSandboxNote] = useState<{ tone: "ok" | "error"; text: string } | null>(null);

  const load = useCallback(async () => {
    const data = await getAlertInvestigation(runId);
    setRun(data);
    setLoading(false);
    return data;
  }, [runId]);

  useEffect(() => {
    if (!runId) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const poll = async () => {
      try {
        const data = await load();
        if (cancelled) return;
        // Keep polling while the run itself is active *or* a spawned
        // investigation is still going — each read hydrates the finished ones.
        const waitingOnInvestigation = (data.indicator_reports || []).some(
          (report) => report.status === "investigating",
        );
        // The loop publishes a stage at a time, so while it is running the
        // page must keep reading even though one poll already returned a
        // payload — otherwise the first snapshot freezes on screen and the
        // work looks stalled. Faster than the run poll because a stage lands
        // every few seconds and this is the only thing moving.
        const loopRunning = String(data.analysis_loop?.status) === "running";
        if (
          ACTIVE_STATUSES.includes(String(data.status)) ||
          waitingOnInvestigation ||
          loopRunning
        ) {
          timer = setTimeout(
            poll,
            loopRunning ? 2000 : waitingOnInvestigation ? 8000 : 4000,
          );
        }
      } catch (e: any) {
        if (cancelled) return;
        setError(e?.message || "Failed to load the alert investigation");
        setLoading(false);
      }
    };

    poll();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [runId, load]);

  const reports: AlertIndicatorReport[] = useMemo(
    () => run?.indicator_reports || [],
    [run],
  );
  const eventReports: AlertEndpointEventReport[] = useMemo(
    () => run?.event_reports || [],
    [run],
  );
  const aiReport: AlertAIReport | null = run?.ai_report || null;

  // ANY.RUN is deliberately not run automatically on this path: one pasted
  // alert can carry dozens of URLs, each detonation spends a licence request,
  // and they queue one at a time. The analyst picks the few worth it.
  // Only concluded indicators are offered — re-running a collector underneath a
  // live pipeline races its own evidence write.
  const sandboxable = useMemo(
    () =>
      reports
        .map((report) => ({
          id: String(
            report.investigation?.investigation_id ||
              report.prior_investigation?.investigation_id ||
              "",
          ),
          value: report.indicator.value,
          type: String(report.indicator.observable_type || report.indicator.type || ""),
          status: report.status,
        }))
        .filter(
          (item) =>
            item.id &&
            item.status !== "investigating" &&
            ["url", "domain", "hash", "file"].includes(item.type),
        ),
    [reports],
  );

  const pickedIds = useMemo(
    () => sandboxable.filter((item) => sandboxPicks[item.id]).map((item) => item.id),
    [sandboxable, sandboxPicks],
  );

  const submitSandbox = useCallback(async () => {
    if (!pickedIds.length) return;
    setSandboxing(true);
    setSandboxNote(null);
    try {
      const result = await sandboxAlertIndicators(runId, pickedIds);
      const minutes = Math.max(1, Math.round(result.estimated_seconds / 60));
      const skipped = result.rejected.length
        ? ` ${result.rejected.length} could not be queued (${result.rejected
            .map((r) => r.reason.replace(/_/g, " "))
            .join(", ")}).`
        : "";
      setSandboxNote({
        tone: "ok",
        text:
          `${result.queued.length} indicator(s) queued for detonation — about ${minutes} minute(s), ` +
          `since the sandbox runs one at a time. Verdicts update on each investigation as they land.` +
          skipped,
      });
      setSandboxPicks({});
    } catch (err: any) {
      setSandboxNote({ tone: "error", text: err?.message || "Could not queue the sandbox run." });
    } finally {
      setSandboxing(false);
    }
  }, [pickedIds, runId]);
  // The exported list is the integration contract: AI analysis first, then one
  // report per indicator.
  const exportList: AlertReport[] = useMemo(
    () => run?.reports || [...(aiReport ? [aiReport] : []), ...reports],
    [run, aiReport, reports],
  );
  const resolvedIdentifiers = useMemo(
    () => parseResolvedIdentifiers(aiReport?.report_markdown || ""),
    [aiReport],
  );
  const isActive = ACTIVE_STATUSES.includes(String(run?.status));

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(exportList, null, 2));
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      /* clipboard unavailable — the download button still works */
    }
  };

  // Downloads come from the export endpoint, so the file an analyst saves is
  // byte-for-byte what another platform pulls from the API.
  // "Is this alert part of something bigger" is the question a single alert
  // cannot answer about itself, and the one that changes what an analyst does.
  const [runCase, setRunCase] = useState<CorrelatedCase | null>(null);
  const [suppressOpen, setSuppressOpen] = useState(false);
  const [suppressNote, setSuppressNote] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    getRunCase(runId)
      .then((data) => !cancelled && setRunCase(data.case))
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [runId]);

  const handleDownload = (format: AlertExportFormat = "reports") => {
    const link = document.createElement("a");
    link.href = alertInvestigationExportUrl(runId, { format });
    link.click();
  };

  const handleCopyExportUrl = async () => {
    try {
      await navigator.clipboard.writeText(
        alertInvestigationExportUrl(runId, { format: "reports", download: false, absolute: true }),
      );
      setUrlCopied(true);
      setTimeout(() => setUrlCopied(false), 2000);
    } catch {
      /* clipboard unavailable — the download buttons still work */
    }
  };

  const handleDelete = async () => {
    // Every investigation this run started goes with it — say so before asking.
    const spawned = reports.filter((report) => !!report.investigation).length;
    const consequence = spawned
      ? `\n\nThis also deletes the ${spawned} investigation${spawned === 1 ? "" : "s"} this run started, ` +
        "with their reports and evidence. Investigations it reused, or that another alert run also " +
        "references, are kept."
      : "";
    if (!window.confirm(`Delete "${run?.title || runId}"?${consequence}`)) return;

    setDeleting(true);
    try {
      const result = await deleteAlertInvestigation(runId);
      if (result?.kept_investigations?.length) {
        alert(
          `Run deleted. ${result.kept_investigations.length} investigation(s) were kept because ` +
            "another alert run still references them.",
        );
      }
      router.push("/alert-investigations");
    } catch (e: any) {
      alert(`Failed to delete: ${e?.message || e}`);
      setDeleting(false);
    }
  };

  const handleCancel = async () => {
    try {
      await cancelAlertInvestigation(runId);
      await load();
    } catch (e: any) {
      alert(`Failed to cancel: ${e?.message || e}`);
    }
  };

  if (loading) {
    return <div style={{ padding: 40, color: "var(--text-dim)", fontFamily: "var(--font-sans)" }}>Loading alert investigation…</div>;
  }

  if (error || !run) {
    return (
      <div style={{ padding: 40 }}>
        <div style={{ color: "#f07050", fontFamily: "var(--font-sans)", marginBottom: 12 }}>
          {error || "Alert investigation not found"}
        </div>
        <button onClick={() => router.push("/alert-investigations")} style={secondaryButtonStyle}>
          Back to alert investigations
        </button>
      </div>
    );
  }

  const summary = run.summary;
  const counts = summary?.classification_counts || {};

  return (
    <div style={{ display: "grid", gap: 18, paddingBottom: 56 }}>
      {runCase && <CaseBanner runCase={runCase} currentRunId={runId} />}
      <LogContextSection runId={runId} onReanalysed={() => void load()} />
      {suppressOpen && (
        <SuppressDialog
          runId={runId}
          onClose={() => setSuppressOpen(false)}
          onDone={(message) => {
            setSuppressNote(message);
            setSuppressOpen(false);
          }}
        />
      )}
      {suppressNote && (
        <div
          role="status"
          style={{
            padding: "10px 14px", borderRadius: 10, fontSize: 12,
            border: "1px solid rgba(46, 204, 113, 0.35)",
            background: "rgba(46, 204, 113, 0.08)", color: "var(--text)",
          }}
        >
          {suppressNote}
        </div>
      )}
      <PageHero
        title={run.title}
        description={
          isActive
            ? "Extracting indicators and running them through the collectors — this page refreshes automatically."
            : `${summary?.indicators_investigated ?? 0} of ${summary?.indicators_total ?? run.indicator_count} indicator(s) investigated.`
        }
        tone={
          run.overall_verdict === "malicious"
            ? "danger"
            : run.overall_verdict === "suspicious"
              ? "warning"
              : run.status === "failed"
                ? "danger"
                : "info"
        }
        status={
          <span
            style={{
              fontSize: 11,
              fontFamily: "var(--font-mono)",
              letterSpacing: "0.05em",
              textTransform: "uppercase",
              color: isActive ? "#f0a050" : verdictColor(run.overall_verdict),
            }}
          >
            {isActive ? run.status : run.overall_verdict || run.status}
          </span>
        }
        stats={
          <div style={{ display: "flex", gap: 22, flexWrap: "wrap" }}>
            <HeroStat label="Indicators" value={String(summary?.indicators_total ?? run.indicator_count)} />
            <HeroStat label="Malicious" value={String(counts.malicious ?? 0)} color="#f07050" />
            <HeroStat label="Suspicious" value={String(counts.suspicious ?? 0)} color="#f0a050" />
            <HeroStat label="Benign" value={String(counts.benign ?? 0)} color="#2ecc71" />
            <HeroStat
              label="Highest risk"
              value={String(summary?.highest_risk_score ?? 0)}
              color={riskColor(summary?.highest_risk_score ?? 0)}
            />
          </div>
        }
        actions={
          /* Was eight equally-weighted buttons, five of them export variants.
             Now: read the report, and everything else under one control. */
          <div style={{ display: "flex", gap: "var(--space-2)", flexWrap: "wrap" }}>
            {isActive && (
              <button onClick={handleCancel} style={secondaryButtonStyle}>
                Cancel run
              </button>
            )}
            {exportList.length > 0 && (
              <button
                onClick={() => router.push(`/alert-investigations/${runId}/report`)}
                title="See the report-ready export rendered — domain reports and the other IOCs, exactly as the API serves them"
                style={{ ...secondaryButtonStyle, borderColor: "var(--accent)", color: "var(--accent)" }}
              >
                Preview report
              </button>
            )}
            {/* Not behind `exportList.length`: the graph is drawn from the
                materialised entity rows, which exist for 28,588 of the 29,395
                completed runs — including runs that produced no report at
                all, where the picture is the only thing there is to read. */}
            <button
              onClick={() => router.push(`/alert-investigations/${runId}/correlation-graph`)}
              title="What this alert touched, drawn with the alerts around it on the same host — entities as nodes, with claimed and corroborated kept apart"
              style={{ ...secondaryButtonStyle, borderColor: "var(--accent)", color: "var(--accent)" }}
            >
              Correlation graph
            </button>
            <button
              onClick={() => setSuppressOpen(true)}
              title="Stop spending collectors on this shape of alert. The run is still recorded and still counts towards correlation — only the lookups are skipped."
              style={{ ...secondaryButtonStyle, borderColor: "var(--status-warning)", color: "var(--status-warning)" }}
            >
              Suppress
            </button>
            <OverflowMenu label="Export and run actions">
              {(close) => (
                <>
                  {exportList.length > 0 && (
                    <>
                      <MenuItem onClick={() => { close(); handleCopy(); }}>
                        {copied ? "Copied" : `Copy JSON list (${exportList.length})`}
                      </MenuItem>
                      <MenuItem
                        title="The integration contract: [AI report, one report per indicator]"
                        onClick={() => { close(); handleDownload("reports"); }}
                      >
                        Download JSON list
                      </MenuItem>
                      <MenuItem
                        title="Report-ready: [executive summary, indicator + soc_report] — the same data model our SOC PDF renders, without the raw collector dumps"
                        onClick={() => { close(); handleDownload("report"); }}
                      >
                        Download report list
                      </MenuItem>
                      <MenuItem
                        title="Everything, including every collector's raw output. Megabytes per domain."
                        onClick={() => { close(); handleDownload("full"); }}
                      >
                        Download raw evidence list
                      </MenuItem>
                      <MenuItem
                        title="Give this URL to the reporting platform — one GET returns the JSON list"
                        onClick={() => { close(); handleCopyExportUrl(); }}
                      >
                        {urlCopied ? "URL copied" : "Copy export URL"}
                      </MenuItem>
                    </>
                  )}
                  <MenuItem
                    danger
                    disabled={deleting}
                    title="Delete this run and the investigations it started"
                    onClick={() => { close(); handleDelete(); }}
                  >
                    {deleting ? "Deleting…" : "Delete run"}
                  </MenuItem>
                </>
              )}
            </OverflowMenu>
          </div>
        }
      />

      {run.error && (
        <ConsoleModule title="Run error" tone="danger" compact>
          <div style={{ fontSize: 12, color: "#f5a48f", fontFamily: "var(--font-mono)" }}>{run.error}</div>
        </ConsoleModule>
      )}

      {/* The loop, above everything it produced. Mounted outside the
          `ai_report` block on purpose: while the run is active there is no
          report yet, and this is the whole of what the analyst has to look at
          during the wait. It stays afterwards as the record of how the
          verdict was reached. */}
      <AnalysisLoopPanel loop={run.analysis_loop} runActive={isActive} runStatus={run.status} />

      {/* Asked once the run has an answer to judge — measuring the decision
          engine is impossible without the analyst's call on it. */}
      {!isActive && <AnalystFeedbackControl subjectType="alert_run" subjectId={runId} compact />}

      {run.alert_body && (
        <ConsoleModule
          title="Was this right?"
          description="Recorded against this alert and used by the platform accuracy report."
          compact
        >
          <AnalystVerdictControl subjectType="alert_run" subjectId={runId} />
        </ConsoleModule>
      )}

      {run && (
        <ConsoleModule
          title="Alert body"
          description={
            run.extraction
              ? `${run.extraction.total} indicator(s) extracted from ${run.extraction.characters} characters`
              : undefined
          }
          compact
        >
          <pre
            style={{
              margin: 0,
              maxHeight: 220,
              overflow: "auto",
              fontSize: 11.5,
              lineHeight: 1.6,
              color: "var(--text-secondary)",
              fontFamily: "var(--font-mono)",
              whiteSpace: "pre-wrap",
              wordBreak: "break-word",
            }}
          >
            {run.alert_body}
          </pre>
        </ConsoleModule>
      )}

      {aiReport && (
        <ConsoleModule
          title="AI assistant analysis"
          description={
            // Stamped. An interpretation that has been superseded otherwise
            // looks exactly like one that has not, and the only way to tell was
            // to have memorised the previous wording.
            [
              "The raw alert body was sanitised and analysed by the AI assistant — identifiers were tokenised before the model saw them and restored afterwards.",
              aiReport?.completed_at
                ? `Written ${new Date(aiReport.completed_at).toLocaleString()}.`
                : "",
              // Both numbers, always. "8 log events were in its context" and
              // "8 of 842 retrieved were in its context" support very
              // different levels of confidence in the report below, and the
              // first was the only one on offer.
              (aiReport?.log_selection?.sent_refs?.length ?? 0) > 0
                ? `${aiReport?.log_selection?.sent_refs?.length} of ${(
                    aiReport?.log_selection?.events_found ?? 0
                  ).toLocaleString()} retrieved SIEM log event(s) were in its context.`
                : (aiReport?.log_selection?.events_found ?? 0) > 0
                  ? `Alert body only — none of the ${(
                      aiReport?.log_selection?.events_found ?? 0
                    ).toLocaleString()} retrieved log events were sent.`
                  : "Alert body only — no log events were sent.",
            ]
              .filter(Boolean)
              .join(" ")
          }
          tone={aiReport.status === "failed" ? "danger" : "info"}
          actions={
            aiReport.assistant_session_id ? (
              <a
                href={`/assistant?session=${aiReport.assistant_session_id}`}
                style={{ ...secondaryButtonStyle, textDecoration: "none", display: "inline-block" }}
              >
                Open in AI Assistant
              </a>
            ) : undefined
          }
        >
          {aiReport.status === "failed" ? (
            <div style={{ fontSize: 12, color: "#f5a48f", fontFamily: "var(--font-mono)" }}>
              {aiReport.error || "The AI assistant could not analyse this alert."}
            </div>
          ) : (
            <>
              {/* Rendered, not shown as source. The sectioned format carries
                  headings and tables, and inside a `<pre>` an analyst reads
                  `## 4. Chronology` and `|---|---|` as literal characters —
                  which would make the longer report harder to read than the
                  short one it replaced. */}
              <div style={{ maxHeight: 620, overflow: "auto" }}>
                {stripResolvedIdentifiers(aiReport.report_markdown || "").trim() ? (
                  <MarkdownReport
                    markdown={stripResolvedIdentifiers(aiReport.report_markdown || "")}
                  />
                ) : (
                  <div style={{ fontSize: 12, color: "var(--text-dim)" }}>
                    No report content returned.
                  </div>
                )}
              </div>

              {/* The backend appends a token→value table to the markdown; render
                  it as rows instead of raw pipes (same treatment as the AI
                  Assistant workspace). The full markdown stays in the export. */}
              {resolvedIdentifiers.length > 0 && (
                <div style={{ display: "grid", gap: 5, marginTop: 12 }}>
                  <div style={sectionLabelStyle}>Values redacted before AI analysis</div>
                  {resolvedIdentifiers.map((row) => (
                    <div key={row.token} style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                      <span style={{ ...metaChipStyle, color: "#f0a050", borderColor: "rgba(240,160,80,0.3)" }}>
                        {row.token}
                      </span>
                      <span style={{ fontSize: 10.5, color: "var(--text-muted)", fontFamily: "var(--font-sans)" }}>
                        {row.category}
                      </span>
                      <span style={{ ...metaChipStyle, color: "var(--accent)", borderColor: "rgba(79,110,247,0.3)" }}>
                        {row.value}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {/* What the model had to work from. The report above says what
                  it concluded; without this an analyst cannot tell whether
                  that rests on 8 log events or on the alert body alone. */}
              <div style={{ marginTop: 16 }}>
                <div style={{ ...sectionLabelStyle, marginBottom: 8 }}>
                  What the model was given
                </div>
                <ModelContextPanel report={aiReport} />
              </div>

              {/* Numeric counts only. `sanitization_summary` also carries the
                  unresolved-placeholder list, which is not a redaction count
                  and would render as "…,… tokens_unresolved redacted"; the
                  panel above states it properly. */}
              {aiReport.sanitization_summary &&
                Object.entries(aiReport.sanitization_summary).filter(
                  ([label, count]) =>
                    typeof count === "number" &&
                    count > 0 &&
                    label !== "tokens_written",
                ).length > 0 && (
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 12 }}>
                    {Object.entries(aiReport.sanitization_summary)
                      .filter(
                        ([label, count]) =>
                          typeof count === "number" &&
                          count > 0 &&
                          label !== "tokens_written",
                      )
                      .map(([label, count]) => (
                        <span key={label} style={metaChipStyle}>
                          {count as number} {label} redacted
                        </span>
                      ))}
                  </div>
                )}
            </>
          )}
        </ConsoleModule>
      )}

      {/* The gathering stage. Placed above "what the sources found" because it
          answers a different question: that section reports what the threat
          feeds say about the indicators, this one reports what the client's
          own estate says about the host and the account. */}
      <ConsoleModule
        title="Queries run against the estate"
        description="A short series of questions asked of this client's log store about the host and the account this alert names — each one recorded with why it was asked and what answered. Run on demand, because it costs real queries."
        tone="info"
      >
        <DeepInvestigationPanel runId={String(runId)} />
      </ConsoleModule>

      {run.indicator_summary?.indicators?.length ? (
        <ConsoleModule
          title="What the sources found"
          description="Facts from the collectors — detections, the file a hash refers to, signatures, feed listings. The AI narrative above reads the alert text only."
          tone={run.overall_verdict === "malicious" ? "danger" : run.overall_verdict === "suspicious" ? "warning" : "info"}
        >
          <IndicatorSummaryCard summary={run.indicator_summary} />
        </ConsoleModule>
      ) : null}

      {eventReports.length > 0 && (
        <ConsoleModule
          title="Endpoint events"
          eyebrow={`${eventReports.length} event${eventReports.length === 1 ? "" : "s"} parsed from the alert body`}
          description="Sysmon/EDR process telemetry, scored on behaviour — what ran, as whom, under which parent."
          tone={
            eventReports.some((report) => report.verdict?.classification === "malicious")
              ? "danger"
              : eventReports.some((report) => report.verdict?.classification === "suspicious")
                ? "warning"
                : "info"
          }
        >
          <div style={{ display: "grid", gap: 10 }}>
            {eventReports.map((report, index) => (
              <EndpointEventCard key={`${report.event?.process_guid || index}`} report={report} />
            ))}
          </div>
        </ConsoleModule>
      )}

      <ConsoleModule
        title="Indicator reports"
        eyebrow={`${reports.length} JSON report${reports.length === 1 ? "" : "s"}`}
        description="One self-contained JSON report per extracted indicator — these follow the AI report in the exported list."
      >
        {sandboxable.length > 0 && <SandboxBar
          candidates={sandboxable}
          picked={pickedIds}
          busy={sandboxing}
          note={sandboxNote}
          onToggleAll={(on) =>
            setSandboxPicks(on ? Object.fromEntries(sandboxable.map((i) => [i.id, true])) : {})
          }
          onSubmit={submitSandbox}
        />}
        {reports.length === 0 ? (
          <div style={{ fontSize: 12, color: "var(--text-dim)", fontFamily: "var(--font-sans)" }}>
            {isActive ? "Collectors are still running…" : "No indicator reports were produced."}
          </div>
        ) : (
          <div style={{ display: "grid", gap: 10 }}>
            {reports.map((report, index) => {
              const key = `${report.indicator.type}:${report.indicator.value}:${index}`;
              const isOpen = !!expanded[key];
              const classification = report.verdict?.classification || "inconclusive";
              const sandboxId = String(
                report.investigation?.investigation_id ||
                  report.prior_investigation?.investigation_id ||
                  "",
              );
              const canSandbox = sandboxable.some((item) => item.id === sandboxId);
              return (
                <div
                  key={key}
                  style={{
                    border: "1px solid var(--panel-divider-strong)",
                    borderRadius: 14,
                    background: "var(--bg-elevated)",
                    overflow: "hidden",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 12,
                      padding: "12px 14px",
                      borderLeft: `3px solid ${verdictColor(classification)}`,
                      flexWrap: "wrap",
                    }}
                  >
                    {canSandbox ? (
                      <input
                        type="checkbox"
                        checked={!!sandboxPicks[sandboxId]}
                        onChange={(event) =>
                          setSandboxPicks((prev) => ({ ...prev, [sandboxId]: event.target.checked }))
                        }
                        aria-label={`Select ${report.indicator.value} for sandbox detonation`}
                        style={{ accentColor: "var(--accent)", width: 15, height: 15, cursor: "pointer" }}
                      />
                    ) : (
                      // Kept in the layout so every row's type badge starts at
                      // the same x — a ragged left edge is worse than a gap.
                      <span style={{ width: 15, flexShrink: 0 }} aria-hidden="true" />
                    )}
                    <span style={typeBadgeStyle}>{report.indicator.type}</span>
                    <span
                      style={{
                        flex: 1,
                        minWidth: 220,
                        fontFamily: "var(--font-mono)",
                        fontSize: 12.5,
                        color: "var(--text)",
                        overflowWrap: "anywhere",
                      }}
                    >
                      {report.indicator.value}
                    </span>

                    {report.investigation && (
                      <a
                        href={report.investigation.url || `/investigations/${report.investigation.investigation_id}`}
                        title={
                          report.status === "investigating"
                            ? `Full investigation running (${report.investigation.state}) — this report fills in when it concludes`
                            : "Opens the full investigation this verdict came from"
                        }
                        style={{
                          fontSize: 9.5,
                          fontWeight: 700,
                          letterSpacing: "0.04em",
                          textTransform: "uppercase",
                          padding: "2px 7px",
                          borderRadius: 20,
                          background:
                            report.status === "investigating" ? "rgba(240,160,80,0.14)" : "rgba(79,110,247,0.14)",
                          color: report.status === "investigating" ? "#f0a050" : "#4f6ef7",
                          fontFamily: "var(--font-sans)",
                          textDecoration: "none",
                        }}
                      >
                        {report.status === "investigating"
                          ? `investigating · ${report.investigation.state}`
                          : "investigation"}
                      </a>
                    )}

                    {report.status === "reused" && report.prior_investigation && (
                      <a
                        href={`/investigations/${report.prior_investigation.investigation_id}`}
                        title="Answered from an earlier investigation — no collector was spent"
                        style={{
                          fontSize: 9.5,
                          fontWeight: 700,
                          letterSpacing: "0.04em",
                          textTransform: "uppercase",
                          padding: "2px 7px",
                          borderRadius: 20,
                          background: "rgba(46,204,113,0.14)",
                          color: "#2ecc71",
                          fontFamily: "var(--font-sans)",
                          textDecoration: "none",
                        }}
                      >
                        reused
                        {report.prior_investigation.age_days != null
                          ? ` · ${Math.max(1, Math.round(report.prior_investigation.age_days))}d`
                          : ""}
                      </a>
                    )}

                    {report.status === "skipped" ? (
                      <span style={{ fontSize: 10.5, color: "var(--text-muted)", fontFamily: "var(--font-sans)" }}>
                        skipped · {report.skip_reason?.replace(/_/g, " ")}
                      </span>
                    ) : (
                      <>
                        <span
                          style={{
                            fontSize: 10,
                            fontWeight: 700,
                            letterSpacing: "0.05em",
                            textTransform: "uppercase",
                            color: verdictColor(classification),
                            fontFamily: "var(--font-sans)",
                          }}
                        >
                          {classification}
                        </span>
                        <span
                          style={{
                            fontSize: 13,
                            fontWeight: 700,
                            fontFamily: "var(--font-mono)",
                            color: riskColor(report.verdict?.risk_score || 0),
                            minWidth: 26,
                            textAlign: "right",
                          }}
                        >
                          {report.verdict?.risk_score ?? 0}
                        </span>
                      </>
                    )}

                    <button
                      onClick={() => setExpanded((prev) => ({ ...prev, [key]: !prev[key] }))}
                      style={{ ...secondaryButtonStyle, padding: "5px 10px", fontSize: 10 }}
                    >
                      {isOpen ? "Hide JSON" : "View JSON"}
                    </button>
                  </div>

                  {report.status !== "skipped" && (
                    <div style={{ padding: "0 14px 12px 17px", display: "grid", gap: 8 }}>
                      {report.status === "investigating" ? (
                        <div style={{ fontSize: 11.5, color: "#f0a050", fontFamily: "var(--font-sans)" }}>
                          Full investigation in progress — the verdict, findings and evidence appear here (and in
                          the export) as soon as it concludes.
                        </div>
                      ) : (report.findings || []).length > 0 ? (
                        <div style={{ display: "grid", gap: 6 }}>
                          {report.findings.map((finding, i) => (
                            <FindingRow key={`${finding.collector}:${finding.type}:${i}`} finding={finding} />
                          ))}
                        </div>
                      ) : (
                        <div style={{ fontSize: 11.5, color: "var(--text-muted)", fontFamily: "var(--font-sans)" }}>
                          Nothing found — every source checked came back empty.
                        </div>
                      )}

                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        {(report as any).sandboxed_on_request_at && (
                          <span
                            title={`Sandbox run requested by an analyst — ${new Date(
                              (report as any).sandboxed_on_request_at,
                            ).toLocaleString()}`}
                            style={{
                              fontSize: 10,
                              fontFamily: "var(--font-mono)",
                              padding: "2px 8px",
                              borderRadius: 20,
                              border: "1px solid rgba(79,110,247,0.32)",
                              background: "rgba(79,110,247,0.12)",
                              color: "var(--accent)",
                            }}
                          >
                            sandboxed on request
                          </span>
                        )}
                        {report.collector_runs.map((collectorRun) => (
                          <span
                            key={collectorRun.collector}
                            title={collectorRun.error || undefined}
                            style={{
                              fontSize: 10,
                              fontFamily: "var(--font-mono)",
                              padding: "2px 8px",
                              borderRadius: 20,
                              border: "1px solid var(--border)",
                              background: "var(--bg-input)",
                              color:
                                collectorRun.status === "failed"
                                  ? "#f07050"
                                  : collectorRun.status === "completed"
                                    ? "var(--text-secondary)"
                                    : "var(--text-muted)",
                            }}
                          >
                            {collectorRun.collector}
                            {collectorRun.status !== "completed" ? ` · ${collectorRun.status}` : ""}
                          </span>
                        ))}
                        {report.ip_lookup && (
                          <span
                            style={{
                              fontSize: 10,
                              fontFamily: "var(--font-mono)",
                              padding: "2px 8px",
                              borderRadius: 20,
                              border: "1px solid rgba(79,110,247,0.28)",
                              background: "rgba(79,110,247,0.10)",
                              color: "var(--accent)",
                            }}
                          >
                            ip lookup
                            {report.ip_lookup?.abuseipdb?.abuse_confidence_score != null
                              ? ` · abuse ${report.ip_lookup.abuseipdb.abuse_confidence_score}%`
                              : ""}
                          </span>
                        )}
                      </div>
                    </div>
                  )}

                  {isOpen && (
                    <pre
                      style={{
                        margin: 0,
                        padding: "12px 14px",
                        borderTop: "1px solid var(--panel-divider-strong)",
                        background: "var(--bg-input)",
                        maxHeight: 420,
                        overflow: "auto",
                        fontSize: 11,
                        lineHeight: 1.55,
                        fontFamily: "var(--font-mono)",
                        color: "var(--text-secondary)",
                      }}
                    >
                      {JSON.stringify(report, null, 2)}
                    </pre>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </ConsoleModule>
    </div>
  );
}

function HeroStat({ label, value, color }: { label: string; value: string; color?: string }) {
  return (
    <div style={{ display: "grid", gap: 2 }}>
      <span
        style={{
          fontSize: 18,
          fontWeight: 800,
          fontFamily: "var(--font-mono)",
          color: color || "var(--text)",
          lineHeight: 1,
        }}
      >
        {value}
      </span>
      <span
        style={{
          fontSize: 9.5,
          fontWeight: 600,
          letterSpacing: "0.06em",
          textTransform: "uppercase",
          color: "var(--text-muted)",
          fontFamily: "var(--font-sans)",
        }}
      >
        {label}
      </span>
    </div>
  );
}

interface ResolvedIdentifierRow {
  token: string;
  category: string;
  value: string;
}

const RESOLVED_SECTION_RE = /---\s*\n+##\s*Resolved Identifiers[\s\S]*$/;

function parseResolvedIdentifiers(markdown: string): ResolvedIdentifierRow[] {
  const rows: ResolvedIdentifierRow[] = [];
  const section = markdown.match(/##\s*Resolved Identifiers[\s\S]*?\n+((?:\|.*\|\n?)+)/);
  if (!section) return rows;
  for (const line of section[1].split("\n")) {
    const cells = line.split("|").map((cell) => cell.trim().replace(/^`|`$/g, ""));
    if (cells.length >= 4 && cells[1] && !cells[1].startsWith("-") && cells[1] !== "Token") {
      rows.push({ token: cells[1], category: cells[2], value: cells[3] });
    }
  }
  return rows;
}

function stripResolvedIdentifiers(markdown: string): string {
  return markdown.replace(RESOLVED_SECTION_RE, "").trim();
}

/**
 * Where the sandbox budget gets spent.
 *
 * The count and the time estimate are the point: ANY.RUN runs one analysis at
 * a time and averages 111 seconds, so a selection of six is eleven minutes of
 * queue. An analyst deciding that is fine — an analyst discovering it after
 * clicking is not.
 */
function SandboxBar({
  candidates,
  picked,
  busy,
  note,
  onToggleAll,
  onSubmit,
}: {
  candidates: Array<{ id: string; value: string; type: string }>;
  picked: string[];
  busy: boolean;
  note: { tone: "ok" | "error"; text: string } | null;
  onToggleAll: (on: boolean) => void;
  onSubmit: () => void;
}) {
  const allPicked = picked.length > 0 && picked.length === candidates.length;
  const minutes = Math.max(1, Math.round((picked.length * 111) / 60));

  return (
    <div
      style={{
        display: "grid",
        gap: 8,
        marginBottom: 12,
        padding: "10px 12px",
        borderRadius: 10,
        border: "1px solid var(--panel-divider-strong)",
        background: "var(--panel-outline-bg)",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
        <span style={{ fontSize: 11.5, color: "var(--text-dim)", fontFamily: "var(--font-sans)", flex: 1, minWidth: 260 }}>
          The sandbox does not run automatically on alert bodies — it would spend a month of
          licence allowance on one ticket. Select the indicators worth detonating.
        </span>
        <button
          type="button"
          onClick={() => onToggleAll(!allPicked)}
          style={{ ...secondaryButtonStyle, padding: "5px 10px", fontSize: 10 }}
        >
          {allPicked ? "Clear" : `Select all ${candidates.length}`}
        </button>
        <button
          type="button"
          onClick={onSubmit}
          disabled={busy || picked.length === 0}
          style={{
            ...secondaryButtonStyle,
            padding: "5px 12px",
            fontSize: 10,
            fontWeight: 700,
            cursor: busy || picked.length === 0 ? "not-allowed" : "pointer",
            opacity: busy || picked.length === 0 ? 0.5 : 1,
            borderColor: picked.length ? "var(--accent)" : undefined,
            color: picked.length ? "var(--accent)" : undefined,
          }}
        >
          {busy
            ? "Queueing…"
            : picked.length
              ? `Run sandbox on ${picked.length} · ~${minutes} min`
              : "Run sandbox"}
        </button>
      </div>
      {note && (
        <div
          role="status"
          style={{
            fontSize: 11,
            fontFamily: "var(--font-sans)",
            color: note.tone === "error" ? "var(--status-danger)" : "var(--status-success)",
          }}
        >
          {note.text}
        </div>
      )}
    </div>
  );
}

const SEVERITY_COLORS: Record<string, string> = {
  high: "#f07050",
  medium: "#f0a050",
  low: "#a3a3a3",
  info: "#4f6ef7",
};

function FindingRow({ finding }: { finding: AlertFinding }) {
  const [open, setOpen] = useState(false);
  const color = SEVERITY_COLORS[finding.severity] || "#94a3b8";
  const entries = Object.entries(finding.data || {});

  return (
    <div
      style={{
        border: "1px solid var(--border)",
        borderLeft: `2px solid ${color}`,
        borderRadius: 8,
        background: "var(--bg-input)",
        padding: "7px 10px",
      }}
    >
      <div
        role={entries.length ? "button" : undefined}
        tabIndex={entries.length ? 0 : undefined}
        onClick={() => entries.length && setOpen((prev) => !prev)}
        onKeyDown={(event) => {
          if (entries.length && (event.key === "Enter" || event.key === " ")) {
            event.preventDefault();
            setOpen((prev) => !prev);
          }
        }}
        style={{
          display: "flex",
          alignItems: "center",
          gap: 9,
          flexWrap: "wrap",
          cursor: entries.length ? "pointer" : "default",
        }}
      >
        <span
          style={{
            fontSize: 8.5,
            fontWeight: 800,
            letterSpacing: "0.07em",
            textTransform: "uppercase",
            color,
            fontFamily: "var(--font-sans)",
            minWidth: 46,
          }}
        >
          {finding.severity}
        </span>
        <span style={{ fontSize: 10.5, color: "var(--text-dim)", fontFamily: "var(--font-mono)" }}>
          {finding.source}
        </span>
        <span style={{ flex: 1, minWidth: 200, fontSize: 11.5, color: "var(--text)", fontFamily: "var(--font-sans)" }}>
          {finding.summary}
        </span>
        {entries.length > 0 && (
          <span style={{ fontSize: 10, color: "var(--text-muted)", fontFamily: "var(--font-sans)" }}>
            {open ? "▾ hide detail" : `▸ ${entries.length} detail${entries.length === 1 ? "" : "s"}`}
          </span>
        )}
      </div>

      {open && entries.length > 0 && (
        <div style={{ display: "grid", gap: 4, marginTop: 8, paddingTop: 8, borderTop: "1px solid var(--border)" }}>
          {entries.map(([key, value]) => (
            <div key={key} style={{ display: "flex", gap: 8, alignItems: "baseline", flexWrap: "wrap" }}>
              <span
                style={{
                  fontSize: 9.5,
                  color: "var(--text-muted)",
                  letterSpacing: "0.05em",
                  textTransform: "uppercase",
                  fontFamily: "var(--font-sans)",
                  minWidth: 140,
                }}
              >
                {key.replace(/_/g, " ")}
              </span>
              <span
                style={{
                  flex: 1,
                  minWidth: 220,
                  fontSize: 11,
                  fontFamily: "var(--font-mono)",
                  color: "var(--text-secondary)",
                  overflowWrap: "anywhere",
                  whiteSpace: "pre-wrap",
                }}
              >
                {formatFindingValue(value)}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function formatFindingValue(value: any): string {
  if (value == null) return "—";
  if (Array.isArray(value)) {
    return value
      .map((item) => (typeof item === "object" ? JSON.stringify(item) : String(item)))
      .join("\n");
  }
  if (typeof value === "object") return JSON.stringify(value, null, 1);
  return String(value);
}

const sectionLabelStyle: React.CSSProperties = {
  fontSize: 9.5,
  fontWeight: 700,
  letterSpacing: "0.06em",
  textTransform: "uppercase",
  color: "var(--text-dim)",
  fontFamily: "var(--font-sans)",
};

const metaChipStyle: React.CSSProperties = {
  fontSize: 10,
  fontFamily: "var(--font-mono)",
  padding: "2px 8px",
  borderRadius: 20,
  border: "1px solid var(--border)",
  background: "var(--bg-elevated)",
  color: "var(--text-secondary)",
};

const dangerButtonStyle: React.CSSProperties = {
  padding: "7px 14px",
  borderRadius: 8,
  border: "1px solid rgba(240, 112, 80, 0.28)",
  background: "rgba(127, 29, 29, 0.14)",
  color: "#f5a48f",
  fontSize: 11,
  fontWeight: 600,
  fontFamily: "var(--font-sans)",
  cursor: "pointer",
};

const secondaryButtonStyle: React.CSSProperties = {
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

const typeBadgeStyle: React.CSSProperties = {
  fontSize: 9,
  fontWeight: 700,
  letterSpacing: "0.06em",
  textTransform: "uppercase",
  padding: "3px 7px",
  borderRadius: 4,
  border: "1px solid rgba(143,164,255,0.25)",
  background: "rgba(143,164,255,0.12)",
  color: "#8fa4ff",
  fontFamily: "var(--font-mono)",
};

/* ─── Suppressing a shape of alert ─── */

/**
 * Suppression has to be narrower than the rule.
 *
 * One Wazuh rule accounts for most of this deployment's alerts and produced 173
 * malicious verdicts among them, so "mute the rule" is both the obvious action
 * and the wrong one. The dialog opens on a proposal that names the rule *and*
 * the agent *and* the event shape, and shows every condition before anything is
 * silenced — an analyst commits to a predicate they can read, not a checkbox.
 */
function SuppressDialog({
  runId,
  onClose,
  onDone,
}: {
  runId: string;
  onClose: () => void;
  onDone: (message: string) => void;
}) {
  const [candidate, setCandidate] = useState<SuppressionCandidate | null>(null);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [reason, setReason] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    getSuppressionCandidate(runId)
      .then((data) => {
        if (cancelled) return;
        setCandidate(data);
        setSelected(Object.fromEntries(data.fields.map((f) => [f.field, f.field in data.proposed])));
      })
      .catch((e: any) => !cancelled && setError(e?.message || "Could not read this alert's fields"));
    return () => {
      cancelled = true;
    };
  }, [runId]);

  const chosen = (candidate?.fields || []).filter((f) => selected[f.field]);
  const severityOnly = chosen.length > 0 && chosen.every((f) => f.severity_only);

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const result = await createAlertExclusion({
        match_fields: Object.fromEntries(chosen.map((f) => [f.field, f.value])),
        reason: reason.trim(),
        added_by: "ui",
      });
      onDone(
        result.already_listed
          ? "That suppression already existed — it has been updated."
          : `Suppressed. Alerts matching all ${chosen.length} condition(s) will be recorded without collector spend.`,
      );
    } catch (e: any) {
      setError(e?.message || "Could not create the suppression");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Suppress this shape of alert"
      style={{
        position: "fixed", inset: 0, zIndex: 60, display: "grid", placeItems: "center",
        background: "rgba(2, 6, 23, 0.62)", padding: 20,
      }}
      onClick={onClose}
    >
      <div
        onClick={(event) => event.stopPropagation()}
        style={{
          width: "min(640px, 100%)", maxHeight: "84vh", overflowY: "auto",
          background: "var(--panel-card-bg)", border: "1px solid var(--panel-divider-strong)",
          borderRadius: 14, padding: 20, display: "grid", gap: 14,
        }}
      >
        <div>
          <h2 style={{ margin: 0, fontSize: 15, color: "var(--text)" }}>Suppress this shape of alert</h2>
          <p style={{ margin: "6px 0 0", fontSize: 12, color: "var(--text-muted)", lineHeight: 1.55 }}>
            Every condition below must match for an alert to be suppressed, so the same rule from a
            different agent keeps being investigated. Suppressed alerts are still recorded — with
            their entity and timing — so they still count towards correlation. Only the collector
            spend is skipped.
          </p>
        </div>

        {error && <div style={{ fontSize: 12, color: "var(--status-danger)" }}>{error}</div>}
        {!candidate && !error && (
          <div style={{ fontSize: 12, color: "var(--text-muted)" }}>Reading this alert…</div>
        )}

        {candidate?.already_suppressed && (
          <div style={{ fontSize: 12, color: "var(--status-warning)" }}>
            This alert already matched a suppression when it arrived.
          </div>
        )}

        {candidate && (
          <>
            <div style={{ display: "grid", gap: 6 }}>
              {candidate.fields.map((f) => (
                <label
                  key={f.field}
                  style={{
                    display: "flex", alignItems: "baseline", gap: 10, fontSize: 12,
                    color: "var(--text)", cursor: "pointer",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={!!selected[f.field]}
                    onChange={(e) => setSelected({ ...selected, [f.field]: e.target.checked })}
                  />
                  <span style={{ minWidth: 128, color: "var(--text-muted)" }}>{f.field}</span>
                  <span style={{ fontFamily: "var(--font-mono)" }}>{f.value}</span>
                  {f.severity_only && (
                    <span
                      title="The sender's own severity. Alerts arrive here marked High that resolve benign, so it is wrong in at least one direction — never suppress on this alone."
                      style={{ color: "var(--status-warning)", fontSize: 10 }}
                    >
                      sender's severity
                    </span>
                  )}
                </label>
              ))}
            </div>

            {severityOnly && (
              <div style={{ fontSize: 12, color: "var(--status-warning)", lineHeight: 1.5 }}>
                Those are all the sender's own severity. Alerts arrive here marked High that resolve
                benign, so severity is wrong in at least one direction — add the rule or the agent.
              </div>
            )}

            <label style={{ display: "grid", gap: 5, fontSize: 12, color: "var(--text-muted)" }}>
              Why is this safe to skip?
              <textarea
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                rows={2}
                placeholder="e.g. Routine appsec-agent status heartbeat, no security value"
                style={{
                  padding: "8px 10px", borderRadius: 8, border: "1px solid var(--border)",
                  background: "var(--bg-input)", color: "var(--text)", fontSize: 12, resize: "vertical",
                }}
              />
            </label>

            <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
              <button onClick={onClose} style={secondaryButtonStyle}>Cancel</button>
              <button
                onClick={save}
                disabled={saving || chosen.length === 0 || !reason.trim() || severityOnly}
                title={
                  chosen.length === 0 ? "Select at least one condition"
                    : !reason.trim() ? "A reason is required — an unexplained suppression is how a real detection gets silenced for a year"
                    : severityOnly ? "Add the rule or the agent"
                    : `Suppress alerts matching all ${chosen.length} condition(s)`
                }
                style={{
                  ...secondaryButtonStyle,
                  borderColor: "var(--status-warning)",
                  color: "var(--status-warning)",
                  opacity: saving || chosen.length === 0 || !reason.trim() || severityOnly ? 0.5 : 1,
                }}
              >
                {saving ? "Suppressing…" : `Suppress (${chosen.length} condition${chosen.length === 1 ? "" : "s"})`}
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

/* ─── This alert is not the whole story ─── */

/**
 * The one thing a single alert cannot tell you about itself.
 *
 * Kerberoasting on a domain controller is suspicious; an account being changed
 * is routine; the two on the same machine within the hour is an intrusion. Both
 * alerts were investigated here and neither could say that, because each was
 * judged alone. This is that sentence, at the top of whichever one you opened.
 */
function CaseBanner({ runCase, currentRunId }: { runCase: CorrelatedCase; currentRunId: string }) {
  const [open, setOpen] = useState(false);
  const tone =
    runCase.score >= 70 ? "var(--status-danger)"
      : runCase.score >= 40 ? "var(--status-warning)"
      : "var(--text-muted)";

  return (
    <section
      style={{
        border: `1px solid ${tone}`,
        borderLeftWidth: 3,
        borderRadius: 12,
        padding: "12px 16px",
        background: "var(--panel-card-bg)",
        display: "grid",
        gap: 8,
      }}
    >
      <div style={{ display: "flex", alignItems: "baseline", gap: 10, flexWrap: "wrap" }}>
        <strong style={{ color: tone, fontSize: 13 }}>
          Part of a wider pattern on {runCase.entity_host}
        </strong>
        <span style={{ color: "var(--text-muted)", fontSize: 12 }}>
          {runCase.alert_count} alerts from {runCase.distinct_rules} independent detections in{" "}
          {runCase.window_hours}h
        </span>
        <span style={{ marginLeft: "auto", display: "flex", gap: 12, alignItems: "baseline" }}>
          <span style={{ color: tone, fontFamily: "var(--font-mono)", fontSize: 12 }}>
            {runCase.score}/100
          </span>
          {/* The alert answers "what was this one thing". The case answers what
              it was part of, which is the question an analyst reading this
              banner has already started asking. */}
          {runCase.case_key && (
            <a
              href={`/detections/cases/${runCase.case_key}`}
              style={{
                fontSize: 11.5, padding: "4px 11px", borderRadius: 7,
                border: `1px solid ${tone}`, color: tone,
                textDecoration: "none", whiteSpace: "nowrap",
              }}
            >
              Open case →
            </a>
          )}
        </span>
      </div>

      <ul style={{ margin: 0, paddingLeft: 18, color: "var(--text-secondary)", fontSize: 12, lineHeight: 1.6 }}>
        {runCase.reasons.map((reason) => (
          <li key={reason}>{reason}</li>
        ))}
      </ul>

      {runCase.tactics.length > 0 && (
        <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
          Evidenced tactics: <span style={{ color: "var(--text)" }}>{runCase.tactics.join(" → ")}</span>
        </div>
      )}

      <button
        onClick={() => setOpen(!open)}
        style={{
          justifySelf: "start", background: "none", border: "none", padding: 0,
          color: "var(--accent)", fontSize: 12, cursor: "pointer",
        }}
      >
        {open ? "Hide the other alerts" : `Show the other ${runCase.alert_count - 1} alert(s)`}
      </button>

      {open && (
        <div style={{ display: "grid", gap: 4, paddingLeft: 4 }}>
          {runCase.alerts.map((alert) => {
            const isCurrent = alert.run_id === currentRunId;
            return (
              <div key={alert.run_id} style={{ display: "flex", gap: 10, alignItems: "baseline", flexWrap: "wrap" }}>
                <span style={{ color: "var(--text-dim)", fontSize: 11, fontFamily: "var(--font-mono)", minWidth: 132 }}>
                  {alert.created_at ? new Date(alert.created_at).toLocaleString() : "—"}
                </span>
                {isCurrent ? (
                  <span style={{ fontSize: 12, color: "var(--text)", fontWeight: 700 }}>
                    {alert.detection_rule_name || alert.title} (this alert)
                  </span>
                ) : (
                  <a
                    href={`/alert-investigations/${alert.run_id}`}
                    target="_blank"
                    rel="noreferrer"
                    style={{ fontSize: 12, color: "var(--accent)" }}
                  >
                    {alert.detection_rule_name || alert.title}
                  </a>
                )}
                {alert.overall_verdict && (
                  <span style={{ fontSize: 11, color: "var(--text-muted)", fontFamily: "var(--font-mono)" }}>
                    {alert.overall_verdict}
                  </span>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}


/**
 * The SIEM events around this alert, collapsed by default.
 *
 * Collapsed because it is reference material rather than the verdict: an
 * analyst opens it when they want to check what else was happening, and a few
 * hundred rows above the findings would bury them.
 */
function LogContextSection({
  runId,
  onReanalysed,
}: {
  runId: string;
  /**
   * Called when a re-analysis finishes. The page's own "AI assistant analysis"
   * section was loaded when the page opened and does not refresh itself, so
   * after a re-run it kept showing the interpretation that had just been
   * superseded — which reads exactly like the re-analysis having done nothing.
   */
  onReanalysed?: () => void;
}) {
  const [open, setOpen] = useState(false);
  // "Around the alert" is the default: an analyst opening this wants to start
  // where the alert is, not to find it in a hundred rows first.
  const [mode, setMode] = useState<"context" | "all">("context");
  // Fetched collapsed, so the header can say what is inside. A section headed
  // only "SIEM log context" is indistinguishable from an empty one, which is
  // why it read as something to skip.
  const [summary, setSummary] = useState<{ total: number; sentToAi: number; status: string } | null>(null);

  useEffect(() => {
    let cancelled = false;
    getAlertLogContext(runId, 0, 0)
      .then((page) => {
        if (cancelled) return;
        setSummary({
          total: page.retrieved_total ?? 0,
          sentToAi: page.sent_to_ai_total ?? 0,
          status: page.status,
        });
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [runId]);

  const has = (summary?.total ?? 0) > 0;
  const accent = has ? "var(--status-info, #388bfd)" : "var(--panel-divider-strong)";

  return (
    <section
      style={{
        border: "1px solid var(--panel-divider-strong)",
        borderLeft: `3px solid ${accent}`,
        borderRadius: 10,
        background: "var(--panel-outline-bg)",
        padding: "12px 14px",
      }}
    >
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        style={{
          all: "unset",
          cursor: "pointer",
          display: "flex",
          alignItems: "center",
          gap: 10,
          width: "100%",
          flexWrap: "wrap",
        }}
        aria-expanded={open}
      >
        <span style={{ fontSize: 13.5, color: "var(--text)", fontWeight: 700, letterSpacing: "0.01em" }}>
          SIEM log context
        </span>
        {has && (
          <span
            style={{
              display: "inline-block",
              padding: "2px 9px",
              borderRadius: 999,
              border: `1px solid ${accent}`,
              color: accent,
              fontSize: 11,
              fontWeight: 600,
              whiteSpace: "nowrap",
            }}
          >
            {summary!.total.toLocaleString()} events
          </span>
        )}
        {has && summary!.sentToAi > 0 && (
          <span style={{ fontSize: 11.5, color: "var(--text-dim)" }}>
            {summary!.sentToAi} considered by the AI
          </span>
        )}
        <span style={{ fontSize: 11.5, color: "var(--text-dim)", flex: 1, minWidth: 180 }}>
          {has
            ? "Ten minutes either side of this alert, for the device and the account it names."
            : summary
            ? "No surrounding events were retrieved for this alert."
            : "Loading…"}
        </span>
        <span
          style={{
            fontSize: 11.5,
            color: accent,
            fontWeight: 600,
            border: `1px solid ${accent}`,
            borderRadius: 6,
            padding: "3px 10px",
            whiteSpace: "nowrap",
          }}
        >
          {open ? "Hide" : "View events"}
        </span>
      </button>
      {open && (
        <div style={{ marginTop: 12, display: "grid", gap: 10 }}>
          <div style={{ display: "flex", gap: 6 }}>
            {(["context", "all"] as const).map((value) => (
              <button
                key={value}
                type="button"
                onClick={() => setMode(value)}
                style={{
                  padding: "4px 10px",
                  borderRadius: 6,
                  border: "1px solid var(--panel-divider-strong)",
                  background: mode === value ? "var(--accent-subtle, rgba(56,139,253,0.16))" : "transparent",
                  color: mode === value ? "var(--text)" : "var(--text-dim)",
                  fontSize: 11.5,
                  cursor: "pointer",
                }}
              >
                {value === "context" ? "Around the alert" : "All retrieved events"}
              </button>
            ))}
          </div>
          {mode === "context" ? (
            <AlertLogContext runId={runId} onReanalysed={onReanalysed} />
          ) : (
            <AlertLogView runId={runId} />
          )}
        </div>
      )}
      {/* The chain first: it is how this verdict was reached. The log context
          and the EDR panel below are two of its steps in full. */}
      <div style={{ marginTop: 16 }}>
        <InvestigationChain surface="alert" originId={runId} />
      </div>

      {/* The EDR's own view of the host this alert names. Placed after the log
          context because the log is what fired and this is what another tool
          already knew about the same machine. */}
      <div style={{ marginTop: 16 }}>
        <FalconHostPanel runId={runId} />
      </div>
    </section>
  );
}
