"use client";

/**
 * Which model answers which job.
 *
 * Six modules in this app call a model and all six used to read the same two
 * environment variables, so every job ran on one model and changing it meant
 * editing `.env` and restarting three containers. This is where that choice is
 * made instead, per job.
 *
 * Three things this panel is careful to keep apart, because collapsing any of
 * them would make it lie:
 *
 *   assigned vs effective  A job with nothing chosen follows the deployment
 *                          default wherever it goes. Showing only the model
 *                          that will run would make that indistinguishable
 *                          from a pin to today's value of it.
 *   chosen vs honoured     A vendor whose API key has since been removed is
 *                          still stored. `reason` says the call is going
 *                          somewhere else, rather than showing a green model
 *                          nothing is using.
 *   priced vs unpriced     Choosing a model changes what the cost page can
 *                          tell you. An id with no rate is metered as an
 *                          unpriced call and adds nothing to any total.
 */

import React, { useCallback, useEffect, useState } from "react";

import {
  clearAIModelAssignment,
  getAIModelSettings,
  setAIModelAssignment,
  type AIModelPurpose,
  type AIModelSettings,
} from "@/lib/api";

const MONO = "var(--font-mono)";

function sourceLabel(source: string): string {
  if (source === "assignment") return "chosen here";
  if (source === "env_default") return "deployment default";
  return "built-in default";
}

export default function ModelsSection() {
  const [data, setData] = useState<AIModelSettings | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  // Per-job text being edited, so typing a model id does not fight the
  // reload that follows every save.
  const [drafts, setDrafts] = useState<Record<string, string>>({});

  const load = useCallback(async (refresh = false) => {
    try {
      setData(await getAIModelSettings(refresh));
      setError(null);
    } catch (e: any) {
      setError(e?.message || String(e));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // The provider lists are cached for ten minutes. A model released since the
  // last fetch would otherwise be unselectable until it expired.
  const [refreshing, setRefreshing] = useState(false);
  const refresh = async () => {
    setRefreshing(true);
    try {
      await load(true);
    } finally {
      setRefreshing(false);
    }
  };

  const save = async (purpose: string, vendor: string, model: string | null) => {
    setBusy(purpose);
    setError(null);
    try {
      await setAIModelAssignment(purpose, { vendor, model });
      setDrafts((d) => {
        const next = { ...d };
        delete next[purpose];
        return next;
      });
      await load();
    } catch (e: any) {
      setError(e?.message || String(e));
    } finally {
      setBusy(null);
    }
  };

  const clear = async (purpose: string) => {
    setBusy(purpose);
    setError(null);
    try {
      await clearAIModelAssignment(purpose);
      setDrafts((d) => {
        const next = { ...d };
        delete next[purpose];
        return next;
      });
      await load();
    } catch (e: any) {
      setError(e?.message || String(e));
    } finally {
      setBusy(null);
    }
  };

  if (!data && !error) {
    return <div style={{ color: "var(--text-dim)", fontSize: 14 }}>Loading model assignments…</div>;
  }

  const vendorsByKey = Object.fromEntries((data?.vendors || []).map((v) => [v.key, v]));

  return (
    <div>
      {error && (
        <div style={{ marginBottom: 12, fontSize: 12.5, color: "#d06060" }}>{error}</div>
      )}

      {/* Said once and loudly: with no provider configured, every row below is
          describing a call that cannot succeed. */}
      {data && !data.any_vendor_configured && (
        <div
          style={{
            marginBottom: 14,
            padding: "10px 12px",
            border: "1px solid #d06060",
            borderRadius: "var(--radius)",
            fontSize: 12.5,
            color: "var(--text)",
          }}
        >
          No AI provider has an API key set, so none of these jobs can make a model
          call at all. Set <code style={{ fontFamily: MONO }}>OPENAI_API_KEY</code> or{" "}
          <code style={{ fontFamily: MONO }}>ANTHROPIC_API_KEY</code> in the
          environment first — those stay in <code style={{ fontFamily: MONO }}>.env</code>,
          and only the choice of model is made here.
        </div>
      )}

      {/* Which providers exist, and which are usable. An unconfigured one is
          still listed so the page can name the variable to set. */}
      <div style={{ display: "flex", justifyContent: "flex-end", marginBottom: 8 }}>
        <button
          onClick={() => void refresh()}
          disabled={refreshing}
          style={{
            padding: "5px 11px",
            borderRadius: 6,
            border: "1px solid var(--border)",
            background: "transparent",
            color: "var(--text-dim)",
            fontFamily: MONO,
            fontSize: 11.5,
            cursor: refreshing ? "default" : "pointer",
          }}
        >
          {refreshing ? "Refreshing model lists…" : "Refresh model lists"}
        </button>
      </div>

      <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginBottom: 16 }}>
        {(data?.vendors || []).map((vendor) => (
          <div
            key={vendor.key}
            style={{
              padding: "8px 12px",
              border: "1px solid var(--border)",
              borderRadius: "var(--radius)",
              fontSize: 12,
              color: vendor.configured ? "var(--text)" : "var(--text-dim)",
              minWidth: 210,
            }}
          >
            <div style={{ fontWeight: 600 }}>
              {vendor.label}{" "}
              <span
                style={{
                  fontFamily: MONO,
                  fontSize: 10.5,
                  color: vendor.configured ? "#2ecc71" : "#94a3b8",
                }}
              >
                {vendor.configured ? "key set" : "no key"}
              </span>
            </div>
            <div style={{ color: "var(--text-dim)", marginTop: 3, fontFamily: MONO, fontSize: 11 }}>
              {vendor.configured ? vendor.default_model : vendor.key_env}
            </div>
          </div>
        ))}
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        {(data?.purposes || []).map((purpose) => (
          <PurposeRow
            key={purpose.key}
            purpose={purpose}
            vendorsByKey={vendorsByKey}
            busy={busy === purpose.key}
            draft={drafts[purpose.key]}
            onDraft={(value) => setDrafts((d) => ({ ...d, [purpose.key]: value }))}
            onSave={save}
            onClear={clear}
          />
        ))}
      </div>
    </div>
  );
}

function PurposeRow({
  purpose,
  vendorsByKey,
  busy,
  draft,
  onDraft,
  onSave,
  onClear,
}: {
  purpose: AIModelPurpose;
  vendorsByKey: Record<
    string,
    {
      label: string;
      configured: boolean;
      default_model: string;
      models: Array<{ id: string; label: string }>;
      models_reason: string | null;
    }
  >;
  busy: boolean;
  draft: string | undefined;
  onDraft: (value: string) => void;
  onSave: (purpose: string, vendor: string, model: string | null) => void;
  onClear: (purpose: string) => void;
}) {
  const chosenVendor = purpose.assigned_vendor || purpose.effective.vendor;
  const [vendor, setVendor] = useState(chosenVendor);
  useEffect(() => setVendor(chosenVendor), [chosenVendor]);

  const modelText = draft ?? purpose.assigned_model ?? "";
  const vendorDefault = vendorsByKey[vendor]?.default_model || "";
  const models = vendorsByKey[vendor]?.models || [];
  const modelsReason = vendorsByKey[vendor]?.models_reason || null;

  return (
    <div
      style={{
        border: "1px solid var(--border)",
        borderRadius: "var(--radius)",
        padding: "12px 14px",
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
        <div style={{ minWidth: 260, flex: "1 1 320px" }}>
          <div style={{ fontWeight: 600, fontSize: 13.5 }}>{purpose.label}</div>
          <div style={{ color: "var(--text-dim)", fontSize: 12, marginTop: 4, lineHeight: 1.55 }}>
            {purpose.description}
          </div>
        </div>

        <div style={{ display: "flex", gap: 8, alignItems: "flex-start", flexWrap: "wrap" }}>
          <select
            value={vendor}
            onChange={(e) => setVendor(e.target.value)}
            disabled={busy}
            style={{
              padding: "6px 8px",
              borderRadius: 6,
              border: "1px solid var(--border)",
              background: "var(--surface-2, #1b2436)",
              color: "var(--text)",
              fontFamily: MONO,
              fontSize: 12,
            }}
          >
            {purpose.vendors.map((key) => (
              <option key={key} value={key}>
                {vendorsByKey[key]?.label || key}
                {vendorsByKey[key]?.configured === false ? " (no key)" : ""}
              </option>
            ))}
          </select>

          {/* The provider's own list. A text field only when that list could
              not be fetched — a rejected key or an outage must not make the
              model unchangeable. */}
          {models.length > 0 ? (
            <select
              value={modelText}
              onChange={(e) => onDraft(e.target.value)}
              disabled={busy}
              style={{
                padding: "6px 8px",
                borderRadius: 6,
                border: "1px solid var(--border)",
                background: "var(--surface-2, #1b2436)",
                color: "var(--text)",
                fontFamily: MONO,
                fontSize: 12,
                maxWidth: 300,
              }}
            >
              {/* Blank is a real choice, not a placeholder: it means "this
                  provider's configured model", which keeps following
                  OPENAI_MODEL when that changes. */}
              <option value="">
                {vendorDefault ? `provider default (${vendorDefault})` : "provider default"}
              </option>
              {models.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.label}
                </option>
              ))}
            </select>
          ) : (
            <input
              value={modelText}
              onChange={(e) => onDraft(e.target.value)}
              placeholder={vendorDefault || "provider default"}
              disabled={busy}
              spellCheck={false}
              style={{
                padding: "6px 8px",
                borderRadius: 6,
                border: "1px solid var(--border)",
                background: "var(--surface-2, #1b2436)",
                color: "var(--text)",
                fontFamily: MONO,
                fontSize: 12,
                width: 230,
              }}
            />
          )}

          <button
            onClick={() => onSave(purpose.key, vendor, modelText.trim() || null)}
            disabled={busy}
            style={{
              padding: "6px 12px",
              borderRadius: 6,
              border: "1px solid var(--border)",
              background: "var(--surface-2, #1b2436)",
              color: "var(--text)",
              fontFamily: MONO,
              fontSize: 12,
              cursor: busy ? "default" : "pointer",
            }}
          >
            {busy ? "Saving…" : "Apply"}
          </button>

          {purpose.assigned_vendor && (
            <button
              onClick={() => onClear(purpose.key)}
              disabled={busy}
              style={{
                padding: "6px 12px",
                borderRadius: 6,
                border: "1px solid var(--border)",
                background: "transparent",
                color: "var(--text-dim)",
                fontFamily: MONO,
                fontSize: 12,
                cursor: busy ? "default" : "pointer",
              }}
            >
              Use default
            </button>
          )}
        </div>
      </div>

      {/* What will actually run, and where that came from. An empty model box
          is not "no model" — it means this vendor's configured model, which is
          a real instruction and survives a later change to it. */}
      <div
        style={{
          marginTop: 10,
          paddingTop: 9,
          borderTop: "1px solid var(--border)",
          fontSize: 11.5,
          color: "var(--text-dim)",
          fontFamily: MONO,
          display: "flex",
          gap: 10,
          flexWrap: "wrap",
        }}
      >
        <span>
          runs: <span style={{ color: "var(--text)" }}>{purpose.effective.model || "—"}</span>{" "}
          ({sourceLabel(purpose.effective.source)})
        </span>
        {!purpose.priced && (
          <span style={{ color: "#f0a050" }}>
            no price configured — this model&apos;s calls add nothing to the cost page
          </span>
        )}
      </div>

      {modelsReason && (
        <div style={{ marginTop: 6, fontSize: 11.5, color: "#f0a050", lineHeight: 1.55 }}>
          {modelsReason}
        </div>
      )}

      {purpose.effective.reason && (
        <div style={{ marginTop: 6, fontSize: 11.5, color: "#f07050", lineHeight: 1.55 }}>
          {purpose.effective.reason}
        </div>
      )}
    </div>
  );
}
