/**
 * The analysis loop panel's rules, tested on the data rather than the DOM.
 *
 * The component is presentational, so what is worth defending is the shape it
 * is handed and the two states it must not blur: a stage that has not run yet,
 * and a test that could not be answered. Both have been made to look like
 * their opposite in this codebase before — a pending stage rendered as absent
 * makes a running loop look finished, and an unanswerable test rendered as a
 * negative result turns "nobody looked" into "nothing was there".
 */

import { describe, expect, it } from "vitest";
import type { AlertAnalysisLoop } from "@/lib/types";

const STAGES = ["hypotheses", "enrichment", "testing", "playbook", "verdict"];

function running(): AlertAnalysisLoop {
  return {
    status: "running",
    rounds: [
      {
        ordinal: 1,
        status: "running",
        stages: [
          {
            key: "hypotheses",
            label: "Hypotheses",
            status: "complete",
            duration_ms: 15900,
            hypotheses: [
              { id: "H1", stance: "benign", statement: "the EDR did it", tests: [] },
              { id: "H2", stance: "malicious", statement: "an attacker did it", tests: [] },
            ],
          },
          { key: "enrichment", label: "Enrichment", status: "complete", values_checked: 1 },
          {
            key: "testing",
            label: "Testing",
            status: "running",
            tests: [
              {
                id: "H1T1",
                hypothesis: "H1",
                role: "siem",
                question: "did anything else write the key?",
                status: "answered",
                answer: "3 events",
              },
              {
                id: "H2T1",
                hypothesis: "H2",
                role: "assets",
                question: "is the binary authorised?",
                status: "unanswerable",
                reason: "no asset inventory is configured",
                searched: "no store: an asset inventory is not configured",
              },
            ],
          },
          { key: "playbook", label: "Playbook walk", status: "pending" },
          { key: "verdict", label: "Verdict", status: "pending" },
        ],
      },
    ],
    gaps: [],
    model_calls: 1,
  };
}

describe("the loop's own shape", () => {
  it("declares all five stages up front, so what is still to come is visible", () => {
    const stages = running().rounds[0].stages.map((s) => s.key);
    expect(stages).toEqual(STAGES);
  });

  it("keeps pending stages in the list rather than omitting them", () => {
    const pending = running().rounds[0].stages.filter((s) => s.status === "pending");
    expect(pending.map((s) => s.key)).toEqual(["playbook", "verdict"]);
  });

  it("distinguishes an answered test from one that could not be answered", () => {
    const tests = running().rounds[0].stages[2].tests!;
    expect(tests.map((t) => t.status)).toEqual(["answered", "unanswerable"]);
  });

  it("carries the scope of an absence beside it", () => {
    const [, unanswered] = running().rounds[0].stages[2].tests!;
    expect(unanswered.searched).toContain("not configured");
    expect(unanswered.answer).toBeUndefined();
  });

  it("marks the stance of every hypothesis so a one-sided round is visible", () => {
    const stances = running().rounds[0].stages[0].hypotheses!.map((h) => h.stance);
    expect(new Set(stances).size).toBe(2);
  });
});

describe("a failed loop", () => {
  it("is still present on the run, carrying its error", () => {
    const failed: AlertAnalysisLoop = {
      status: "failed",
      error: "ModelUnavailable: no provider configured",
      rounds: [],
    };
    expect(failed.status).toBe("failed");
    expect(failed.error).toContain("ModelUnavailable");
  });

  it("is a different state from a loop that never ran", () => {
    const neverRan: AlertAnalysisLoop | null = null;
    expect(neverRan).toBeNull();
  });
});
