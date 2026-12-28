/**
 * What the panel actually renders at the two moments an analyst looks first.
 *
 * The shape tests next door assert the payload's rules; these assert the guard
 * that decides whether anything appears at all. That guard has now been wrong
 * twice in the same direction — it required `rounds` (absent for the first 17
 * to 19 seconds of a run) and then still returned null for a `queued` run
 * (measured at 293 seconds behind a restart backlog). Both times the feature
 * was working and invisible, which is indistinguishable from not shipped.
 */

import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import AnalysisLoopPanel from "./AnalysisLoopPanel";
import type { AlertAnalysisLoop } from "@/lib/types";

const PREFLIGHT_ONLY: AlertAnalysisLoop = {
  status: "running",
  rounds: [],
  preflight: [
    { key: "log_context", label: "Log retrieval", status: "complete", detail: "598 event(s), window complete" },
    { key: "extraction", label: "Indicator extraction", status: "complete", detail: "2 indicator(s)" },
    { key: "collectors", label: "Indicator enrichment", status: "running", detail: null },
  ],
};

describe("the panel before the loop has anything to show", () => {
  it("names the wait while the run is still queued", () => {
    render(<AnalysisLoopPanel loop={null} runActive runStatus="queued" />);
    expect(screen.getByText("Analyse loop")).toBeTruthy();
    expect(screen.getByText(/Waiting for a worker/)).toBeTruthy();
    // It must not claim work it has not done.
    expect(screen.queryByText(/Hypotheses/)).toBeNull();
  });

  it("renders the evidence steps before any round exists", () => {
    render(<AnalysisLoopPanel loop={PREFLIGHT_ONLY} runActive runStatus="processing" />);
    expect(screen.getByText("Log retrieval")).toBeTruthy();
    expect(screen.getByText(/598 event/)).toBeTruthy();
    expect(screen.getByText(/Hypotheses start once/)).toBeTruthy();
  });

  it("stays away entirely on a finished run that never had a loop", () => {
    // The positive control for both guards above: a run from before this
    // feature must render nothing, or every historical run grows an empty box.
    const { container } = render(
      <AnalysisLoopPanel loop={null} runActive={false} runStatus="completed" />
    );
    expect(container.innerHTML).toBe("");
  });
});
