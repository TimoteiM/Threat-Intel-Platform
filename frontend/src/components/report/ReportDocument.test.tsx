/**
 * What the report preview must show, and what it must never show as nothing.
 *
 * The component is a renderer, so the rules worth defending are the two the
 * backend went to trouble to express: a missing value carries its reason, and
 * an incomplete analysis is announced rather than presented as a finished
 * report.
 */

import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import ReportDocument from "./ReportDocument";
import type { AlertReportRendered } from "@/lib/types";

function doc(overrides: Partial<AlertReportRendered> = {}): AlertReportRendered {
  return {
    schema_version: "1.0",
    document_type: "alert_report",
    audience: "board",
    header: {
      document_title: "Security Incident Brief",
      audience: "board",
      detection: "Shell Execution Of Process Located In Tmp Directory",
      host: "exprevpxy002",
      account: null,
      event_time: "2026-12-25 07:52:07 UTC",
      generated_at: "2026-12-28 15:00:00 UTC",
      run_id: "a7e3d229-99db-402d-be87-10e4619b1d20",
      reference: null,
    },
    verdict: {
      classification: "SUSPICIOUS",
      color: "#d08b26",
      confidence: "medium",
      basis: "the analyst narrative's own disposition",
      others: [{ label: "Highest-rated single indicator", verdict: "MALICIOUS" }],
      disagreement: "These do not agree. The indicator roll-up reports the worst rating.",
    },
    integrity: null,
    sections: [
      {
        id: "what_happened",
        title: "What happened",
        kind: "prose",
        body: "A POST carrying **an RCE payload** was detected on `exprevpxy002`.",
      },
      {
        id: "at_risk",
        title: "What was at risk",
        kind: "keyvalue",
        body: [
          { label: "System involved", value: "exprevpxy002", absent_reason: null },
          { label: "Account involved", value: null, absent_reason: "the alert did not carry this field" },
        ],
      },
      {
        id: "established",
        title: "What the platform established",
        kind: "list",
        body: { absent: true, reason: "no hypothesis was supported or refuted by a check that could be run" },
      },
    ],
    confidentiality: "Confidential — internal use only",
    ...overrides,
  };
}

describe("the report document", () => {
  it("names the verdict and says which of the run's verdicts it is", () => {
    render(<ReportDocument doc={doc()} />);
    expect(screen.getByText("SUSPICIOUS")).toBeTruthy();
    expect(screen.getByText(/the analyst narrative's own disposition/)).toBeTruthy();
    // The disagreeing roll-up is shown, not hidden behind the headline.
    expect(screen.getByText("MALICIOUS")).toBeTruthy();
    expect(screen.getByText(/These do not agree/)).toBeTruthy();
  });

  it("prints why a value is missing instead of an empty cell", () => {
    render(<ReportDocument doc={doc()} />);
    expect(screen.getByText("the alert did not carry this field")).toBeTruthy();
    expect(screen.getByText(/no hypothesis was supported or refuted/)).toBeTruthy();
  });

  it("resolves inline markdown so a board does not read asterisks", () => {
    render(<ReportDocument doc={doc()} />);
    expect(screen.getByText("an RCE payload").tagName).toBe("STRONG");
    expect(screen.queryByText(/\*\*an RCE payload\*\*/)).toBeNull();
  });

  it("announces an analysis that did not finish", () => {
    render(
      <ReportDocument
        doc={doc({
          integrity: {
            severity: "warning",
            title: "The written analysis behind this report is incomplete",
            detail: "The model's answer did not finish: it is missing sections 5, 6, 7, 8, 9.",
          },
        })}
      />,
    );
    expect(screen.getByText(/analysis behind this report is incomplete/)).toBeTruthy();
    expect(screen.getByText(/missing sections 5, 6, 7, 8, 9/)).toBeTruthy();
  });

  it("shows no such banner on a finished report", () => {
    // The positive control: a warning on every document is one nobody reads.
    render(<ReportDocument doc={doc()} />);
    expect(screen.queryByText(/incomplete/i)).toBeNull();
  });
});
