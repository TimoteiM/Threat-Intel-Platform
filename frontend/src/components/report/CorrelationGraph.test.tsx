/**
 * What the correlation graph says about what it is not showing.
 *
 * The drawing itself is `EntityGraph`, tested through its own helpers. What is
 * specific to this page is the set of sentences around it, and every one of
 * them exists because the absence it describes would otherwise read as a
 * finding: a window with no neighbours as a quiet host, a run with no log
 * context as a quiet hour, a skewed clock as no clock problem at all.
 */

import { describe, expect, it } from "vitest";

import { correlationBanners } from "./CorrelationGraph";
import type { CorrelationGraph } from "@/lib/api";

function graph(over: Partial<CorrelationGraph> = {}): CorrelationGraph {
  return {
    nodes: [],
    edges: [],
    counts: {},
    attack: { corroborated: 0, claimed: 0 },
    anchor: {
      run_id: "r1",
      host: "LABORATORVM002",
      account: null,
      detection: "Injection-capable access",
      rule_id: "102249",
      at: "2026-12-16T12:00:00+00:00",
      severity: 75,
      verdict: "benign",
    },
    scope: "all",
    window_hours: 24,
    related: [],
    investigation: {
      events_read: 500,
      truncated: true,
      status: "collected",
      window_start: "2026-12-16T11:50:00+00:00",
      window_end: "2026-12-16T12:10:00+00:00",
      host_clock_skewed: false,
      host_clock_skew_seconds: 13.6,
    },
    ...over,
  } as CorrelationGraph;
}

const texts = (g: CorrelationGraph) => correlationBanners(g).map((r) => r.text).join(" ");

describe("what the correlation graph admits to", () => {
  it("says a skewed host clock was not what the events were searched by", () => {
    // 2.9% of runs skew past their own window. A graph built on the wrong two
    // hours looks exactly like one built on the right two.
    const rows = correlationBanners(
      graph({
        investigation: {
          ...graph().investigation,
          host_clock_skewed: true,
          host_clock_skew_seconds: 7784.2,
        },
      }),
    );
    const skew = rows.find((r) => r.text.includes("clock"));
    expect(skew).toBeDefined();
    expect(skew!.text).toContain("130 minutes apart");
    expect(skew!.text).toContain("indexed by");
  });

  it("stays quiet about a clock that agreed", () => {
    expect(texts(graph())).not.toContain("clock");
  });

  it("says nothing was collected rather than letting it read as a quiet host", () => {
    const out = texts(
      graph({ investigation: { ...graph().investigation, events_read: null } }),
    );
    expect(out).toContain("No log context was collected");
    expect(out).toContain("not a quiet host");
  });

  it("does not claim a retrieval gap when events were read", () => {
    expect(texts(graph())).not.toContain("No log context");
  });

  it("explains an empty window as an empty window, and says what to try", () => {
    const out = texts(graph({ related: [] }));
    expect(out).toContain("No other alert on this host falls inside 24h");
    expect(out).toContain("Widening the window");
  });

  it("says when the narrower scope is the reason there are no neighbours", () => {
    // Otherwise "no other alert on this host" would be asserted by a view that
    // deliberately did not look for any.
    const out = texts(graph({ scope: "alert" }));
    expect(out).toContain("Only this alert's own observations");
    expect(out).not.toContain("No other alert on this host");
  });

  it("stops explaining the empty window once there are neighbours", () => {
    const out = texts(
      graph({
        related: [
          {
            run_id: "r2",
            rule_id: "60104",
            detection: "User account locked out",
            at: "2026-12-16T11:00:00+00:00",
            severity: 94,
            verdict: "benign",
            read: true,
          },
        ],
      }),
    );
    expect(out).not.toContain("No other alert on this host");
  });

  it("names the window it actually asked for", () => {
    expect(texts(graph({ window_hours: 6 }))).toContain("inside 6h");
  });
});
