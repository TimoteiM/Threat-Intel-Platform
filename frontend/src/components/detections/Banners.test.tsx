/**
 * The rows above an entity graph.
 *
 * `draw_summary` is why this file exists. The backend has computed "why the
 * drawing is this size" since the case graph shipped, served it on the case
 * graph endpoint, and no page in this app read the field — so a two-node graph
 * drawn from 1,889 alerts of a source with no field map read as broken for the
 * whole of that time. A correct graph that reads as a broken one is a defect
 * in the graph, and the explanation only counts once it is on screen.
 */

import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";

import { Banners, type GraphSubject } from "./EntityGraph";
import type { EntityGraphData } from "@/lib/api";

const SUBJECT: GraphSubject = {
  noun: "case",
  chainPreamble: "On this case the chain runs",
  exportBase: "case-61",
  stampLabel: "Case #61",
};

const WINDOW: GraphSubject = { ...SUBJECT, noun: "window" };

function graph(over: Partial<EntityGraphData> = {}): EntityGraphData {
  return {
    nodes: [],
    edges: [],
    counts: {},
    attack: { corroborated: 0, claimed: 0 },
    ...over,
  } as EntityGraphData;
}

describe("the banners above an entity graph", () => {
  it("puts the size explanation on the page", () => {
    render(
      <Banners
        subject={SUBJECT}
        data={graph({
          draw_summary: {
            nodes: 2,
            alerts_in_case: 1889,
            alerts_read: 300,
            headline:
              "300 of the 300 alerts read came from appsec-agent, which this " +
              "platform has no field map for — so almost nothing in this case " +
              "could be examined.",
            also: [],
            severity: "primary",
          },
        })}
      />,
    );
    expect(screen.getByText(/no field map for/)).toBeTruthy();
  });

  it("keeps the footnotes as footnotes", () => {
    render(
      <Banners
        subject={SUBJECT}
        data={graph({
          draw_summary: {
            nodes: 46,
            alerts_in_case: 58,
            alerts_read: 11,
            headline: null,
            also: ["47 further alerts were not read"],
            severity: "note",
          },
        })}
      />,
    );
    expect(screen.getByText(/47 further alerts were not read/)).toBeTruthy();
  });

  it("does not say the same thing twice when coverage already said it", () => {
    // `coverage.note` and the draw summary's bounded-read footnote are the
    // same fact in two voices. Two warnings about one thing read as two
    // problems.
    render(
      <Banners
        subject={SUBJECT}
        data={graph({
          coverage: {
            alerts_read: 300,
            alerts_dropped: 261,
            note: "Drawn from the 300 most severe of 561 alerts; 261 were not read.",
          },
          draw_summary: {
            nodes: 56,
            alerts_in_case: 561,
            alerts_read: 300,
            headline: null,
            also: ["261 further alerts were not read: the graph takes the most severe first"],
            severity: "note",
          },
        })}
      />,
    );
    expect(screen.getAllByText(/not read/)).toHaveLength(1);
  });

  it("says nothing at all when the drawing is proportionate", () => {
    const { container } = render(
      <Banners subject={SUBJECT} data={graph({ draw_summary: null })} />,
    );
    expect(container.firstChild).toBeNull();
  });

  it("names what the alerts were gathered by", () => {
    // "8 alerts in this case" on an alert page sends a reader looking for a
    // case number that was never assigned.
    render(
      <Banners
        subject={WINDOW}
        data={graph({
          sources: {
            by_source: [
              { source: "appsec-agent", alerts: 8, mapped: false, entities: 0 },
            ],
            unmapped: ["appsec-agent"],
          },
        })}
      />,
    );
    expect(screen.getByText(/8 alerts in this window/)).toBeTruthy();
  });

  it("carries the caller's own rows through", () => {
    render(
      <Banners
        subject={WINDOW}
        data={graph()}
        extra={[{ tone: "#F59F00", text: "The host's own clock is 130 minutes out." }]}
      />,
    );
    expect(screen.getByText(/130 minutes out/)).toBeTruthy();
  });

  it("warns when most of what is drawn is a claim", () => {
    render(
      <Banners
        subject={SUBJECT}
        data={graph({
          integrity: { edges_claimed: 9, edges_corroborated: 1 },
        })}
      />,
    );
    expect(screen.getByText(/90% of the relationships drawn here are claims/)).toBeTruthy();
  });
});
