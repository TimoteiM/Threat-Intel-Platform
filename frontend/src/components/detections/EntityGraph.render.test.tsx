/**
 * The stylesheet, executed, and the legend that decodes it.
 *
 * Everything else about this component is tested through pure helpers, which
 * is where the reasoning lives — but a Cytoscape stylesheet is a data
 * structure TypeScript barely checks: an unknown style key, a malformed
 * selector or a shape name that does not exist fails at `cytoscape()` and
 * never at `tsc`. The restyle that gave every node a dark card and a family
 * accent rewrote every rule in it, so the rules are run here, headlessly,
 * against a graph carrying each state they select on.
 *
 * Headless because jsdom has no canvas: Cytoscape's renderer needs a 2D
 * context and dies painting long before it could tell us anything about the
 * style. Headless still parses every selector and resolves every property,
 * which is the part that can be wrong.
 *
 * This asserts resolved style values, not pixels. What a node looks like on
 * screen is not checkable here, and saying so is the point — see
 * [[session-bound-ui-cannot-be-verified]].
 */

import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import cytoscape from "cytoscape";

import {
  FIXED_ROW,
  GRAPH_STYLE,
  INLINE_CANVAS_HEIGHT,
  Legend,
  MAX_FIT_ZOOM,
  MIN_READABLE_ZOOM,
  canvasRowStyle,
  fitReadable,
  frameStyle,
} from "./EntityGraph";
import { CANVAS, FAMILIES, accentOf } from "./graphLook";

function headless(
  elements: Array<{ group: "nodes" | "edges"; data: Record<string, unknown>; classes?: string }>,
) {
  // `styleEnabled` matters: headless defaults it off, and with it off
  // `.style()` returns the element rather than a resolved value — so the
  // construction test still passes while every assertion about an actual
  // colour or border fails on a type nobody expected. Worth knowing which
  // way it breaks: it is loud, not silent.
  return cytoscape({ headless: true, styleEnabled: true, elements, style: GRAPH_STYLE });
}

function nodeEl(id: string, kind: string, classes: string, extra: Record<string, unknown> = {}) {
  return {
    group: "nodes" as const,
    data: { id, label: `${id}\n${kind}`, kind, accent: accentOf(kind), shape: "round-rectangle", ...extra },
    classes,
  };
}

describe("the stylesheet", () => {
  it("parses every selector and resolves every property", () => {
    // The whole point of this file: nothing before this line runs the style.
    expect(() =>
      headless([
        nodeEl("a", "host", "corroborated host"),
        nodeEl("b", "process", "claimed process"),
        nodeEl("c", "ip", "corroborated ip flagged"),
        nodeEl("d", "account", "corroborated account related"),
        nodeEl("e", "registry_value", "corroborated registry_value group"),
        nodeEl("f", "unparsed", "corroborated unparsed"),
        nodeEl("g", "technique", "claimed technique named", { shape: "round-tag" }),
        nodeEl("h", "technique", "claimed technique", { shape: "round-tag" }),
        nodeEl("i", "file", "corroborated file match"),
        { group: "edges" as const, data: { id: "e1", source: "a", target: "b", label: "spawned", width: 2 }, classes: "corroborated spawned" },
        { group: "edges" as const, data: { id: "e2", source: "b", target: "i", label: "opened file", width: 1 }, classes: "claimed opened_file" },
        { group: "edges" as const, data: { id: "e3", source: "b", target: "c", label: "connected to (inferred)", width: 1 }, classes: "corroborated inferred connected_to" },
        { group: "edges" as const, data: { id: "e4", source: "b", target: "g", label: "evidenced by", width: 1 }, classes: "claimed evidenced_by" },
      ]),
    ).not.toThrow();
  });

  it("gives every node the same card, and the accent to its border", () => {
    // Colour says one thing: which family. It is not also the fill, the
    // severity and the tactic, which is what it used to be.
    const cy = headless([nodeEl("a", "host", "corroborated host")]);
    const n = cy.$id("a");
    expect(n.style("background-color")).toContain("27");           // #1b2029
    expect(n.style("border-color")).toBe(toRgb(FAMILIES.identity.accent));
  });

  it("draws a claim dashed and a finding solid", () => {
    // The one rule this file must never bend.
    const cy = headless([
      nodeEl("a", "file", "corroborated file"),
      nodeEl("b", "file", "claimed file"),
    ]);
    expect(cy.$id("a").style("border-style")).toBe("solid");
    expect(cy.$id("b").style("border-style")).toBe("dashed");
  });

  it("draws a claimed edge dashed", () => {
    const cy = headless([
      nodeEl("a", "host", "corroborated host"),
      nodeEl("b", "file", "corroborated file"),
      { group: "edges" as const, data: { id: "e1", source: "a", target: "b", label: "wrote file", width: 1 }, classes: "claimed wrote_file" },
    ]);
    expect(cy.$id("e1").style("line-style")).toBe("dashed");
  });

  it("gives an inferred link its own colour", () => {
    const cy = headless([
      nodeEl("a", "host", "corroborated host"),
      nodeEl("b", "ip", "corroborated ip"),
      { group: "edges" as const, data: { id: "e1", source: "a", target: "b", label: "connected to (inferred)", width: 1 }, classes: "corroborated inferred connected_to" },
    ]);
    expect(cy.$id("e1").style("line-color")).toBe(toRgb(CANVAS.inferred));
  });

  it("dims a node only a neighbour saw, without hiding it", () => {
    // Drawn, because it is the context the picture exists for. Never at the
    // same weight, and never removed.
    const cy = headless([nodeEl("a", "account", "corroborated account related")]);
    const opacity = Number(cy.$id("a").style("opacity"));
    expect(opacity).toBeLessThan(1);
    expect(opacity).toBeGreaterThan(0.5);
  });

  it("rings a search match in a colour no other state uses", () => {
    const cy = headless([
      nodeEl("a", "file", "corroborated file match"),
      nodeEl("b", "file", "claimed file flagged"),
    ]);
    expect(cy.$id("a").style("border-color")).toBe(toRgb(CANVAS.match));
    expect(cy.$id("b").style("border-color")).toBe(toRgb(CANVAS.flagged));
  });

  it("lets a match win over every other border it could carry", () => {
    // A node can be claimed, flagged, from a neighbour and a match at once.
    // If the answer to "where is the thing I searched for" depended on which
    // other states a node happened to hold, the search would be useless.
    const cy = headless([nodeEl("a", "ip", "claimed ip flagged related match")]);
    expect(cy.$id("a").style("border-color")).toBe(toRgb(CANVAS.match));
  });

  it("gives a named technique room for ATT&CK's own name", () => {
    const cy = headless([
      nodeEl("a", "technique", "claimed technique named", { shape: "round-tag" }),
      nodeEl("b", "technique", "claimed technique", { shape: "round-tag" }),
    ]);
    expect(cy.$id("a").width()).toBeGreaterThan(cy.$id("b").width());
    expect(cy.$id("a").height()).toBeGreaterThan(cy.$id("b").height());
  });

  it("quietens the rules' technique edges, which are context not story", () => {
    const cy = headless([
      nodeEl("a", "process", "corroborated process"),
      nodeEl("b", "technique", "claimed technique", { shape: "round-tag" }),
      { group: "edges" as const, data: { id: "e1", source: "a", target: "b", label: "evidenced by", width: 1 }, classes: "claimed evidenced_by" },
    ]);
    expect(cy.$id("e1").style("label")).toBe("");
  });
});

describe("the legend", () => {
  const counts = { host: 1, account: 2, process: 7, file: 3, ip: 2, technique: 1 };

  it("names the families actually drawn, and counts them", () => {
    render(<Legend counts={counts} showsNeighbours={false} showsInferred={false} />);
    expect(screen.getByText(/hosts and accounts 3/)).toBeTruthy();
    expect(screen.getByText(/processes, files, registry 10/)).toBeTruthy();
  });

  it("leaves out a family with nothing in this picture", () => {
    // The legend says what is in THIS drawing, not what the renderer can draw.
    render(<Legend counts={{ host: 1 }} showsNeighbours={false} showsInferred={false} />);
    expect(screen.queryByText(/addresses, domains, URLs/)).toBeNull();
  });

  it("explains the dimming only when something is dimmed", () => {
    // A faded node with nothing explaining it reads as a rendering fault; a
    // legend entry for a state not in the picture is noise.
    const { unmount } = render(
      <Legend counts={counts} showsNeighbours showsInferred={false} />,
    );
    expect(screen.getByText(/seen only by a related alert or the investigation/)).toBeTruthy();
    unmount();
    render(<Legend counts={counts} showsNeighbours={false} showsInferred={false} />);
    expect(screen.queryByText(/seen only by a related alert/)).toBeNull();
  });

  it("explains an inferred link only when one is drawn", () => {
    const { unmount } = render(
      <Legend counts={counts} showsNeighbours={false} showsInferred />,
    );
    expect(screen.getByText(/link we inferred/)).toBeTruthy();
    unmount();
    render(<Legend counts={counts} showsNeighbours={false} showsInferred={false} />);
    expect(screen.queryByText(/link we inferred/)).toBeNull();
  });

  it("never makes the claim distinction conditional", () => {
    // Everything else in the legend appears only when it is in the picture.
    // This one is always there: it is what the feature rests on.
    render(<Legend counts={{}} showsNeighbours={false} showsInferred={false} />);
    expect(screen.getByText(/claim: parsed or inferred/)).toBeTruthy();
    expect(screen.getByText(/sensor field/)).toBeTruthy();
  });
});

/** Cytoscape resolves colours to `rgb(r,g,b)`. */
function toRgb(hex: string): string {
  const n = parseInt(hex.slice(1), 16);
  return `rgb(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255})`;
}

describe("the readability floor", () => {
  /** A stand-in for Cytoscape's viewport arithmetic.
   *
   *  Not a headless graph: a headless Cytoscape has no viewport, so `fit()`
   *  leaves the zoom at 0 and *every* assertion about the floor passes
   *  whatever the code does. `whatFitGives` is the only input that matters
   *  here, so it is the one thing the test controls. */
  function fakeCy(whatFitGives: number) {
    let zoom = 1;
    const pans: Array<{ x: number; y: number }> = [];
    let centred = 0;
    return {
      cy: {
        fit: () => {
          zoom = whatFitGives;
        },
        zoom: (next?: number | { level: number }) => {
          if (next === undefined) return zoom;
          zoom = typeof next === "number" ? next : next.level;
          return zoom;
        },
        center: () => {
          centred += 1;
        },
        pan: (at: { x: number; y: number }) => {
          pans.push(at);
        },
        elements: () => ({ boundingBox: () => ({ x1: -100, y1: -50 }) }),
      },
      read: () => ({ zoom, pans, centred }),
    };
  }

  const run = (whatFitGives: number) => {
    const { cy, read } = fakeCy(whatFitGives);
    const overflowed = fitReadable(cy as never, 40);
    return { overflowed, ...read() };
  };

  it("stops shrinking before the labels stop being readable", () => {
    // `cy.fit()` will shrink a graph until it fits whatever box it is given,
    // and a 46-node drawing fitted into a 560px panel is a field of grey
    // rectangles: technically complete, and conveying nothing.
    const out = run(0.18);
    expect(out.zoom).toBe(MIN_READABLE_ZOOM);
    expect(out.overflowed).toBe(true);
  });

  it("pans to the top-left of the drawing when it overflows", () => {
    // Otherwise the reader is dropped in the middle of a graph they now have
    // to drag, with no way to know which way the start is.
    const out = run(0.18);
    expect(out.pans).toEqual([
      { x: 40 + 100 * MIN_READABLE_ZOOM, y: 40 + 50 * MIN_READABLE_ZOOM },
    ]);
  });

  it("does not blow a small graph up past a comfortable size", () => {
    const out = run(4);
    expect(out.zoom).toBe(MAX_FIT_ZOOM);
    expect(out.centred).toBe(1);
    expect(out.overflowed).toBe(false);
  });

  it("leaves a graph that already fits exactly where fit put it", () => {
    // The common case, and the control for both clamps: neither may fire.
    const out = run(0.9);
    expect(out.zoom).toBe(0.9);
    expect(out.overflowed).toBe(false);
    expect(out.pans).toEqual([]);
    expect(out.centred).toBe(0);
  });
});

describe("the fullscreen frame", () => {
  // jsdom does no layout, so nothing here can measure a pixel. What it can
  // check is the rule the pixels came out of: which row of the frame claims
  // the spare height. That is exactly what was wrong — the frame handed it
  // out by position (`grid-template-rows: auto minmax(0, 1fr) auto`), the
  // search box was added above the canvas, and the search box took the
  // screen. See [[silent-registries-when-adding-a-feature]]: a list keyed by
  // position stops applying the moment the thing it describes moves.

  it("gives the spare height to the canvas row and to nothing else", () => {
    const frame = frameStyle(true);
    const canvas = canvasRowStyle(true, false);

    expect(canvas.flex).toBe("1 1 0");
    expect(FIXED_ROW.flexGrow).toBe(0);

    // The frame must not allocate height positionally: with a row template,
    // a row added or reordered silently changes who grows.
    expect(frame.display).toBe("flex");
    expect(frame.flexDirection).toBe("column");
    expect(frame.gridTemplateRows).toBeUndefined();
    expect(frame.gridTemplateAreas).toBeUndefined();
  });

  it("passes that height on to the canvas rather than stopping at the row", () => {
    // The container inside is `height: 100%`. A percentage of an auto-sized
    // grid row is indefinite and falls back to auto, which is how a
    // full-height row can still hold a short canvas.
    expect(canvasRowStyle(true, false).gridTemplateRows).toBe("minmax(0, 1fr)");
    expect(canvasRowStyle(true, false).minHeight).toBe(0);
  });

  it("leaves the inline graph on its fixed height", () => {
    // The control: neither clamp of the fullscreen case may leak into the
    // page, where the graph sits in a column of other content and a row that
    // grew would push the rest of the report off the screen.
    const frame = frameStyle(false);
    const canvas = canvasRowStyle(false, false);

    expect(frame.position).toBeUndefined();
    expect(frame.display).toBe("grid");
    expect(canvas.flex).toBeUndefined();
    expect(canvas.gridTemplateRows).toBeUndefined();
    expect(INLINE_CANVAS_HEIGHT).toBe(560);
  });

  it("keeps the side panel a fixed column in both", () => {
    expect(canvasRowStyle(true, true).gridTemplateColumns).toBe("minmax(0, 1fr) 320px");
    expect(canvasRowStyle(false, true).gridTemplateColumns).toBe("minmax(0, 1fr) 320px");
    expect(canvasRowStyle(true, false).gridTemplateColumns).toBe("minmax(0, 1fr)");
  });
});
