"use client";

/**
 * A set of alerts drawn as what happened.
 *
 * Entities are nodes and alerts are witnesses on them, so the same binary
 * reached by persistence and by credential access is one node with two
 * inbound edges rather than two leaves nobody connects.
 *
 * What gathered the alerts is the caller's business: a case draws its
 * membership, an alert's correlation graph draws its host over a window. This
 * file knows only nodes, edges and what is honestly claimed about them —
 * everything case-shaped moved into `CaseGraph.tsx` when the alert page grew a
 * correlation graph, because a second copy of 1,200 lines would have become a
 * second renderer, and the two would have drifted on what a claim looks like.
 *
 * The one rule this file must never bend: a claim and a finding never look
 * the same. Of the 30,903 ATT&CK mappings in this estate 40 are confirmed,
 * and a graph is far more persuasive than a table — so a dashed edge looking
 * less impressive than a solid one is the point, not a defect to style away.
 *
 * Cytoscape rather than the reactflow used elsewhere in this app: compound
 * nodes give the host bands, and fcose/dagre are layouts reactflow would make
 * us hand-build.
 */

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import cytoscape, { type Core, type ElementDefinition } from "cytoscape";
import fcose from "cytoscape-fcose";
import dagre from "cytoscape-dagre";
import { EXTERNAL_BAND, planBands } from "./bands";
import {
  LABEL_MAX_PX,
  type Measure,
  approximateMeasurer,
  canvasMeasurer,
  captionLines,
  fitToWidth,
  wrapToWidth,
} from "./nodeLabel";
import {
  CANVAS,
  FAMILIES,
  KINDS,
  type Family,
  accentOf,
  edgeVerb,
  BASIS_WORDS,
  kindLook,
  pluralise,
  severityState,
  SEVERITY_COLOURS,
} from "./graphLook";
import { stampPng } from "./exportStamp";
import { planTimeline, type TimelinePlan } from "./timeline";
import { IndicatorPanel } from "./IndicatorPanel";
import { TECHNIQUE_PANEL_KEYS, TechniquePanel } from "./TechniquePanel";
import { recentre } from "./viewport";
import type { CaseGraphNode, EntityGraphData } from "@/lib/api";

let registered = false;
function register() {
  if (registered) return;
  cytoscape.use(fcose);
  cytoscape.use(dagre);
  registered = true;
}

type Mode = "narrative" | "topology" | "timeline";

/** One zoom-button step. The factor ReactFlow's own controls used, which is
 *  what v1 of this graph shipped with before the move to Cytoscape dropped
 *  the controls altogether. */
const ZOOM_STEP = 1.2;

/* Nodes are no longer tinted by ATT&CK tactic, and the tactic lists this file
 * used to carry are gone with it.
 *
 * Colour had three jobs here: entity type in Topology, tactic in Narrative,
 * and severity on every border in both. Three meanings on one channel is no
 * meaning at all, and the tactic tint was the one with the least to say — a
 * node's tactic is already written on the technique card it hangs off, and
 * walking it back along the edges to tint a process was an inference the
 * drawing never declared.
 *
 * Tactic still arrives with the graph (`attrs.tactic` per technique node,
 * `attack.tactic_order` for the ordering, from the pinned catalogue of all
 * 858) and `TechniquePanel` shows it. Nothing here reads it. */

/** The node card, and what the caption says out loud.
 *
 * Three lines at most on an ordinary card (132x44 at font-size 10, line-height
 * 1.35), and a named technique gets a taller one so ATT&CK's own name fits:
 * "T1027.006" says nothing to anyone who has not memorised the catalogue, and
 * "Obfuscated Files or Information: HTML Smuggling" is the whole point of
 * drawing the node.
 *
 * The caption is where every state is written in words as well as drawn:
 * `claim`, `flagged`, `investigation`, `related`, `retired`. Colour and line
 * style are not readable by everyone, and the PNG export may be read in
 * monochrome — so neither is ever the only channel.
 *
 * Caption parts never get an ellipsis. Each one is a whole meaning, and
 * "cla…" would turn the distinction this graph exists to protect into noise;
 * they wrap onto another line instead. Only the name line is truncated, and on
 * measured width rather than a character count — in a proportional font
 * eighteen W's and "Disable or Modif…" are nothing like the same width.
 */
export const NODE_WIDTH = 132;
export const NODE_HEIGHT = 44;
export const TECHNIQUE_NAME_MAX_PX = 164;
export const SMALL_TAG_MAX_PX = 94;

/** Whether the alert being looked at witnessed this node.
 *
 *  Undefined on a case graph, where every alert belongs to the set equally. */
const seenByAnchor = (node: CaseGraphNode): boolean => node.anchor !== false;

/** Where a node this alert did not name came from, in one word.
 *
 *  `investigation` is this platform's own retrieval around the alert;
 *  `related` is a different alert on the same host. They are different
 *  evidence and a reader who cannot tell them apart reads our own search as
 *  the detection. */
export function originWord(node: CaseGraphNode): "related" | "investigation" | null {
  if (!seenByAnchor(node)) return "related";
  if (node.attrs?.from_investigation === true) return "investigation";
  return null;
}

export function labelOf(node: CaseGraphNode, measure: Measure): string {
  const look = kindLook(node.kind);
  const attrs = (node.attrs || {}) as Record<string, unknown>;
  const notes = [
    attrs.flagged ? "flagged" : "",
    originWord(node) ?? "",
    node.status === "claimed" ? "claim" : "",
  ].filter(Boolean) as string[];

  if (node.kind === "technique") {
    const id = node.label;
    // A technique that absorbed its own parent stands for two ATT&CK ids. Two
    // otherwise identical graphs can draw different node counts — because
    // their provenance differs, which is the point — and that is only readable
    // if the surviving node says so.
    const folded = typeof attrs.absorbed_parent === "string" ? " +1" : "";
    // No name means the id is not ATT&CK's: it stands alone rather than
    // borrowing a name from anywhere, and the panel carries the absence.
    const named = typeof attrs.short_name === "string" && attrs.short_name !== "";
    const name = named
      ? wrapToWidth(String(attrs.short_name), TECHNIQUE_NAME_MAX_PX, 2, measure)
      : [];
    const caption = captionLines(
      [attrs.retired === true ? "retired technique" : "technique", ...notes],
      named ? TECHNIQUE_NAME_MAX_PX : SMALL_TAG_MAX_PX,
      measure,
    );
    return [`${look.glyph} ${id}${folded}`, ...name, ...caption].join("\n");
  }

  const kind = attrs.group ? pluralise(look.caption) : look.caption;
  return [
    `${look.glyph}  ${fitToWidth(node.label, LABEL_MAX_PX - 16, measure)}`,
    ...captionLines([kind, ...notes], LABEL_MAX_PX, measure),
  ].join("\n");
}

/** The zoom below which the labels stop being readable.
 *
 *  `cy.fit()` will shrink a graph until it fits whatever box it is given, and
 *  a 46-node drawing fitted into a 560px panel is a field of grey rectangles:
 *  the picture is technically complete and conveys nothing. Below this, the
 *  drawing stops shrinking and overflows instead, and the frame says so —
 *  a graph you must drag is more use than one you cannot read. */
export const MIN_READABLE_ZOOM = 0.55;

/** And a small graph is not blown up past a comfortable size either. */
export const MAX_FIT_ZOOM = 1.2;

/** Fit, but never below readable and never past comfortable.
 *
 *  Returns whether the floor bit, so the caller can offer the hint. */
export function fitReadable(cy: Core, padding = 40): boolean {
  cy.fit(undefined, padding);
  if (cy.zoom() > MAX_FIT_ZOOM) {
    cy.zoom(MAX_FIT_ZOOM);
    cy.center();
    return false;
  }
  if (cy.zoom() < MIN_READABLE_ZOOM) {
    const box = cy.elements().boundingBox();
    cy.zoom(MIN_READABLE_ZOOM);
    cy.pan({
      x: padding - box.x1 * MIN_READABLE_ZOOM,
      y: padding - box.y1 * MIN_READABLE_ZOOM,
    });
    return true;
  }
  return false;
}

/** How tall the canvas is when the frame is not filling the screen. */
export const INLINE_CANVAS_HEIGHT = 560;

/** The fullscreen frame: a column of rows, where each row states for itself
 *  whether it takes the spare height.
 *
 *  This used to be `grid-template-rows: auto minmax(0, 1fr) auto`, which gives
 *  the spare height to whichever child happens to sit in the second row. That
 *  was the canvas until a search box was added above it; then the search box
 *  inherited the whole screen, the input floated in the middle of an empty
 *  field, and the drawing was squeezed into a strip along the bottom. Nothing
 *  in the template named the canvas, so nothing objected.
 *
 *  Flex instead: `canvasRowStyle` is the only row that asks to grow, so a row
 *  added before or after it changes nothing. */
export function frameStyle(fullscreen: boolean): React.CSSProperties {
  if (!fullscreen) return { display: "grid", gap: 10 };
  return {
    position: "fixed",
    inset: 0,
    zIndex: 1000,
    display: "flex",
    flexDirection: "column",
    gap: 10,
    padding: 12,
    background: "var(--surface, #1a1b1e)",
  };
}

/** A row of the frame that is only as tall as its content. */
export const FIXED_ROW: React.CSSProperties = { flexGrow: 0, flexShrink: 0 };

/** The canvas and its side panel: the one row that grows.
 *
 *  `flex: 1 1 0` claims the spare height; the single `minmax(0, 1fr)` row
 *  passes it on, so the `height: 100%` on the Cytoscape container has a
 *  definite height to be a percentage of rather than falling back to auto. */
export function canvasRowStyle(fullscreen: boolean, selected: boolean): React.CSSProperties {
  return {
    display: "grid",
    gridTemplateColumns: selected ? "minmax(0, 1fr) 320px" : "minmax(0, 1fr)",
    gridTemplateRows: fullscreen ? "minmax(0, 1fr)" : undefined,
    gap: 10,
    minHeight: 0,
    flex: fullscreen ? "1 1 0" : undefined,
  };
}

/** The stylesheet, lifted to module scope so it can be validated without a
 *  renderer. Cytoscape checks every selector and style key when it builds a
 *  graph, and jsdom has no canvas to build one on — so a headless instance
 *  over this array is the only place a bad selector or an unknown property
 *  is caught before a browser does it. */
export const GRAPH_STYLE = [
        {
          // Every node is the same neutral card. Colour says one thing —
          // which family — and the border style and the caption carry the
          // rest, because a reader who cannot see colour, or who prints the
          // PNG, must still be able to tell a claim from a finding.
          selector: "node",
          style: {
            shape: "data(shape)" as never,
            width: NODE_WIDTH,
            height: NODE_HEIGHT,
            "background-color": CANVAS.card,
            "border-width": 1.5,
            "border-color": "data(accent)",
            label: "data(label)",
            color: CANVAS.text,
            "font-size": 10,
            "line-height": 1.35,
            "text-wrap": "wrap",
            // A backstop, not the mechanism: the label is already fitted on
            // measured width in `labelOf`. If that measurement is ever wrong
            // this wraps inside the node rather than spilling across the
            // canvas.
            "text-max-width": `${LABEL_MAX_PX}px`,
            "text-valign": "center",
            "text-halign": "center",
          },
        },
        // The story's spine gets a heavier outline: a reader's eye should land
        // on what ran and where before it lands on what it touched.
        { selector: "node.host, node.process", style: { "border-width": 2.5 } },
        {
          selector: "node.technique",
          style: { width: 118, height: 44, "background-color": CANVAS.techniqueCard, color: CANVAS.mutedText },
        },
        {
          // Room for ATT&CK's own name. "T1027.006" says nothing to anyone who
          // has not memorised the catalogue.
          selector: "node.technique.named",
          style: { width: 196, height: 66, "text-max-width": `${TECHNIQUE_NAME_MAX_PX + 4}px` },
        },
        {
          // A claim is visibly provisional, and says "claim" in its caption.
          selector: "node.claimed",
          style: { "border-style": "dashed", color: CANVAS.mutedText },
        },
        { selector: "node.group", style: { "border-style": "double", "border-width": 4 } },
        { selector: "node.unparsed", style: { "border-style": "dotted", color: CANVAS.mutedText } },
        { selector: "node.related", style: { opacity: 0.72 } },
        {
          // Threat intelligence flagged this value: the one alarm colour on
          // the canvas, with "flagged" in the caption beside it.
          selector: "node.flagged",
          style: { "border-color": CANVAS.flagged, "border-width": 2.5, "background-color": "#2a1c21" },
        },
        {
          selector: "edge",
          style: {
            label: "data(label)",
            "font-size": 8.5,
            color: CANVAS.edgeText,
            "text-rotation": "autorotate" as never,
            "text-background-color": CANVAS.background,
            "text-background-opacity": 0.9,
            "text-background-padding": "2px" as never,
            "curve-style": "bezier",
            "target-arrow-shape": "triangle",
            "arrow-scale": 0.8,
            width: "data(width)",
            "line-color": CANVAS.edge,
            "target-arrow-color": CANVAS.edge,
          },
        },
        {
          // Dashed means claimed. This is the distinction the whole feature
          // rests on and it is not negotiable for visual balance.
          selector: "edge.claimed",
          style: { "line-style": "dashed", "line-dash-pattern": [5, 4] as never, opacity: 0.7 },
        },
        {
          // A link this platform drew between two facts rather than read from
          // one. Its own colour, and "(inferred)" in its label.
          selector: "edge.inferred",
          style: { "line-color": CANVAS.inferred, "target-arrow-color": CANVAS.inferred },
        },
        {
          // The rules' techniques are context, not the story: quieter, and
          // unlabelled, because "evidenced by" on twenty edges is noise.
          selector: "edge.evidenced_by, edge.refines",
          style: { opacity: 0.45, label: "" },
        },
        {
          selector: "edge.muted-edge",
          // `opacity` covers the arrow too; the typed subset of Cytoscape's
          // style keys has no `target-arrow-opacity`.
          style: { opacity: 0.06, label: "" },
        },
        {
          selector: "node.band",
          style: {
            label: "data(label)",
            "text-valign": "top",
            "text-halign": "center",
            "font-size": 11,
            "font-weight": "bold",
            color: CANVAS.mutedText,
            "background-opacity": 0.05,
            "background-color": FAMILIES.identity.accent,
            "border-width": 1,
            "border-color": "#495057",
            "border-style": "dotted",
            shape: "round-rectangle",
            // Valid Cytoscape compound-node padding; absent from @types.
            padding: 18,
          } as never,
        },
        {
          selector: "node.band-external",
          style: { "background-color": FAMILIES.network.accent, "border-color": FAMILIES.network.accent },
        },
        {
          selector: ".on-path",
          style: { "line-color": "#FFD43B", "target-arrow-color": "#FFD43B", "z-index": 20 },
        },
        { selector: "node.on-path", style: { "border-color": "#FFD43B", "border-width": 4 } },
        {
          // The search's matches: a ring no other state uses, applied last so
          // it wins over every one of them.
          selector: "node.match",
          style: { "border-color": CANVAS.match, "border-width": 4, "border-style": "solid", opacity: 1 },
        },
        {
          selector: "node:selected",
          style: { "border-color": CANVAS.focus, "border-width": 3, "border-style": "solid" },
        },
] as never;

/** Ticks, lane labels and the untimed gutter, drawn over the canvas.
 *
 *  Furniture, not graph nodes. As nodes they would join the layout, the fit,
 *  the collapse and the PNG export, and an analyst could select a tick.
 */
function TimelineAxis({ plan }: { plan: TimelinePlan }) {
  const line = "1px solid var(--border)";
  return (
    <div
      aria-hidden
      style={{ position: "absolute", inset: 0, pointerEvents: "none", fontSize: 10 }}
    >
      {/* The gutter, labelled, and visibly outside the plotted range so a
          node parked in it does not read as "happened first". */}
      {plan.untimed.length ? (
        <>
          <div
            style={{
              position: "absolute", left: 0, top: 0, bottom: 0,
              width: plan.plotLeft - 24, borderRight: line,
              background: "rgba(255,255,255,0.02)",
            }}
          />
          <div
            style={{
              position: "absolute", left: 8, top: 8, color: "var(--text-muted)",
              maxWidth: plan.plotLeft - 40,
            }}
          >
            {plan.untimed.length} not timed
          </div>
        </>
      ) : null}

      {plan.ticks.map((tick) => (
        <React.Fragment key={tick.x}>
          <div
            style={{
              position: "absolute", left: tick.x, top: 56, bottom: 22,
              borderLeft: line, opacity: 0.45,
            }}
          />
          <div
            style={{
              position: "absolute", left: tick.x, bottom: 4,
              transform: "translateX(-50%)", color: "var(--text-muted)",
              whiteSpace: "nowrap",
            }}
          >
            {tick.label}
          </div>
        </React.Fragment>
      ))}

      {plan.lanes.map((lane) => (
        <React.Fragment key={lane.key}>
          <div
            style={{
              position: "absolute", left: plan.plotLeft - 20, right: 8, top: lane.y - 26,
              borderTop: line, opacity: 0.3,
            }}
          />
          <div
            style={{
              position: "absolute", left: 8, top: lane.y - 22,
              color: "var(--text-muted)", maxWidth: plan.plotLeft - 32,
              overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
            }}
            title={lane.label}
          >
            {lane.label}
          </div>
        </React.Fragment>
      ))}

      {/* Why this axis is the kind of axis it is. A sequence axis that looked
          like a clock would be claiming a precision the data does not have. */}
      <div
        style={{
          position: "absolute", left: 8, top: 32, right: 8,
          color: "var(--text-muted)", opacity: 0.9,
        }}
      >
        {plan.scaleNote}
      </div>
    </div>
  );
}


/** What the alerts were gathered by, in the words the drawing uses.
 *
 *  Every sentence this component writes about the set needs a noun, and the
 *  wrong one sends a reader looking for something that does not exist: "seen
 *  in 56 alerts outside this case" on an alert page invites a hunt for a case
 *  number that was never assigned. */
export interface GraphSubject {
  /** Used inside a sentence: "outside this case", "outside this window". */
  noun: string;
  /** "On this case the chain runs …" */
  chainPreamble: string;
  /** Base for the exported file names, without an extension. */
  exportBase: string;
  /** Printed on the exported PNG beside the ATT&CK release. */
  stampLabel: string | null;
}

export default function EntityGraph({
  data,
  subject,
  banners,
  controls,
  footer,
  bands: bandsProp,
}: {
  data: EntityGraphData;
  subject: GraphSubject;
  /** Rows the caller wants above the canvas, in the caller's own words.
   *  The generic ones — unreadable sources, a bounded read, a graph past the
   *  point it stays readable — are built here from the graph itself. */
  banners?: Array<{ tone: string; text: string }>;
  /** Extra header chips, placed before the view switch: a window selector, a
   *  scope toggle. */
  controls?: React.ReactNode;
  /** Anything that belongs under the drawing, such as the list of alerts it
   *  was drawn from. */
  footer?: React.ReactNode;
  /** Group nodes into host and external bands in Narrative mode.
   *
   *  On a case the bands are the structure: many hosts, and which machine a
   *  process ran on is the first question. One alert's correlation graph is
   *  one host by construction, so a band around nearly every node is a box
   *  that says nothing and costs the layout its width. */
  bands?: boolean;
}) {
  const bandsEnabled = bandsProp ?? true;
  const [mode, setMode] = useState<Mode>("narrative");
  const [selected, setSelected] = useState<CaseGraphNode | null>(null);
  const [pathOnly, setPathOnly] = useState(false);
  const [fullscreen, setFullscreen] = useState(false);
  const [query, setQuery] = useState("");
  /** The drawing hit its readability floor and overflows the frame. */
  const [overflowing, setOverflowing] = useState(false);
  const [timelinePlan, setTimelinePlan] = useState<TimelinePlan | null>(null);
  const container = useRef<HTMLDivElement | null>(null);
  const frame = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  // Read inside the fullscreen transition, which must not depend on the
  // render that triggered it.
  const selectedRef = useRef<CaseGraphNode | null>(null);
  selectedRef.current = selected;

  /** Measured with the font the labels are drawn in, so truncation matches
   *  what the canvas renders. Falls back to a pessimistic average when no 2D
   *  context is available — a stubbed context reports every string as 0px
   *  wide, which would silently say every label fits. */
  const measure = useMemo<Measure>(() => {
    const family =
      (typeof window !== "undefined" && container.current
        ? window.getComputedStyle(container.current).fontFamily
        : "") || "sans-serif";
    return canvasMeasurer(`10px ${family}`) || approximateMeasurer();
  }, []);

  /** Which nodes the search box matches.
   *
   *  Over the label and the technique name, case-folded, substring — the
   *  question an analyst brings to a graph is "is this hash in here", and a
   *  fuzzy match would answer a question they did not ask. Matches get a ring
   *  no other state uses; nothing is hidden, because a graph that removes what
   *  does not match stops being a picture of the incident.
   */
  const matches = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return new Set<string>();
    const found = new Set<string>();
    (data?.nodes || []).forEach((node) => {
      const attrs = (node.attrs || {}) as Record<string, unknown>;
      const hay = [
        node.label,
        typeof attrs.short_name === "string" ? attrs.short_name : "",
        node.kind,
      ]
        .join(" ")
        .toLowerCase();
      if (hay.includes(needle)) found.add(node.id);
    });
    return found;
  }, [data, query]);

  const byId = useMemo(() => {
    const map = new Map<string, CaseGraphNode>();
    (data?.nodes || []).forEach((n) => map.set(n.id, n));
    return map;
  }, [data]);

  /** The causal path from the entry node to the highest-value asset touched. */
  const highlighted = useMemo(() => {
    if (!data) return new Set<string>();
    const outgoing = new Map<string, string[]>();
    data.edges.forEach((e) => {
      outgoing.set(e.source, [...(outgoing.get(e.source) || []), e.target]);
    });
    const inbound = new Set(data.edges.map((e) => e.target));
    const entries = data.nodes.filter(
      (n) => !inbound.has(n.id) && (n.kind === "file" || n.kind === "process"),
    );
    // The most valuable thing reached: a confirmed crown jewel first, then a
    // host somebody pivoted to, then the last host in the chain.
    const targets = data.nodes.filter(
      (n) =>
        n.kind === "host" &&
        (n.criticality?.tier === "crown_jewel" || n.criticality?.state === "proposed"),
    );
    const goal = targets[0] || data.nodes.find((n) => n.kind === "host" && n.status === "claimed");
    if (!goal || !entries.length) return new Set<string>();
    for (const entry of entries) {
      const queue: string[][] = [[entry.id]];
      const seen = new Set<string>([entry.id]);
      while (queue.length) {
        const path = queue.shift()!;
        const head = path[path.length - 1];
        if (head === goal.id) return new Set(path);
        for (const next of outgoing.get(head) || []) {
          if (seen.has(next)) continue;
          seen.add(next);
          queue.push([...path, next]);
        }
      }
    }
    return new Set<string>();
  }, [data]);

  const elements = useMemo<ElementDefinition[]>(() => {
    if (!data) return [];
    const out: ElementDefinition[] = [];
    const visible = new Set(
      pathOnly && highlighted.size ? Array.from(highlighted) : data.nodes.map((n) => n.id),
    );

    // Which band each visible node sits in, decided before any band is drawn.
    // The rules, and why each exists, are in `bands.ts` — extracted so they
    // can be tested without a browser.
    const bands =
      bandsEnabled && mode === "narrative"
        ? planBands(data.nodes, visible)
        : { parentOf: new Map<string, string>(), drawn: [], labelOf: new Map<string, string>() };
    const parentOf = bands.parentOf;
    bands.drawn.forEach((bandId) => {
      out.push({
        data: { id: bandId, label: bands.labelOf.get(bandId), band: true },
        classes: bandId === EXTERNAL_BAND ? "band band-external" : "band",
      });
    });

    // Lighter for what only a neighbour saw — but only when something else in
    // the drawing was seen by this alert. With no neighbour drawn, nothing is
    // dimmed, so a graph of one alert never looks half-evidenced.
    const mixed = data.nodes.some((n) => n.anchor === false);

    data.nodes.forEach((node) => {
      if (!visible.has(node.id)) return;
      const look = kindLook(node.kind);
      const attrs = (node.attrs || {}) as Record<string, unknown>;
      const parent = parentOf.get(node.id);
      out.push({
        data: {
          id: node.id,
          label: labelOf(node, measure),
          kind: node.kind,
          parent,
          // The one thing colour says: which family this belongs to. Severity
          // is a word in the panel and the header, not a fourth meaning on a
          // channel already carrying type, claim and match.
          accent: accentOf(node.kind),
          shape: look.shape,
          onPath: highlighted.has(node.id) ? 1 : 0,
          pivots: node.pivot_alerts || 0,
        },
        classes: [
          node.status === "claimed" ? "claimed" : "corroborated",
          highlighted.has(node.id) ? "on-path" : "",
          attrs.group ? "group" : "",
          attrs.flagged ? "flagged" : "",
          // Drawn, because it is the context the picture exists for, but never
          // at the same weight as what this alert itself witnessed.
          mixed && node.anchor === false ? "related" : "",
          node.kind,
          typeof attrs.short_name === "string" && attrs.short_name ? "named" : "",
          matches.has(node.id) ? "match" : "",
        ]
          .filter(Boolean)
          .join(" "),
      });
    });

    data.edges.forEach((edge, index) => {
      if (!visible.has(edge.source) || !visible.has(edge.target)) return;
      const attrs = (edge.attrs || {}) as Record<string, unknown>;
      const verb = edgeVerb(edge.kind);
      out.push({
        data: {
          id: `e${index}`,
          source: edge.source,
          target: edge.target,
          // A verb, so the drawing reads as a sentence; and an inferred link
          // says so in the label as well as in its colour.
          label: attrs.inferred ? `${verb} (inferred)` : verb,
          width: Math.min(6, 1 + Math.log2(Math.max(1, edge.witness_count))),
          onPath:
            highlighted.has(edge.source) && highlighted.has(edge.target) ? 1 : 0,
        },
        classes: [
          edge.status === "claimed" ? "claimed" : "corroborated",
          highlighted.has(edge.source) && highlighted.has(edge.target) ? "on-path" : "",
          attrs.inferred ? "inferred" : "",
          edge.kind,
        ]
          .filter(Boolean)
          .join(" "),
      });
    });
    return out;
  }, [data, mode, highlighted, pathOnly, measure, matches, bandsEnabled]);

  useEffect(() => {
    if (!container.current || !data || !elements.length) return;
    register();
    const cy = cytoscape({
      container: container.current,
      elements,
      wheelSensitivity: 0.2,
      style: GRAPH_STYLE,
      layout: { name: "preset" },
    });
    cyRef.current = cy;

    const layout =
      mode === "topology"
        ? { name: "fcose", animate: false, nodeRepulsion: 9000, idealEdgeLength: 110 }
        : mode === "narrative"
          ? { name: "dagre", rankDir: "LR", nodeSep: 28, rankSep: 90, animate: false }
          : { name: "preset" };

    if (mode === "timeline") {
      // Positions, ticks, lanes and the untimed gutter all come from
      // `planTimeline`, which is pure and tested. What used to be here placed
      // every node at `90 + fraction * 1100` with a pseudo-random y from the
      // id's length, drew no axis, and put a case whose alerts are seconds
      // apart on one coordinate.
      const frame = { width: cy.width(), height: cy.height() };
      const plan = planTimeline(data.nodes, frame);
      setTimelinePlan(plan);
      const where = new Map(plan.placed.map((p) => [p.id, p]));
      cy.nodes().forEach((n) => {
        const at = where.get(n.id());
        if (at) n.position({ x: at.x, y: at.y });
      });
      // Edges are suppressed here and drawn only for a selection: a time axis
      // with every edge on it is a mesh, because the axis already carries the
      // ordering the edges would show.
      cy.edges().addClass("muted-edge");
      setOverflowing(fitReadable(cy));
    } else {
      setTimelinePlan(null);
      cy.layout(layout as never).run();
      setOverflowing(fitReadable(cy));
    }

    cy.on("tap", "node", (event) => {
      const node = byId.get(event.target.id());
      if (node) setSelected(node);
      if (mode === "timeline") {
        // The selection's own edges, and only those: the question a timeline
        // answers about one node is what it touched, not what everything
        // touched.
        cy.edges().addClass("muted-edge");
        event.target.connectedEdges().removeClass("muted-edge");
      }
    });
    cy.on("tap", (event) => {
      if (event.target === cy) {
        setSelected(null);
        if (mode === "timeline") cy.edges().addClass("muted-edge");
      }
    });

    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [elements, mode, data, byId]);

  /** Zoom about the centre of what is on screen, as the buttons always did. */
  const zoomBy = useCallback((factor: number) => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.zoom({
      level: cy.zoom() * factor,
      renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
    });
  }, []);

  const fitToView = useCallback(() => {
    const cy = cyRef.current;
    if (cy) setOverflowing(fitReadable(cy));
  }, []);

  /** Resize the canvas to its frame without moving the drawing.
   *
   *  The layout is never re-run here — positions, the selection and the mode
   *  all live on the one Cytoscape instance, which neither fullscreen nor the
   *  side panel recreates. What a resize would otherwise change is which part
   *  of the graph is under the middle of the screen, so the model point at the
   *  centre is pinned through it. Cytoscape notices a window resize but not
   *  its container changing size, so opening the side panel used to leave the
   *  canvas at its old width.
   *
   *  The one exception is entering fullscreen with nothing selected: a bigger
   *  frame showing the same small window is not what anyone pressed `f` for,
   *  so the graph is fitted. With a selection, the analyst's place is kept. */
  const fitOnNextResize = useRef(false);
  useEffect(() => {
    const el = container.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      const cy = cyRef.current;
      if (!cy) return;
      const zoom = cy.zoom();
      const pan = cy.pan();
      // cy.width()/height() are the size it last knew, i.e. before this one.
      const before = { width: cy.width(), height: cy.height() };
      cy.resize();
      if (fitOnNextResize.current) {
        fitOnNextResize.current = false;
        if (!selectedRef.current) {
          setOverflowing(fitReadable(cy));
          return;
        }
      }
      cy.viewport({
        zoom,
        pan: recentre(before, { width: cy.width(), height: cy.height() }, zoom, pan),
      });
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, [data]);

  const toggleFullscreen = useCallback(() => {
    const el = frame.current;
    if (!el) return;
    const entering = !fullscreen;
    fitOnNextResize.current = entering;
    if (typeof document !== "undefined" && document.fullscreenEnabled) {
      // The browser owns Esc in native fullscreen; `fullscreenchange` below
      // keeps this component's state honest whichever way it was left.
      if (entering) void el.requestFullscreen().catch(() => setFullscreen(true));
      else if (document.fullscreenElement) void document.exitFullscreen();
      else setFullscreen(false);
    } else {
      // No Fullscreen API (an embedded frame, a locked-down browser): the
      // same frame fills the window instead, and Esc is handled below.
      setFullscreen(entering);
    }
  }, [fullscreen]);

  useEffect(() => {
    const sync = () => setFullscreen(document.fullscreenElement === frame.current);
    document.addEventListener("fullscreenchange", sync);
    return () => document.removeEventListener("fullscreenchange", sync);
  }, []);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.ctrlKey || event.metaKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (
        target &&
        (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName))
      ) {
        return;
      }
      if (event.key === "f" || event.key === "F") {
        event.preventDefault();
        toggleFullscreen();
      } else if (event.key === "Escape" && fullscreen && !document.fullscreenElement) {
        setFullscreen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [toggleFullscreen, fullscreen]);

  const exportAs = useCallback(
    async (what: "png" | "json") => {
      const cy = cyRef.current;
      if (!cy || !data) return;
      const attack = (data.attack || {}) as Record<string, unknown>;
      let href: string;
      let name: string;
      if (what === "png") {
        // Stamped with the ATT&CK release the names came from. The picture
        // leaves the product and carries technique names, some belonging to
        // ids ATT&CK has retired; without the release on the image the
        // version becomes something inferred from the file's timestamp.
        href = await stampPng(cy.png({ full: true, scale: 2, bg: "#101113" }), {
          subject: subject.stampLabel,
          attackVersion: (attack.version as string) ?? null,
          retiredDrawn: (attack.retired_drawn as number) ?? null,
          unnameableDrawn: (attack.unnameable_drawn as number) ?? null,
          exportedAt: new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC",
        });
        name = `${subject.exportBase}.png`;
      } else {
        href = URL.createObjectURL(
          new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
        );
        name = `${subject.exportBase}.json`;
      }
      const link = document.createElement("a");
      link.href = href;
      link.download = name;
      link.click();
      if (what === "json") setTimeout(() => URL.revokeObjectURL(href), 2000);
    },
    [data],
  );

  const onExport = useCallback(
    (what: "png" | "json") => {
      // The button handler cannot be async itself; a rejected stamp must not
      // surface as an unhandled rejection in the console of a page an
      // analyst is working in.
      void exportAs(what).catch(() => undefined);
    },
    [exportAs],
  );

  /** The narrative paragraph, built from the highlighted path. Written from
   *  the graph rather than from the model, so it cannot describe a step the
   *  graph does not draw — and it names which links are claims. */
  const narrative = useMemo(() => {
    if (!data || !highlighted.size) return null;
    const ordered = data.nodes.filter((n) => highlighted.has(n.id));
    const steps = ordered.map((n) => `${n.label} (${n.kind.replace(/_/g, " ")})`);
    const claimed = ordered.filter((n) => n.status === "claimed").length;
    return (
      `${subject.chainPreamble} ${steps.join(" → ")}. ` +
      `${ordered.length - claimed} of ${ordered.length} steps are corroborated by ` +
      `sensor telemetry; ${claimed} ${claimed === 1 ? "is a claim" : "are claims"} ` +
      `derived from command-line text or inference and ${claimed === 1 ? "has" : "have"} ` +
      `not been confirmed.`
    );
  }, [data, highlighted, subject]);

  // Loading, failure and "nothing to draw" belong to the caller: what to say
  // when a case cannot be drawn is about cases, and this file knows nothing
  // about them.
  return (
    <div style={{ display: "grid", gap: 10 }}>
      <Banners data={data} subject={subject} extra={banners} />

      {/* The frame that goes fullscreen: controls, canvas, side panel and
          legend together, so nothing an analyst was using disappears. */}
      <div ref={frame} style={frameStyle(fullscreen)}>
        <div style={{ ...FIXED_ROW, display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
          {controls}
          {(["narrative", "topology", "timeline"] as Mode[]).map((m) => (
            <button
              key={m}
              onClick={() => setMode(m)}
              style={{
                ...chip,
                background: mode === m ? "var(--accent)" : "transparent",
                color: mode === m ? "#fff" : "var(--text-muted)",
                textTransform: "capitalize",
              }}
            >
              {m}
            </button>
          ))}
          <span style={{ width: 12 }} />
          <button
            onClick={() => setPathOnly((v) => !v)}
            disabled={!highlighted.size}
            style={{
              ...chip,
              opacity: highlighted.size ? 1 : 0.45,
              background: pathOnly ? "#FFD43B" : "transparent",
              color: pathOnly ? "#000" : "var(--text-muted)",
            }}
            title={
              highlighted.size
                ? "Show only the causal path to the highest-value asset touched"
                : "No path to a classified asset was found in this case"
            }
          >
            path only {highlighted.size ? `(${highlighted.size})` : ""}
          </button>
          <span style={{ flex: 1 }} />
          <button onClick={() => zoomBy(ZOOM_STEP)} style={chip} title="Zoom in" aria-label="Zoom in">
            +
          </button>
          <button onClick={() => zoomBy(1 / ZOOM_STEP)} style={chip} title="Zoom out" aria-label="Zoom out">
            −
          </button>
          <button onClick={fitToView} style={chip} title="Fit the whole graph in view">
            fit
          </button>
          <button
            onClick={toggleFullscreen}
            style={{ ...chip, background: fullscreen ? "var(--accent)" : "transparent", color: fullscreen ? "#fff" : undefined }}
            title={fullscreen ? "Leave fullscreen (Esc or f)" : "Fullscreen (f)"}
            aria-pressed={fullscreen}
          >
            {fullscreen ? "exit fullscreen" : "fullscreen"}
          </button>
          <button onClick={() => onExport("png")} style={chip}>
            PNG
          </button>
          <button onClick={() => onExport("json")} style={chip}>
            JSON
          </button>
        </div>

        {/* The question an analyst brings to a graph is "is this hash in
            here". Matches get a ring; nothing is hidden, because a graph that
            removes what does not match stops being a picture of the incident
            and starts being a picture of the query. */}
        <div style={{ ...FIXED_ROW, display: "flex", gap: 8, alignItems: "center" }}>
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Find a file, process, hash, address…"
            aria-label="Find a node in this graph"
            style={{
              flex: "0 1 320px",
              fontSize: 11,
              padding: "5px 10px",
              borderRadius: 999,
              border: `1px solid ${query && !matches.size ? CANVAS.flagged : "var(--border)"}`,
              background: "transparent",
              color: "var(--text, inherit)",
            }}
          />
          {query ? (
            <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
              {matches.size
                ? `${matches.size} node${matches.size === 1 ? "" : "s"} ringed`
                : "nothing in this graph matches"}
            </span>
          ) : null}
        </div>

        {/* The canvas and its side panel: the row that grows. */}
        <div style={canvasRowStyle(fullscreen, Boolean(selected))}>
          <div style={{ position: "relative", height: fullscreen ? "100%" : INLINE_CANVAS_HEIGHT }}>
            <div
              ref={container}
              style={{
                height: "100%",
                border: "1px solid var(--border)",
                borderRadius: 8,
                // Its own ground in both themes: the canvas is a picture, it
                // is exported as one, and a figure that changes colour with
                // the reader's settings cannot be described in a report.
                background: CANVAS.background,
              }}
            />
            {/* The axis, drawn over the canvas rather than as graph nodes.
                Ticks and lane labels are furniture — making them nodes would
                put them in the layout, the fit, the collapse and the export,
                and an analyst would be able to select a tick. */}
            {mode === "timeline" && timelinePlan ? (
              <TimelineAxis plan={timelinePlan} />
            ) : null}
            {/* The drawing would not fit without going past the point its
                labels can be read, so it overflows and says so. A graph you
                must drag is more use than a field of grey rectangles. */}
            {overflowing ? (
              <div
                style={{
                  position: "absolute",
                  left: 10,
                  bottom: 8,
                  fontSize: 11,
                  color: CANVAS.mutedText,
                  background: `${CANVAS.background}e6`,
                  padding: "3px 8px",
                  borderRadius: 6,
                  pointerEvents: "none",
                }}
              >
                ✥ Drag to see the rest: shrinking further would make it unreadable.
              </div>
            ) : null}
          </div>
          {selected ? (
            <Detail
              node={selected}
              enrichment={data.enrichment?.[selected.label]}
              onClose={() => setSelected(null)}
              subjectNoun={subject.noun}
              fill={fullscreen}
            />
          ) : null}
        </div>

        <Legend
          counts={data.counts}
          showsNeighbours={data.nodes.some((n) => n.anchor === false)}
          showsInferred={data.edges.some(
            (e) => (e.attrs as Record<string, unknown> | undefined)?.inferred === true,
          )}
        />
      </div>

      {narrative ? (
        <div
          style={{
            fontSize: 12,
            lineHeight: 1.6,
            color: "var(--text-muted)",
            borderLeft: "3px solid #FFD43B",
            paddingLeft: 10,
          }}
        >
          {narrative}
        </div>
      ) : null}

      {footer}
    </div>
  );
}

const chip: React.CSSProperties = {
  fontSize: 11,
  padding: "4px 10px",
  borderRadius: 999,
  border: "1px solid var(--border)",
  cursor: "pointer",
};

export function Banners({
  data,
  subject,
  extra,
}: {
  data: EntityGraphData;
  subject: GraphSubject;
  extra?: Array<{ tone: string; text: string }>;
}) {
  const rows: Array<{ tone: string; text: string }> = [];
  const unmapped = data.sources?.by_source?.filter((s) => !s.mapped) || [];
  if (unmapped.length) {
    const alerts = unmapped.reduce((n, s) => n + s.alerts, 0);
    rows.push({
      tone: "#F59F00",
      text:
        `${alerts} alert${alerts === 1 ? "" : "s"} in this ${subject.noun} come from ` +
        `${unmapped.map((s) => s.source).join(", ")}, which this platform has no ` +
        `field map for. Nothing from ${alerts === 1 ? "it" : "them"} is drawn here.`,
    });
  }
  if (data.coverage?.note) rows.push({ tone: "#F59F00", text: data.coverage.note });

  // Why the drawing is the size it is.
  //
  // The backend has computed this since the case graph shipped and no page
  // rendered it, so a two-node graph drawn from 1,889 alerts of an unreadable
  // source read as broken for the whole of that time. The headline is the
  // primary message when it is about the platform rather than the data; the
  // rest are footnotes. `coverage.note` above can say the same thing about a
  // bounded read, so that one line is not repeated here.
  const draw = data.draw_summary;
  if (draw?.headline) {
    rows.push({ tone: draw.severity === "primary" ? "#E03131" : "#F59F00", text: draw.headline });
  }
  (draw?.also || []).forEach((also) => {
    if (data.coverage?.note && also.includes("not read")) return;
    rows.push({ tone: "#868E96", text: `${also}.` });
  });

  if (data.over_cap) {
    rows.push({
      tone: "#F59F00",
      text: `${data.nodes.length} nodes is past the point this stays readable; use path only, or Topology.`,
    });
  }
  (extra || []).forEach((row) => rows.push(row));
  const claimedShare = data.integrity
    ? (data.integrity.edges_claimed || 0) /
      Math.max(1, (data.integrity.edges_claimed || 0) + (data.integrity.edges_corroborated || 0))
    : 0;
  if (claimedShare > 0.5) {
    rows.push({
      tone: "#868E96",
      text:
        `${Math.round(claimedShare * 100)}% of the relationships drawn here are claims — ` +
        `parsed from command-line text or inferred, not observed. They are dashed.`,
    });
  }
  if (!rows.length) return null;
  return (
    <div style={{ display: "grid", gap: 6 }}>
      {rows.map((row, i) => (
        <div
          key={i}
          style={{
            fontSize: 11,
            lineHeight: 1.5,
            color: "var(--text-muted)",
            borderLeft: `3px solid ${row.tone}`,
            paddingLeft: 8,
          }}
        >
          {row.text}
        </div>
      ))}
    </div>
  );
}

export function Legend({
  counts,
  showsNeighbours,
  showsInferred,
}: {
  counts: Record<string, number>;
  /** Whether anything drawn came from an alert other than the one being
   *  looked at. A dimmed node with nothing explaining the dimming reads as a
   *  rendering fault. */
  showsNeighbours: boolean;
  /** Whether any link was drawn by this platform rather than read from a
   *  sensor field. An amber edge nobody can decode is worse than none. */
  showsInferred: boolean;
}) {
  // One swatch per family, with the kinds actually drawn named under it, so
  // the legend says what is in *this* picture rather than what the renderer
  // can draw in general.
  const drawn = (family: Family) =>
    Object.entries(KINDS)
      .filter(([kind, look]) => look.family === family && counts[kind])
      .map(([kind]) => kind);

  return (
    <div style={{ display: "grid", gap: 6, fontSize: 11 }}>
      <div style={{ display: "flex", gap: 14, flexWrap: "wrap", alignItems: "center" }}>
        {(Object.keys(FAMILIES) as Family[]).map((family) => {
          const kinds = drawn(family);
          if (!kinds.length) return null;
          const total = kinds.reduce((n, kind) => n + (counts[kind] || 0), 0);
          return (
            <span
              key={family}
              style={{ display: "inline-flex", alignItems: "center", gap: 6, color: "var(--text-muted)" }}
              title={kinds.map((k) => `${counts[k]} ${k.replace(/_/g, " ")}`).join(", ")}
            >
              <span
                aria-hidden
                style={{
                  width: 13,
                  height: 13,
                  borderRadius: 3,
                  background: CANVAS.card,
                  border: `1.5px solid ${FAMILIES[family].accent}`,
                }}
              />
              {FAMILIES[family].label} {total}
            </span>
          );
        })}
      </div>
      <div style={{ display: "flex", gap: 14, flexWrap: "wrap", alignItems: "center", color: "var(--text-muted)" }}>
        <span>
          <span style={{ color: CANVAS.edge }}>──</span> sensor field
        </span>
        <span>
          <span style={{ color: CANVAS.edge, letterSpacing: 1 }}>┄┄</span> claim: parsed or
          inferred
        </span>
        {showsInferred ? (
          <span>
            <span style={{ color: CANVAS.inferred }}>──</span> link we inferred
          </span>
        ) : null}
        {showsNeighbours ? (
          <span style={{ opacity: 0.72 }}>
            <span
              aria-hidden
              style={{
                display: "inline-block",
                width: 13,
                height: 13,
                borderRadius: 3,
                border: "1.5px solid var(--text-muted)",
                verticalAlign: "-2px",
                marginRight: 4,
              }}
            />
            seen only by a related alert or the investigation
          </span>
        ) : null}
        <span style={{ flex: 1 }} />
        <span style={{ color: "var(--text-subtle)" }}>thicker edge = more alerts agree</span>
      </div>
    </div>
  );
}

function Detail({
  node,
  enrichment,
  onClose,
  subjectNoun,
  fill = false,
}: {
  node: CaseGraphNode;
  enrichment?: Record<string, unknown>;
  onClose: () => void;
  /** "case" or "window": what the pivot count is counted outside of. */
  subjectNoun: string;
  /** Fullscreen: as tall as the canvas beside it, not the inline 560. */
  fill?: boolean;
}) {
  const technique = node.kind === "technique";
  const attrs = Object.entries(node.attrs || {}).filter(
    ([k, v]) =>
      v != null &&
      v !== "" &&
      k !== "members" &&
      // Shown properly by TechniquePanel; repeating them as raw rows would
      // put "retirement" twice and `tactics: [...]` once too often.
      !(technique && TECHNIQUE_PANEL_KEYS.has(k)),
  );
  const members = (node.attrs?.members as string[] | undefined) || [];
  const indicator = ["ip", "domain", "url", "file"].includes(node.kind);
  return (
    <aside
      style={{
        border: "1px solid var(--border)",
        borderRadius: 8,
        padding: 12,
        fontSize: 12,
        maxHeight: fill ? "100%" : INLINE_CANVAS_HEIGHT,
        overflow: "auto",
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
        <strong style={{ wordBreak: "break-all" }}>{node.label}</strong>
        <button onClick={onClose} style={{ ...chip, padding: "0 8px" }}>
          ✕
        </button>
      </div>
      <div style={{ color: "var(--text-muted)", marginTop: 2 }}>
        {kindLook(node.kind).caption} ·{" "}
        <span style={{ color: node.status === "claimed" ? "#F59F00" : "#2B8A3E" }}>
          {node.status}
        </span>{" "}
        <span style={{ color: "var(--text-subtle)" }}>({node.basis})</span>
      </div>
      {/* What the basis means, rather than only its name. "parsed" is the
          difference between a string a sensor reported and one this platform
          read out of free text, and nobody should have to know our vocabulary
          to see it. */}
      {BASIS_WORDS[node.basis] ? (
        <div style={{ marginTop: 6, color: "var(--text-subtle)", lineHeight: 1.5 }}>
          {BASIS_WORDS[node.basis]}
        </div>
      ) : null}
      {originWord(node) === "investigation" ? (
        <div style={{ marginTop: 6, color: "var(--text-subtle)", lineHeight: 1.5 }}>
          Named by an event this platform retrieved around the alert, not by
          the alert itself.
        </div>
      ) : null}
      {technique ? (
        <TechniquePanel attrs={(node.attrs || {}) as Record<string, unknown>} />
      ) : null}
      {indicator ? (
        enrichment ? (
          <IndicatorPanel data={enrichment} />
        ) : (
          <div style={{ marginTop: 10, color: "var(--text-subtle)" }}>
            Nothing has been looked up for this indicator yet.
          </div>
        )
      ) : null}

      {node.kind === "unparsed" ? (
        <div style={{ marginTop: 8, lineHeight: 1.55 }}>
          <div style={{ color: "#7048E8" }}>
            This value failed its type's shape check and is shown as it was
            stored, rather than being dropped.
          </div>
          <div style={{ marginTop: 6, color: "var(--text-muted)" }}>
            {String(node.attrs?.why || "")}
          </div>
        </div>
      ) : null}

      <div style={{ marginTop: 8, color: "var(--text-muted)" }}>
        severity:{" "}
        {node.severity_rated === false || node.severity == null ? (
          <span
            style={{ color: SEVERITY_COLOURS.unrated }}
            title="No alert touching this entity came from a source that states a severity. That is a gap in coverage, not a quiet alert."
          >
            unrated
          </span>
        ) : (
          <>
            {node.severity}/100{" "}
            <span style={{ color: "var(--text-subtle)" }}>
              (as the alert's own source states it)
            </span>
            {node.attrs?.source_severity_raw ? (
              <div style={{ color: "var(--text-subtle)", marginTop: 2 }}>
                {String(node.attrs.source_severity_raw)}
                {String(node.attrs.source_severity_raw).includes("also ") ? (
                  <span style={{ color: "#F59F00" }}>
                    {" "}
                    — the source graded this event twice and the two disagree;
                    the louder grading is shown above
                  </span>
                ) : null}
              </div>
            ) : null}
          </>
        )}
        {node.indicator_risk_score != null ? (
          <div style={{ color: "var(--text-subtle)", marginTop: 2 }}>
            worst indicator reputation: {node.indicator_risk_score}/100 — a
            score over the alert's indicators, not a severity
          </div>
        ) : null}
      </div>

      {node.kind === "host" ? (
        <div style={{ marginTop: 8, color: "var(--text-muted)" }}>
          criticality:{" "}
          {node.criticality?.state === "unknown" || !node.criticality?.tier ? (
            <span title="Nobody has classified this machine. That is not the same as saying it does not matter.">
              unknown
            </span>
          ) : (
            <>
              {node.criticality.tier} <em>({node.criticality.state})</em>
            </>
          )}
        </div>
      ) : null}

      {node.pivot_alerts ? (
        <div style={{ marginTop: 8, color: "var(--accent)" }}>
          seen in {node.pivot_alerts} alert{node.pivot_alerts === 1 ? "" : "s"} outside
          this {subjectNoun}
        </div>
      ) : null}

      {node.absorbed?.length ? (
        <div style={{ marginTop: 8, color: "var(--text-subtle)", lineHeight: 1.5 }}>
          Merged from {node.absorbed.length} other observation
          {node.absorbed.length === 1 ? "" : "s"} of the same thing.
          {node.attrs?.merged_without_pid
            ? " At least one of them named no process id, so the merge itself is an inference."
            : ""}
        </div>
      ) : null}

      {attrs.length ? (
        <dl style={{ marginTop: 10, display: "grid", gridTemplateColumns: "auto 1fr", gap: "2px 8px" }}>
          {attrs.map(([key, value]) => (
            <React.Fragment key={key}>
              <dt style={{ color: "var(--text-subtle)" }}>{key.replace(/_/g, " ")}</dt>
              <dd style={{ margin: 0, wordBreak: "break-all" }}>{String(value)}</dd>
            </React.Fragment>
          ))}
        </dl>
      ) : null}

      {members.length ? (
        <details style={{ marginTop: 10 }}>
          <summary style={{ cursor: "pointer", color: "var(--text-muted)" }}>
            {members.length} folded into this node
          </summary>
          <ul style={{ margin: "6px 0 0", paddingLeft: 16, color: "var(--text-muted)" }}>
            {members.slice(0, 60).map((m) => (
              <li key={m} style={{ wordBreak: "break-all" }}>
                {m}
              </li>
            ))}
          </ul>
        </details>
      ) : null}

      {node.anchor === false ? (
        <div style={{ marginTop: 8, color: "var(--text-subtle)", lineHeight: 1.5 }}>
          Nothing in the alert you are looking at names this. It is here because
          another alert on the same host did — context for this alert, not a
          finding of it.
        </div>
      ) : null}

      <div style={{ marginTop: 10 }}>
        <div style={{ color: "var(--text-subtle)" }}>
          witnessed by {node.witness_count} alert{node.witness_count === 1 ? "" : "s"}
        </div>
        <ul style={{ margin: "4px 0 0", paddingLeft: 16, color: "var(--text-muted)" }}>
          {node.witnesses.slice(0, 12).map((w) => (
            <li key={w.run_id}>
              <a
                href={`/alert-investigations/${w.run_id}`}
                style={{ color: "var(--accent)" }}
              >
                {w.detection || w.rule_id || w.run_id.slice(0, 8)}
              </a>
              {w.at ? ` · ${w.at.slice(11, 19)}` : ""}
              {w.anchor ? (
                <span style={{ color: "var(--accent)" }}> · this alert</span>
              ) : null}
            </li>
          ))}
        </ul>
      </div>
    </aside>
  );
}
