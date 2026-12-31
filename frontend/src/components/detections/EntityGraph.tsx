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
  fitToWidth,
} from "./nodeLabel";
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

/* Tactics used to be two hand-written lists here: twelve in kill-chain order,
 * and 38 technique prefixes mapping into them. Both were written against a
 * pre-19 ATT&CK and neither could say it had gone stale — 19 split Defense
 * Evasion into Stealth and Defense Impairment, so three mappings pointed at a
 * tactic that no longer exists and 6,290 technique nodes in this estate,
 * 18.6% of all of them, resolved to a tactic with no entry at all. They would
 * have been coloured as unplaced.
 *
 * Both now arrive with the graph: `attrs.tactic` on each technique node and
 * `attack.tactic_order` for the ordering, from the bundled catalogue of all
 * 858. The copies existed because the catalogue was backend-only, so sending
 * it is the fix rather than deleting them — a copy nobody can reach gets
 * rewritten. */

/** One glyph per node type, plus the caption that sits under the label. A
 *  colour alone cannot be read by everyone, so the shape and the word carry
 *  the type and colour is never the only channel. */
const KIND: Record<string, { glyph: string; caption: string; shape: string; color: string }> = {
  host: { glyph: "▣", caption: "host", shape: "round-rectangle", color: "#4C6EF5" },
  account: { glyph: "◉", caption: "account", shape: "ellipse", color: "#9775FA" },
  process: { glyph: "▶", caption: "process", shape: "round-rectangle", color: "#12B886" },
  file: { glyph: "▤", caption: "file", shape: "round-rectangle", color: "#15AABF" },
  registry_value: { glyph: "◈", caption: "registry", shape: "diamond", color: "#E8590C" },
  service: { glyph: "⚙", caption: "service", shape: "hexagon", color: "#F08C00" },
  security_control: { glyph: "⛉", caption: "control", shape: "hexagon", color: "#2B8A3E" },
  domain: { glyph: "◍", caption: "domain", shape: "ellipse", color: "#D6336C" },
  ip: { glyph: "◆", caption: "address", shape: "diamond", color: "#C2255C" },
  url: { glyph: "⇢", caption: "url", shape: "round-rectangle", color: "#AE3EC9" },
  technique: { glyph: "✶", caption: "technique", shape: "star", color: "#868E96" },
  // An identifier that failed its type's shape check. Drawn, not dropped:
  // dropping hides the parser bug that produced it, which is how this class
  // keeps recurring.
  unparsed: { glyph: "?", caption: "unparsed", shape: "octagon", color: "#7048E8" },
};

/** The risk arc, from the severity the alert's own source states.
 *
 *  Four states, not three. "Unrated" is its own colour because 892 of 15,255
 *  alerts come from a source that states no severity, and 7,260 of them
 *  previously read 0 on a field whose smallest real value is 5 — so nearly
 *  half the estate was rendering as "least severe" when it had simply never
 *  been scored. That is a fact about our coverage, not about those alerts.
 *
 *  The thresholds here are placeholders on a normalised 0-100 scale and are
 *  deliberately coarse thirds. No severity bands have been agreed: the
 *  distribution of the old score was about twenty reachable values with four
 *  carrying a third of everything, so a band edge near one of them moved
 *  1,244 alerts on a one-point change. */
const UNRATED_ARC = "#7048E8";

function riskColour(severity: number | null | undefined, rated: boolean): string {
  if (!rated || severity == null) return UNRATED_ARC;
  if (severity >= 75) return "#E03131";
  if (severity >= 50) return "#F76707";
  return "#F59F00";
}

/**
 * Three lines at most, because the node box is 104x44 at font-size 10 with
 * line-height 1.25 — so 12.5px a line, and a fourth overflows. A technique
 * wants all three: the id, ATT&CK's name for it, and the kind caption.
 *
 * The name line is fitted on *measured* width, not sliced at a character
 * count: ATT&CK's leaf names run to a median of 30 characters against a line
 * that holds about 96px, and in a proportional font eighteen W's and
 * "Disable or Modif…" are nothing like the same width. See `nodeLabel.ts`.
 *
 * `retired` replaces the caption rather than being appended anywhere, so it
 * costs no width and no height and cannot steal the name's line. It is a
 * word, not only a dashed border, because colour and line style are not
 * readable by everyone and the PNG export may be looked at in monochrome —
 * the same reason `KIND` carries a glyph and a caption and not just a colour.
 */
export function labelOf(node: CaseGraphNode, measure: Measure): string {
  const caption = KIND[node.kind]?.caption || node.kind;
  const glyph = KIND[node.kind]?.glyph || "•";
  const head = `${glyph} ${node.label}`;
  if (node.kind !== "technique") return `${head}\n${caption}`;

  const attrs = (node.attrs || {}) as Record<string, unknown>;
  const name = String(attrs.short_name || "");
  const retired = attrs.retired === true;
  const foot = retired ? `retired ${caption}` : caption;
  // A technique that absorbed its own parent stands for two ATT&CK ids. Two
  // otherwise identical cases can now draw different node counts — because
  // their provenance differs, which is the point — and that is only readable
  // if the surviving node says so. The count goes on the id line, which has
  // room; the caption line is already carrying "retired" on some nodes and
  // cannot take a second word at 96px.
  const folded = typeof attrs.absorbed_parent === "string" ? attrs.absorbed_parent : null;
  const headLine = folded ? `${head} +1` : head;
  // No name to show means the id is not ATT&CK's: the id stands alone rather
  // than borrowing a name from anywhere, and the panel carries the absence.
  if (!name) return `${headLine}\n${foot}`;
  return `${headLine}\n${fitToWidth(name, LABEL_MAX_PX, measure)}\n${foot}`;
}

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
}) {
  const [mode, setMode] = useState<Mode>("narrative");
  const [selected, setSelected] = useState<CaseGraphNode | null>(null);
  const [pathOnly, setPathOnly] = useState(false);
  const [fullscreen, setFullscreen] = useState(false);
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

  const byId = useMemo(() => {
    const map = new Map<string, CaseGraphNode>();
    (data?.nodes || []).forEach((n) => map.set(n.id, n));
    return map;
  }, [data]);

  /** The earliest tactic that touched each node, walked outward from the
   *  techniques so a process takes the tactic of the step it belongs to.
   *
   *  This tints nodes. It does not place them: Narrative is laid out by dagre
   *  `rankDir: "LR"` from the graph's own structure, and there are no tactic
   *  columns. Comments here used to say there were, which is how a module
   *  got built for an axis that does not exist — see
   *  docs/problems/tactic-columns-are-not-drawn.md. */
  const tacticOrder = useMemo<string[]>(
    () => ((data?.attack as { tactic_order?: string[] } | undefined)?.tactic_order) || [],
    [data],
  );

  const tacticByNode = useMemo(() => {
    const out = new Map<string, string>();
    if (!data) return out;
    const rank = new Map(tacticOrder.map((t, i) => [t, i]));
    data.nodes
      .filter((n) => n.kind === "technique")
      .forEach((technique) => {
        // Resolved server-side against the pinned catalogue. Absent only when
        // the id is not ATT&CK's, which is a finding and stays uncoloured
        // rather than being guessed into a tactic.
        const tactic = String(technique.attrs?.tactic || "");
        if (tactic) out.set(technique.id, tactic);
      });
    // One hop back along every edge that reaches a technique.
    data.edges.forEach((edge) => {
      const tactic = out.get(edge.target);
      if (!tactic) return;
      const held = out.get(edge.source);
      if (!held || (rank.get(tactic) ?? 99) < (rank.get(held) ?? 99)) {
        out.set(edge.source, tactic);
      }
    });
    return out;
  }, [data, tacticOrder]);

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
      mode === "narrative"
        ? planBands(data.nodes, visible)
        : { parentOf: new Map<string, string>(), drawn: [], labelOf: new Map<string, string>() };
    const parentOf = bands.parentOf;
    bands.drawn.forEach((bandId) => {
      out.push({
        data: { id: bandId, label: bands.labelOf.get(bandId), band: true },
        classes: bandId === EXTERNAL_BAND ? "band band-external" : "band",
      });
    });

    data.nodes.forEach((node) => {
      if (!visible.has(node.id)) return;
      const kind = KIND[node.kind] || KIND.technique;
      const tactic = tacticByNode.get(node.id) || "";
      const parent = parentOf.get(node.id);
      out.push({
        data: {
          id: node.id,
          label: labelOf(node, measure),
          kind: node.kind,
          parent,
          tacticColour: tactic
            ? `hsl(${(Math.max(tacticOrder.indexOf(tactic), 0) * 29) % 360} 62% 48%)`
            : "#868E96",
          typeColour: kind.color,
          shape: kind.shape,
          risk: riskColour(node.severity, node.severity_rated !== false),
          // An ATT&CK id this release has retired. A second, non-colour
          // channel for the word already on the caption line.
          retired: (node.attrs as Record<string, unknown> | undefined)?.retired === true ? 1 : 0,
          claimed: node.status === "claimed" ? 1 : 0,
          onPath: highlighted.has(node.id) ? 1 : 0,
          pivots: node.pivot_alerts || 0,
          tactic,
        },
        classes: [
          node.status === "claimed" ? "claimed" : "corroborated",
          highlighted.has(node.id) ? "on-path" : "",
          node.attrs?.group ? "group" : "",
          // Only a neighbouring alert saw this one. Drawn, because it is the
          // context the picture exists for, but never at the same weight as
          // what this alert itself witnessed. Absent on a case graph, where
          // every alert belongs to the set equally — so the styling turns
          // itself on from the data rather than from a flag a caller has to
          // remember to pass.
          node.anchor === false ? "not-anchor" : "",
        ]
          .filter(Boolean)
          .join(" "),
      });
    });

    data.edges.forEach((edge, index) => {
      if (!visible.has(edge.source) || !visible.has(edge.target)) return;
      out.push({
        data: {
          id: `e${index}`,
          source: edge.source,
          target: edge.target,
          label: edge.kind.replace(/_/g, " "),
          width: Math.min(6, 1 + Math.log2(Math.max(1, edge.witness_count))),
          onPath:
            highlighted.has(edge.source) && highlighted.has(edge.target) ? 1 : 0,
        },
        classes: [
          edge.status === "claimed" ? "claimed" : "corroborated",
          highlighted.has(edge.source) && highlighted.has(edge.target) ? "on-path" : "",
          edge.anchor === false ? "not-anchor" : "",
        ]
          .filter(Boolean)
          .join(" "),
      });
    });
    return out;
  }, [data, mode, tacticByNode, highlighted, pathOnly]);

  useEffect(() => {
    if (!container.current || !data || !elements.length) return;
    register();
    const cy = cytoscape({
      container: container.current,
      elements,
      wheelSensitivity: 0.2,
      style: [
        {
          // A retired ATT&CK id, in a channel that survives monochrome and
          // colour-blindness. `border-color` already carries severity, so
          // only the style is free to say this.
          selector: "node[retired = 1]",
          style: { "border-style": "dashed" },
        },
        {
          selector: "node",
          style: {
            label: "data(label)",
            "text-wrap": "wrap",
            // A backstop, not the mechanism. The name line is already fitted
            // on measured width in `labelOf`; if that measurement is ever
            // wrong this wraps the label inside the node instead of letting
            // it spill across the canvas.
            "text-max-width": `${LABEL_MAX_PX}px`,
            "text-valign": "center",
            "font-size": 10,
            "line-height": 1.25,
            color: "#fff",
            shape: "data(shape)" as never,
            width: 104,
            height: 44,
            // Colour by tactic in Narrative, by entity type elsewhere —
            // never both at once, or the two meanings compete.
            "background-color":
              mode === "narrative" ? "data(tacticColour)" : "data(typeColour)",
            "border-width": 3,
            "border-color": "data(risk)",
          },
        },
        {
          // A claim is visibly provisional: hollow, dimmed, dashed border.
          selector: "node.claimed",
          style: {
            "background-opacity": 0.28,
            "border-style": "dashed",
            color: "#E9ECEF",
            "text-outline-width": 0,
          },
        },
        {
          selector: "node.group",
          style: { "border-style": "double", "font-weight": "bold" },
        },
        {
          selector: "edge.muted-edge",
          // `opacity` covers the arrow too; the typed subset of Cytoscape's
          // style keys has no `target-arrow-opacity`, and reaching past the
          // types to set it would buy nothing here.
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
            color: "#868E96",
            "background-opacity": 0.05,
            "background-color": "#4C6EF5",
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
          style: { "background-color": "#C2255C", "border-color": "#C2255C" },
        },
        {
          selector: "edge",
          style: {
            label: "data(label)",
            "font-size": 8,
            color: "#868E96",
            "text-background-opacity": 0,
            "curve-style": "bezier",
            "target-arrow-shape": "triangle",
            width: "data(width)",
            "line-color": "#495057",
            "target-arrow-color": "#495057",
          },
        },
        {
          // Dashed means claimed. This is the distinction the whole feature
          // rests on and it is not negotiable for visual balance.
          selector: "edge.claimed",
          style: { "line-style": "dashed", opacity: 0.55 },
        },
        {
          // Context from a neighbouring alert: present, legible, and clearly
          // not this alert's own observation. Opacity rather than a colour,
          // because colour already carries tactic, entity type and severity
          // and a fourth meaning on it would be unreadable.
          selector: ".not-anchor",
          style: { opacity: 0.45 },
        },
        {
          selector: ".on-path",
          style: { "line-color": "#FFD43B", "target-arrow-color": "#FFD43B", "z-index": 20 },
        },
        {
          selector: "node.on-path",
          style: { "border-color": "#FFD43B", "border-width": 4 },
        },
      ],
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
      cy.fit(undefined, 40);
    } else {
      setTimelinePlan(null);
      cy.layout(layout as never).run();
      cy.fit(undefined, 40);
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
    cyRef.current?.fit(undefined, 40);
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
          cy.fit(undefined, 40);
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
      <div
        ref={frame}
        style={
          fullscreen
            ? {
                position: "fixed",
                inset: 0,
                zIndex: 1000,
                display: "grid",
                gridTemplateRows: "auto minmax(0, 1fr) auto",
                gap: 10,
                padding: 12,
                background: "var(--surface, #1a1b1e)",
              }
            : { display: "grid", gap: 10 }
        }
      >
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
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

        <div
          style={{
            display: "grid",
            gridTemplateColumns: selected ? "minmax(0, 1fr) 320px" : "minmax(0, 1fr)",
            gap: 10,
            minHeight: 0,
          }}
        >
          <div style={{ position: "relative", height: fullscreen ? "100%" : 560 }}>
            <div
              ref={container}
              style={{
                height: "100%",
                border: "1px solid var(--border)",
                borderRadius: 8,
                background: "var(--surface-sunken, #101113)",
              }}
            />
            {/* The axis, drawn over the canvas rather than as graph nodes.
                Ticks and lane labels are furniture — making them nodes would
                put them in the layout, the fit, the collapse and the export,
                and an analyst would be able to select a tick. */}
            {mode === "timeline" && timelinePlan ? (
              <TimelineAxis plan={timelinePlan} />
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
          mode={mode}
          showsNeighbours={data.nodes.some((n) => n.anchor === false)}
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

function Legend({
  counts,
  mode,
  showsNeighbours,
}: {
  counts: Record<string, number>;
  mode: Mode;
  /** Whether anything in the drawing came from an alert other than the one
   *  being looked at. A dimmed node with nothing explaining the dimming reads
   *  as a rendering fault. */
  showsNeighbours: boolean;
}) {
  return (
    <div style={{ display: "flex", gap: 10, flexWrap: "wrap", fontSize: 11, alignItems: "center" }}>
      {Object.entries(KIND)
        .filter(([kind]) => counts[kind])
        .map(([kind, spec]) => (
          <span key={kind} style={{ color: "var(--text-muted)" }}>
            <span style={{ color: mode === "narrative" ? "var(--text-muted)" : spec.color }}>
              {spec.glyph}
            </span>{" "}
            {spec.caption} {counts[kind]}
          </span>
        ))}
      <span style={{ flex: 1 }} />
      <span style={{ color: "var(--text-muted)" }}>— solid: corroborated</span>
      <span style={{ color: "var(--text-muted)" }}>
        <span style={{ letterSpacing: 2 }}>┄</span> dashed: claimed
      </span>
      {mode === "narrative" ? (
        <span style={{ color: "var(--text-subtle)" }}>colour = tactic</span>
      ) : (
        <span style={{ color: "var(--text-subtle)" }}>colour = entity type</span>
      )}
      <span style={{ color: UNRATED_ARC }} title="The alert's source states no severity. That is a gap in our coverage, not a quiet alert.">
        ◯ unrated severity
      </span>
      {showsNeighbours ? (
        <span
          style={{ color: "var(--text-subtle)", opacity: 0.6 }}
          title="Witnessed only by another alert on this host, not by the alert you are looking at."
        >
          faded: a neighbouring alert saw it, not this one
        </span>
      ) : null}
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
        maxHeight: fill ? "100%" : 560,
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
        {KIND[node.kind]?.caption || node.kind} ·{" "}
        <span style={{ color: node.status === "claimed" ? "#F59F00" : "#2B8A3E" }}>
          {node.status}
        </span>{" "}
        <span style={{ color: "var(--text-subtle)" }}>({node.basis})</span>
      </div>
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
            style={{ color: UNRATED_ARC }}
            title="No alert touching this entity came from a source that states a severity."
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
