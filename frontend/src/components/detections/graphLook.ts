/**
 * How an entity graph looks: families, accents, verbs, canvas.
 *
 * Restrained on purpose, and the restraint is the point. The first version of
 * this graph gave every one of twelve node kinds its own saturated fill, then
 * coloured the same fill by ATT&CK tactic in Narrative mode — so colour meant
 * entity type in one view and tactic in another, and in both it competed with
 * the severity ring on the border. Three meanings on one channel is no meaning
 * at all.
 *
 * Now every node is the same neutral card and colour says one thing: which of
 * four families it belongs to. Everything else that matters — a claim, a value
 * threat intelligence flagged, a node this alert never saw — is a border style
 * *and* a word in the caption, because colour is not readable by everyone and
 * the PNG export may be read in monochrome.
 */

export type Family = "identity" | "execution" | "network" | "technique";

export const FAMILIES: Record<Family, { label: string; accent: string }> = {
  identity: { label: "hosts and accounts", accent: "#6B9BF2" },
  execution: { label: "processes, files, registry", accent: "#4CC38A" },
  network: { label: "addresses, domains, URLs", accent: "#B68CF0" },
  technique: { label: "ATT&CK techniques", accent: "#8A94A6" },
};

export interface KindLook {
  glyph: string;
  caption: string;
  shape: string;
  family: Family;
}

export const KINDS: Record<string, KindLook> = {
  host: { glyph: "▣", caption: "host", shape: "round-rectangle", family: "identity" },
  account: { glyph: "◉", caption: "account", shape: "round-rectangle", family: "identity" },
  process: { glyph: "▶", caption: "process", shape: "round-rectangle", family: "execution" },
  file: { glyph: "▤", caption: "file", shape: "round-rectangle", family: "execution" },
  registry_value: { glyph: "◈", caption: "registry", shape: "round-rectangle", family: "execution" },
  service: { glyph: "⚙", caption: "service", shape: "round-rectangle", family: "execution" },
  security_control: { glyph: "⛉", caption: "control", shape: "round-rectangle", family: "execution" },
  domain: { glyph: "◍", caption: "domain", shape: "round-rectangle", family: "network" },
  ip: { glyph: "◆", caption: "address", shape: "round-rectangle", family: "network" },
  url: { glyph: "⇢", caption: "url", shape: "round-rectangle", family: "network" },
  // The slanted corner marks a technique as a label on the story rather than a
  // step in it: nothing in a technique node was observed, it is what a rule
  // says the observation means.
  technique: { glyph: "✶", caption: "technique", shape: "round-tag", family: "technique" },
  // An identifier that failed its type's shape check. Drawn, not dropped:
  // dropping hides the parser bug that produced it, which is how this class of
  // defect keeps recurring.
  unparsed: { glyph: "?", caption: "unparsed", shape: "round-rectangle", family: "technique" },
};

export const UNKNOWN_KIND: KindLook = {
  glyph: "•",
  caption: "entity",
  shape: "round-rectangle",
  family: "technique",
};

export const kindLook = (kind: string): KindLook => KINDS[kind] ?? UNKNOWN_KIND;
export const accentOf = (kind: string): string => FAMILIES[kindLook(kind).family].accent;

/** How an edge kind reads on the canvas: a verb, so the drawing is a sentence.
 *
 *  `wrote_registry` is what the extractor calls it; "wrote registry" is what a
 *  reader needs. Anything unmapped falls back to its own name with the
 *  underscores opened out, so a new edge kind is legible on the day it ships
 *  rather than on the day someone remembers this table. */
export const EDGE_VERBS: Record<string, string> = {
  runs: "runs",
  spawned: "spawned",
  ran_as: "ran as",
  injected_into: "injected into",
  opened_handle: "opened handle",
  opened_file: "opened file",
  wrote_registry: "wrote registry",
  created_value: "created value",
  points_to: "points to",
  wrote_file: "wrote file",
  loaded: "loaded",
  connected_to: "connected to",
  queried: "queried",
  resolves_to: "resolves to",
  served_by: "served by",
  requested: "requested",
  hosted_on: "hosted on",
  downloaded: "downloaded",
  refers_to: "refers to",
  remote_exec_via: "remote exec via",
  changed: "changed",
  acted_on: "acted on",
  evidenced_by: "evidenced by",
  refines: "refines",
};

export const edgeVerb = (kind: string): string =>
  EDGE_VERBS[kind] ?? String(kind || "").replace(/_/g, " ");

/** The graph is drawn on its own dark ground in both themes.
 *
 *  Not a theme violation: the canvas is a picture, it is exported as one, and
 *  a figure that changes colour with the reader's settings cannot be described
 *  in a report. */
export const CANVAS = {
  background: "#0f1115",
  card: "#1b2029",
  techniqueCard: "#171b22",
  edge: "#566070",
  edgeText: "#8b95a5",
  text: "#eef1f5",
  mutedText: "#a7b0bd",
  /** A link this platform drew between two facts, rather than read. */
  inferred: "#E0A43A",
  /** The one alarm colour: a value threat intelligence flagged. */
  flagged: "#E5484D",
  focus: "#8EC5FF",
  /** The search's matches: a ring no other state uses. */
  match: "#F5D90A",
};

/** Severity as a word, not as one more colour on every node.
 *
 *  Four states, not three. 892 of 15,255 alerts come from a source that states
 *  no severity, and they previously read 0 on a field whose smallest real value
 *  is 5 — so nearly half the estate rendered as "least severe" when it had
 *  simply never been scored. That is a fact about our coverage. */
export type SeverityState = "unrated" | "low" | "medium" | "high";

export function severityState(
  severity: number | null | undefined,
  rated: boolean,
): SeverityState {
  if (!rated || severity == null) return "unrated";
  if (severity >= 75) return "high";
  if (severity >= 50) return "medium";
  return "low";
}

export const SEVERITY_COLOURS: Record<SeverityState, string> = {
  high: "#E5484D",
  medium: "#E0A43A",
  low: "#6B9BF2",
  unrated: "#8A94A6",
};

/** The plural of a caption word.
 *
 *  Three rules, because the captions this is applied to need all three:
 *  "process" would otherwise read "processs" and "registry" "registrys". The
 *  caption of a folded group is the one place a kind is ever pluralised, and a
 *  misspelling there is on the most prominent node in the drawing. */
export function pluralise(word: string): string {
  if (/[^aeiou]y$/.test(word)) return `${word.slice(0, -1)}ies`;
  if (/(s|x|z|ch|sh)$/.test(word)) return `${word}es`;
  return `${word}s`;
}

/** What a basis means, in words, for the detail panel. */
export const BASIS_WORDS: Record<string, string> = {
  observed: "a sensor field on the machine the event came from",
  parsed:
    "read out of free text by this platform: the string is real, the structure is ours",
  inferred: "neither: a rule's opinion, or a link drawn between two facts",
};
