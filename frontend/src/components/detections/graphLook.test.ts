/**
 * What a node says about itself, in words.
 *
 * Colour is not readable by everyone and the PNG export may be read in
 * monochrome, so every state the canvas draws — a claim, a flagged value, a
 * node this alert never saw — is also a word in the caption. These tests are
 * about the words, because the words are the channel that cannot fail.
 */

import { describe, expect, it } from "vitest";

import { labelOf, originWord } from "./EntityGraph";
import {
  accentOf,
  edgeVerb,
  FAMILIES,
  kindLook,
  pluralise,
  severityState,
} from "./graphLook";
import { approximateMeasurer } from "./nodeLabel";
import type { CaseGraphNode } from "@/lib/api";

const measure = approximateMeasurer();

function node(over: Partial<CaseGraphNode> = {}): CaseGraphNode {
  return {
    id: "process:p",
    kind: "process",
    label: "svchost.exe",
    status: "corroborated",
    basis: "observed",
    attrs: {},
    severity: 50,
    witnesses: [],
    witness_count: 1,
    absorbed: [],
    ...over,
  } as CaseGraphNode;
}

const lines = (n: CaseGraphNode) => labelOf(n, measure).split("\n");

describe("the four families", () => {
  it("gives one accent to every kind in a family", () => {
    // Twelve saturated fills competed with the severity ring and with the
    // tactic tint. One meaning per channel: colour says family.
    expect(accentOf("host")).toBe(accentOf("account"));
    expect(accentOf("process")).toBe(accentOf("file"));
    expect(accentOf("process")).toBe(accentOf("registry_value"));
    expect(accentOf("ip")).toBe(accentOf("domain"));
  });

  it("keeps the families apart", () => {
    const accents = new Set(Object.values(FAMILIES).map((f) => f.accent));
    expect(accents.size).toBe(4);
  });

  it("has a look for a kind it has never heard of", () => {
    // A new entity kind should be legible on the day it ships, not dropped.
    expect(kindLook("quantum_widget").caption).toBe("entity");
    expect(accentOf("quantum_widget")).toBeTruthy();
  });

  it("opens out an unmapped edge kind rather than printing its identifier", () => {
    expect(edgeVerb("wrote_registry")).toBe("wrote registry");
    expect(edgeVerb("some_new_relation")).toBe("some new relation");
  });
});

describe("severity as a word", () => {
  it("calls an unscored alert unrated, never least severe", () => {
    // 892 of 15,255 alerts come from a source that states no severity, and
    // they used to read 0 on a field whose smallest real value is 5.
    expect(severityState(null, true)).toBe("unrated");
    expect(severityState(0, false)).toBe("unrated");
    expect(severityState(5, true)).toBe("low");
  });
});

describe("what the caption says out loud", () => {
  it("writes claim in words, not only as a dashed border", () => {
    expect(lines(node({ status: "claimed" })).join(" ")).toContain("claim");
  });

  it("says nothing about a claim on a corroborated node", () => {
    expect(lines(node()).join(" ")).not.toContain("claim");
  });

  it("names a node only a neighbouring alert saw", () => {
    expect(originWord(node({ anchor: false }))).toBe("related");
    expect(lines(node({ anchor: false })).join(" ")).toContain("related");
  });

  it("separates what we fetched from what the alert named", () => {
    // Different evidence: the alert is what fired, the retrieved events are
    // what this platform went and looked for.
    const found = node({ anchor: true, attrs: { from_investigation: true } });
    expect(originWord(found)).toBe("investigation");
    expect(lines(found).join(" ")).toContain("investigation");
  });

  it("says nothing about origin on a case graph, where there is no anchor", () => {
    // `anchor` is absent there and every alert belongs to the set equally.
    // A caption claiming "related" would invent a distinction.
    expect(originWord(node())).toBeNull();
  });

  it("prefers the stronger statement when a node is both", () => {
    // A node a neighbour saw is "related" whether or not our retrieval also
    // named it: the reader's question is whether THIS alert saw it.
    expect(originWord(node({ anchor: false, attrs: { from_investigation: true } }))).toBe(
      "related",
    );
  });

  it("marks a flagged value", () => {
    expect(lines(node({ attrs: { flagged: true } })).join(" ")).toContain("flagged");
  });
});

describe("a technique's card", () => {
  it("carries ATT&CK's own name, not only the id", () => {
    // "T1027.006" says nothing to anyone who has not memorised the catalogue.
    const out = lines(
      node({
        kind: "technique",
        label: "T1027.006",
        attrs: { short_name: "Obfuscated Files or Information: HTML Smuggling" },
      }),
    );
    expect(out[0]).toContain("T1027.006");
    expect(out.join(" ")).toContain("Obfuscated Files");
  });

  it("lets an id with no name stand alone rather than borrowing one", () => {
    const out = lines(node({ kind: "technique", label: "T9999" }));
    expect(out[0]).toContain("T9999");
    expect(out[out.length - 1]).toBe("technique");
  });

  it("says a retired id is retired", () => {
    const out = lines(
      node({ kind: "technique", label: "T1086", attrs: { retired: true } }),
    );
    expect(out.join(" ")).toContain("retired");
  });

  it("marks a technique that absorbed its parent, so two ids are visibly one node", () => {
    const out = lines(
      node({ kind: "technique", label: "T1059.001", attrs: { absorbed_parent: "T1059" } }),
    );
    expect(out[0]).toContain("+1");
  });

  it("never cuts a caption word with an ellipsis", () => {
    // Every word of a caption is a whole meaning. "cla…" would turn the
    // distinction this graph exists to protect into noise.
    const out = lines(
      node({
        kind: "technique",
        label: "T1027.006",
        status: "claimed",
        anchor: false,
        attrs: { flagged: true, retired: true },
      }),
    );
    const caption = out.slice(1).join(" ");
    expect(caption).toContain("claim");
    expect(caption).toContain("related");
    expect(caption).toContain("flagged");
    expect(caption).not.toContain("…");
  });
});

describe("an ordinary card", () => {
  it("truncates a long name but keeps its caption whole", () => {
    const out = lines(
      node({
        label: "C:\\Windows\\SystemTemp\\5138bff2-aaaa-bbbb-cccc-dddddddddddd\\Supported.ps1",
        status: "claimed",
      }),
    );
    expect(out[0]).toContain("…");
    expect(out[out.length - 1]).toContain("claim");
  });

  it("pluralises the caption of a folded group", () => {
    expect(lines(node({ attrs: { group: true } })).join(" ")).toContain("processes");
  });
});

describe("pluralising a caption", () => {
  it("handles the three endings the kinds actually use", () => {
    // The caption of a folded group is the one place a kind is pluralised,
    // and it sits on the most prominent node in the drawing.
    expect(pluralise("process")).toBe("processes");
    expect(pluralise("registry")).toBe("registries");
    expect(pluralise("host")).toBe("hosts");
    expect(pluralise("file")).toBe("files");
    expect(pluralise("address")).toBe("addresses");
  });
});
