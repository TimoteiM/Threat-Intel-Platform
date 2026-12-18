/**
 * The parsing decisions in MarkdownReport, pinned.
 *
 * The component builds React nodes, so these tests exercise the two
 * judgements that are easy to get wrong and silent when wrong: what counts as
 * a table, and what counts as inline emphasis. A table misread as a paragraph
 * shows an analyst a row of pipes; a paragraph misread as a table eats the
 * text. Neither throws.
 *
 * The helpers are imported from the component, not restated here. A regex
 * copied into a test is a second implementation of the contract it is meant
 * to check, and it agrees with the mistake: edit the component's and these
 * keep passing against the old one.
 */

import { describe, expect, it } from "vitest";

import { INLINE_RE, cellsOf, isTableSeparator } from "./MarkdownReport";

describe("what counts as a table separator", () => {
  it("accepts the separator rows the formats actually produce", () => {
    for (const line of [
      "|---|---|",
      "| --- | --- |",
      "|:--|--:|",
      "| :---: | --- | --- |",
      "---|---",
    ]) {
      expect(isTableSeparator(line), line).toBe(true);
    }
  });

  it("rejects a horizontal rule and ordinary prose", () => {
    // A bare `---` is a horizontal rule. It reaches the rule branch first in
    // the component, but a table must not claim it either: the row above it
    // would then be read as a header and vanish into a table with no body.
    for (const line of ["", "   ", "| a | b |", "the time window, 10-15 minutes"]) {
      expect(isTableSeparator(line), line).toBe(false);
    }
  });
});

describe("splitting a row into cells", () => {
  it("drops the outer pipes and trims", () => {
    expect(cellsOf("| Time (UTC) | Source | Event | ref |")).toEqual([
      "Time (UTC)",
      "Source",
      "Event",
      "ref",
    ]);
  });

  it("keeps an empty cell as an empty cell", () => {
    // A row the model left a gap in must keep its column alignment, not
    // shift every later value one column to the left.
    expect(cellsOf("| a |  | c |")).toEqual(["a", "", "c"]);
  });

  it("survives a row written without outer pipes", () => {
    expect(cellsOf("a | b")).toEqual(["a", "b"]);
  });
});

describe("inline emphasis", () => {
  const split = (s: string) => s.split(INLINE_RE).filter(Boolean);

  it("separates bold, code and plain runs", () => {
    expect(split("the verdict is **SUSPICIOUS** per `rule.id`")).toEqual([
      "the verdict is ",
      "**SUSPICIOUS**",
      " per ",
      "`rule.id`",
    ]);
  });

  it("leaves a Windows path alone", () => {
    // `C:\Users\*\AppData` has a lone asterisk; treating it as italic would
    // swallow the rest of the path.
    const text = String.raw`ran C:\Users\M0534\Downloads\thing.exe`;
    expect(split(text)).toEqual([text]);
  });

  it("does not treat a bare asterisk as emphasis", () => {
    expect(split("3 * 4 events")).toEqual(["3 * 4 events"]);
  });
});
