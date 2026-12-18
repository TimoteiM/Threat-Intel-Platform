"use client";

/**
 * The subset of Markdown the AI reports actually produce, rendered.
 *
 * Written when the alert analysis gained a sectioned format with tables: the
 * report was being shown inside a `<pre>`, so an analyst read `## 4.
 * Chronology` and `|---|---|` as literal characters. A long report rendered
 * that way is harder to read than the short one it replaced.
 *
 * **No dependency and no `dangerouslySetInnerHTML`.** The input is model
 * output — the one string on this page that an attacker can influence,
 * through an alert body that reaches the prompt — so it becomes React nodes,
 * never HTML. The cost is that this supports a subset, which is the right
 * trade: the formats are ours, this file is what they are allowed to use, and
 * anything outside it degrades to plain text rather than to markup.
 *
 * Supported: ATX headings, pipe tables, unordered and ordered lists, task
 * list items, fenced and inline code, bold, italic, horizontal rules,
 * paragraphs. Everything else renders as its own literal text.
 */

import React from "react";

type Inline = { bold?: boolean; italic?: boolean; code?: boolean; text: string };

export const INLINE_RE = /(\*\*[^*]+\*\*|__[^_]+__|`[^`]+`|\*[^*\n]+\*)/g;

export function parseInline(text: string): Inline[] {
  const out: Inline[] = [];
  for (const piece of text.split(INLINE_RE)) {
    if (!piece) continue;
    if (piece.length > 4 && ((piece.startsWith("**") && piece.endsWith("**")) || (piece.startsWith("__") && piece.endsWith("__")))) {
      out.push({ bold: true, text: piece.slice(2, -2) });
    } else if (piece.length > 2 && piece.startsWith("`") && piece.endsWith("`")) {
      out.push({ code: true, text: piece.slice(1, -1) });
    } else if (piece.length > 2 && piece.startsWith("*") && piece.endsWith("*")) {
      out.push({ italic: true, text: piece.slice(1, -1) });
    } else {
      out.push({ text: piece });
    }
  }
  return out;
}

function Rich({ text }: { text: string }) {
  return (
    <>
      {parseInline(text).map((part, i) =>
        part.code ? (
          <code
            key={i}
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: "0.92em",
              background: "rgba(255,255,255,0.05)",
              padding: "1px 5px",
              borderRadius: 3,
              wordBreak: "break-all",
            }}
          >
            {part.text}
          </code>
        ) : part.bold ? (
          <strong key={i} style={{ color: "var(--text)", fontWeight: 600 }}>
            {part.text}
          </strong>
        ) : part.italic ? (
          <em key={i}>{part.text}</em>
        ) : (
          <React.Fragment key={i}>{part.text}</React.Fragment>
        ),
      )}
    </>
  );
}

/** A `| a | b |` row split into cells, with the outer pipes dropped. */
export function cellsOf(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  return trimmed.split("|").map((c) => c.trim());
}

export function isTableSeparator(line: string): boolean {
  return /^\s*\|?[\s:|-]*-[\s:|-]*\|?\s*$/.test(line) && line.includes("-");
}

const HEADING_SIZE: Record<number, number> = { 1: 17, 2: 14.5, 3: 13, 4: 12.5, 5: 12, 6: 12 };

export default function MarkdownReport({ markdown }: { markdown: string }) {
  const lines = (markdown || "").replace(/\r\n/g, "\n").split("\n");
  const blocks: React.ReactNode[] = [];
  let paragraph: string[] = [];
  let key = 0;

  const flushParagraph = () => {
    if (paragraph.length === 0) return;
    blocks.push(
      <p
        key={`p${key++}`}
        style={{ margin: "0 0 10px", fontSize: 12.5, lineHeight: 1.7, color: "var(--text-secondary)" }}
      >
        <Rich text={paragraph.join(" ")} />
      </p>,
    );
    paragraph = [];
  };

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];

    if (!line.trim()) {
      flushParagraph();
      continue;
    }

    // Fenced code: taken verbatim to the closing fence, or to the end if the
    // model never closed it.
    if (/^\s*```/.test(line)) {
      flushParagraph();
      const body: string[] = [];
      i += 1;
      while (i < lines.length && !/^\s*```/.test(lines[i])) {
        body.push(lines[i]);
        i += 1;
      }
      blocks.push(
        <pre
          key={`c${key++}`}
          style={{
            margin: "0 0 10px",
            padding: 10,
            background: "rgba(255,255,255,0.04)",
            borderRadius: 4,
            fontSize: 11.5,
            fontFamily: "var(--font-mono)",
            overflow: "auto",
            color: "var(--text-secondary)",
          }}
        >
          {body.join("\n")}
        </pre>,
      );
      continue;
    }

    const heading = /^(#{1,6})\s+(.*)$/.exec(line);
    if (heading) {
      flushParagraph();
      const level = heading[1].length;
      blocks.push(
        <div
          key={`h${key++}`}
          style={{
            fontSize: HEADING_SIZE[level] || 12,
            fontWeight: 600,
            color: "var(--text)",
            margin: blocks.length === 0 ? "0 0 8px" : "16px 0 8px",
            letterSpacing: 0.2,
          }}
        >
          <Rich text={heading[2]} />
        </div>,
      );
      continue;
    }

    if (/^\s*([-*_])\s*\1\s*\1[\s\-*_]*$/.test(line)) {
      flushParagraph();
      blocks.push(
        <hr
          key={`r${key++}`}
          style={{ border: 0, borderTop: "1px solid var(--border)", margin: "14px 0" }}
        />,
      );
      continue;
    }

    // A table needs its separator row on the next line; without one these are
    // ordinary paragraph lines that happen to contain pipes.
    if (line.trim().startsWith("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      flushParagraph();
      const header = cellsOf(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].trim().startsWith("|")) {
        rows.push(cellsOf(lines[i]));
        i += 1;
      }
      i -= 1;
      blocks.push(
        <div key={`t${key++}`} style={{ overflowX: "auto", margin: "0 0 12px" }}>
          <table
            style={{
              borderCollapse: "collapse",
              width: "100%",
              fontSize: 11.5,
              fontFamily: "var(--font-sans)",
            }}
          >
            <thead>
              <tr>
                {header.map((cell, c) => (
                  <th
                    key={c}
                    style={{
                      textAlign: "left",
                      padding: "6px 10px",
                      borderBottom: "1px solid var(--border)",
                      color: "var(--text-dim)",
                      fontWeight: 600,
                      whiteSpace: "nowrap",
                    }}
                  >
                    <Rich text={cell} />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, r) => (
                <tr key={r}>
                  {row.map((cell, c) => (
                    <td
                      key={c}
                      style={{
                        padding: "6px 10px",
                        borderBottom: "1px solid rgba(255,255,255,0.05)",
                        color: "var(--text-secondary)",
                        verticalAlign: "top",
                      }}
                    >
                      <Rich text={cell} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    const bullet = /^\s*[-*+]\s+(.*)$/.exec(line);
    const numbered = /^\s*(\d+)[.)]\s+(.*)$/.exec(line);
    if (bullet || numbered) {
      flushParagraph();
      const raw = bullet ? bullet[1] : numbered![2];
      // `- [ ] item` is a verification checklist, not a bullet whose text
      // begins with a bracket. Rendered as a box so it reads as one.
      const task = /^\[([ xX])\]\s+(.*)$/.exec(raw);
      const marker = numbered ? `${numbered[1]}.` : task ? (task[1] === " " ? "☐" : "☑") : "•";
      blocks.push(
        <div
          key={`l${key++}`}
          style={{
            display: "flex",
            gap: 8,
            fontSize: 12.5,
            lineHeight: 1.7,
            color: "var(--text-secondary)",
            margin: "0 0 4px",
            paddingLeft: 4,
          }}
        >
          <span style={{ color: "var(--text-dim)", flexShrink: 0, minWidth: 14 }}>{marker}</span>
          <span>
            <Rich text={task ? task[2] : raw} />
          </span>
        </div>,
      );
      continue;
    }

    paragraph.push(line.trim());
  }
  flushParagraph();

  if (blocks.length === 0) return null;
  return <div>{blocks}</div>;
}
