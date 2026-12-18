import { describe, expect, it } from "vitest";
import { baseRate } from "./ModelContextPanel";

/**
 * The three outcomes this panel must keep apart.
 *
 * "No prior investigations" is the sentence that would be wrong in two of
 * them, and wrong in the direction that reassures: a run whose detection could
 * not be keyed, and a detection genuinely new to this estate, look identical
 * once the distinction is dropped.
 */
describe("the detection base rate shown to the analyst", () => {
  it("says nothing at all when the field is absent", () => {
    // An older run, analysed before this was recorded. The panel must not
    // invent a history section for it.
    expect(baseRate(undefined)).toBeNull();
  });

  it("distinguishes 'nobody could look' from 'nothing to find'", () => {
    const unkeyed = baseRate({ looked_up: false, sent: false });
    expect(unkeyed?.headline).toBe("not looked up");
    expect(unkeyed?.detail).toContain("does not name a detection rule");
    expect(unkeyed?.detail).toContain("not a statement that this detection is new");

    const empty = baseRate({ looked_up: true, sent: false, runs: 0, days: 90 });
    expect(empty?.headline).toBe("none in window");
    expect(empty?.detail).toContain("no other completed investigation");
    expect(empty?.detail).toContain("90 days");
  });

  it("reports the counts and the verdict mix when there is a history", () => {
    const rate = baseRate({
      looked_up: true,
      sent: true,
      runs: 108,
      days: 90,
      verdicts: { benign: 104, suspicious: 4 },
      baseline_runs: 18073,
      baseline_verdicts: { benign: 12658, inconclusive: 3082, suspicious: 2044, malicious: 289 },
    });
    expect(rate?.headline).toBe("108 prior");
    expect(rate?.detail).toContain("104 benign");
    expect(rate?.detail).toContain("4 suspicious");
  });

  it("never shows a proportion without the estate rate beside it", () => {
    const withBaseline = baseRate({
      looked_up: true, sent: true, runs: 108, days: 90,
      verdicts: { benign: 104, suspicious: 4 },
      baseline_runs: 18073, baseline_verdicts: { benign: 12658 },
    });
    expect(withBaseline?.detail).toContain("96.3% benign");
    expect(withBaseline?.detail).toContain("70.0%");

    // Without a baseline the panel states the counts and stops, rather than
    // quoting a percentage the reader has nothing to judge against.
    const without = baseRate({
      looked_up: true, sent: true, runs: 108, days: 90,
      verdicts: { benign: 104, suspicious: 4 },
      baseline_runs: 0,
    });
    expect(without?.detail).toContain("104 benign");
    expect(without?.detail).not.toContain("%");
  });

  it("says the model was given this as a base rate, not as a verdict", () => {
    const rate = baseRate({
      looked_up: true, sent: true, runs: 108, days: 90,
      verdicts: { benign: 104 },
    });
    expect(rate?.detail).toContain("base rate");
    expect(rate?.detail).toContain("not as a verdict");
  });

  it("scopes the claim to this customer, because that is what was counted", () => {
    const rate = baseRate({
      looked_up: true, sent: true, runs: 12, days: 90, verdicts: { benign: 12 },
    });
    expect(rate?.detail).toContain("this customer only");
  });
});
