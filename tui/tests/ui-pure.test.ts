import { describe, expect, test } from "bun:test";
import {
  breakpoint, bucketize, computeColumnWidths, fitCell, gaugeParts, normSev, sevLabel,
  sparkline, spinnerFrame, stackedBarSegments, toastWidth,
} from "../src/ui/pure";

describe("sparkline", () => {
  test("scala min-max su 8 livelli", () => {
    expect(sparkline([0, 7])).toBe("▁█");
    expect(sparkline([1, 2, 3, 4, 5, 6, 7, 8]).length).toBe(8);
  });
  test("casi limite", () => {
    expect(sparkline([])).toBe("");
    expect(sparkline([0, 0, 0])).toBe("▁▁▁");
    expect(sparkline([1, 2, 3, 4, 5], 3).length).toBe(3);
  });
});

describe("stackedBarSegments", () => {
  const sum = (a: { len: number }[]) => a.reduce((n, s) => n + s.len, 0);
  test("la somma è sempre la larghezza", () => {
    for (const w of [5, 10, 33, 80]) {
      const r = stackedBarSegments([{ key: "a", value: 3 }, { key: "b", value: 5 }, { key: "c", value: 1 }], w);
      expect(sum(r)).toBe(w);
    }
  });
  test("valori piccoli ma > 0 ricevono almeno 1 cella", () => {
    const r = stackedBarSegments([{ key: "a", value: 1000 }, { key: "b", value: 1 }], 20);
    expect(r[1].len).toBeGreaterThanOrEqual(1);
    expect(sum(r)).toBe(20);
  });
  test("totale zero = nessuna cella", () => {
    expect(sum(stackedBarSegments([{ key: "a", value: 0 }], 10))).toBe(0);
  });
});

describe("gaugeParts", () => {
  test("percentuale limitata e celle coerenti", () => {
    expect(gaugeParts(50, 10)).toEqual({ filled: 5, empty: 5, pct: 50 });
    expect(gaugeParts(150, 10).filled).toBe(10);
    expect(gaugeParts(-5, 10).filled).toBe(0);
    expect(gaugeParts(NaN, 10).pct).toBe(0);
  });
});

describe("computeColumnWidths", () => {
  const total = (w: number[], gap = 1) => w.reduce((a, b) => a + b, 0) + gap * (w.length - 1);
  test("fisse + flex riempiono lo spazio", () => {
    const w = computeColumnWidths([{ width: 5 }, { width: "flex" }, { width: 10 }], 60);
    expect(w[0]).toBe(5);
    expect(w[2]).toBe(10);
    expect(total(w)).toBe(60);
  });
  test("due flex si dividono il resto", () => {
    const w = computeColumnWidths([{ width: "flex" }, { width: "flex" }], 41);
    expect(w[0] + w[1]).toBe(40);
    expect(Math.abs(w[0] - w[1])).toBeLessThanOrEqual(1);
  });
  test("spazio stretto: mai oltre avail e flex con minimo", () => {
    const w = computeColumnWidths([{ width: 20 }, { width: "flex" }, { width: 20 }], 30);
    expect(total(w)).toBeLessThanOrEqual(30);
    expect(w[1]).toBeGreaterThanOrEqual(4);
  });
  test("senza flex le larghezze restano", () => {
    expect(computeColumnWidths([{ width: 6 }, { width: 8 }], 80)).toEqual([6, 8]);
  });
  test("lista vuota", () => {
    expect(computeColumnWidths([], 50)).toEqual([]);
  });
});

describe("fitCell", () => {
  test("tronca, allinea a sinistra e a destra", () => {
    expect(fitCell("abcdef", 4)).toBe("abc…");
    expect(fitCell("ab", 4)).toBe("ab  ");
    expect(fitCell("ab", 4, "right")).toBe("  ab");
  });
});

describe("varie", () => {
  test("breakpoint", () => {
    expect(breakpoint(80)).toBe("narrow");
    expect(breakpoint(99)).toBe("narrow");
    expect(breakpoint(100)).toBe("normal");
    expect(breakpoint(139)).toBe("normal");
    expect(breakpoint(140)).toBe("wide");
  });
  test("severità in italiano", () => {
    expect(sevLabel("critical")).toBe("Critica");
    expect(sevLabel("HIGH")).toBe("Alta");
    expect(sevLabel("boh")).toBe("Info");
    expect(normSev(undefined)).toBe("info");
  });
  test("bucketize", () => {
    expect(bucketize([0, 1, 5, 9, 10], 2, 0, 10)).toEqual([2, 3]);
    expect(bucketize([1], 3, 5, 5)).toEqual([0, 0, 0]);
  });
  test("spinner e toast", () => {
    expect(spinnerFrame(0)).toBe("⠋");
    expect(spinnerFrame(10)).toBe("⠋");
    expect(toastWidth(80)).toBe(32);
    expect(toastWidth(200)).toBe(60);
    expect(toastWidth(40)).toBe(28);
  });
});
