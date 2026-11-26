import { describe, expect, test } from "bun:test";
import { clip, relTime, statusLabelIt } from "../src/lib/format";

describe("relTime", () => {
  const now = 1_000_000_000_000; // ms
  const ago = (s: number) => now / 1000 - s;
  test("secondi, minuti, ore", () => {
    expect(relTime(ago(3), now)).toBe("3s");
    expect(relTime(ago(720), now)).toBe("12m");
    expect(relTime(ago(7300), now)).toBe("2h");
  });
  test("ieri e giorni", () => {
    expect(relTime(ago(100000), now)).toBe("ieri");
    expect(relTime(ago(300000), now)).toBe("3g");
  });
  test("timestamp in ms e valori non validi", () => {
    expect(relTime(now - 5000, now)).toBe("5s");
    expect(relTime(undefined, now)).toBe("-");
    expect(relTime(ago(-50), now)).toBe("0s"); // futuro = 0s
  });
});

describe("clip", () => {
  test("tronca con …", () => {
    expect(clip("abcdefghij", 5)).toBe("abcd…");
    expect(clip("abc", 5)).toBe("abc");
    expect(clip("abc", 1)).toBe("…");
    expect(clip("abc", 0)).toBe("");
  });
});

describe("statusLabelIt", () => {
  test("traduce gli stati noti", () => {
    expect(statusLabelIt("running")).toBe("in corso");
    expect(statusLabelIt("dead_end")).toBe("vicolo cieco");
    expect(statusLabelIt("EXECUTING")).toBe("in esecuzione");
  });
  test("sconosciuto = originale", () => {
    expect(statusLabelIt("boh")).toBe("boh");
    expect(statusLabelIt(undefined)).toBe("?");
  });
});
