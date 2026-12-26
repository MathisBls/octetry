import { describe, expect, it } from "vitest";
import { languages, text } from "./i18n";
import { bytes, duration, hexLines, printable } from "./format";

describe("format", () => {
  it("scales byte counts", () => {
    expect(bytes(0, "en")).toBe("0 B");
    expect(bytes(999, "en")).toBe("999 B");
    expect(bytes(1500, "en")).toBe("1.5 KB");
    expect(bytes(1_000_000_000, "en")).toBe("1 GB");
    expect(bytes(1500, "fr")).toBe("1,5 Ko");
  });
  it("picks a readable duration unit", () => {
    expect(duration(0.0265, "en")).toBe("26.5 ms");
    expect(duration(12.345, "en")).toBe("12.35 s");
    expect(duration(119.7, "en")).toBe("2 min 0 s");
    expect(duration(3725, "en")).toBe("1 h 2 min");
  });
  it("splits bytes into lines and honours the limit", () => {
    expect(hexLines("", 100)).toEqual([]);
    const lines = hexLines("ab".repeat(20), 18);
    expect(lines.map((line) => line.bytes.length)).toEqual([16, 2]);
    expect(lines[1]).toEqual({ offset: 16, bytes: [0xab, 0xab] });
  });
  it("never prints control characters", () => {
    expect(printable(0x41)).toBe("A");
    expect(printable(0x1b)).toBe("·");
    expect(printable(0x7f)).toBe("·");
  });
});

describe("texts", () => {
  it("follows the plural rules of each language", () => {
    expect(text("en", "packetsOf", 1)).toBe("1 packet");
    expect(text("es", "packetsOf", 2)).toBe("2 paquetes");
    expect([1, 3, 5, 21].map((n) => text("ru", "packetsOf", n))).toEqual(["1 пакет", "3 пакета", "5 пакетов", "21 пакет"]);
  });
  it("fills every placeholder", () => {
    for (const { code } of languages) expect(text(code, "matched", 1200, 5000)).not.toMatch(/[{}]/);
  });
});
