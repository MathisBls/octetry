import type { Lang } from "../backend/types";

/** Names of the byte units; Spanish and German use the English ones. */
const UNITS: Partial<Record<Lang, string[]>> = { fr: ["o", "Ko", "Mo", "Go", "To"], ru: ["Б", "КБ", "МБ", "ГБ", "ТБ"] };
/** Hours, minutes, seconds, milliseconds. */
const TIMES: Partial<Record<Lang, string[]>> = { ru: ["ч", "мин", "с", "мс"], de: ["Std.", "Min.", "s", "ms"] };

export const count = (value: number, lang: Lang) => value.toLocaleString(lang);

export function bytes(value: number, lang: Lang): string {
  const units = UNITS[lang] ?? ["B", "KB", "MB", "GB", "TB"];
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit += 1;
  }
  const digits = unit === 0 || value >= 100 ? 0 : 1;
  return `${value.toLocaleString(lang, { maximumFractionDigits: digits })} ${units[unit]}`;
}

export function duration(seconds: number, lang: Lang): string {
  const number = (value: number, digits: number) =>
    value.toLocaleString(lang, { maximumFractionDigits: digits });
  const [hour, minute, second, milli] = TIMES[lang] ?? ["h", "min", "s", "ms"];
  if (seconds < 1) return `${number(seconds * 1000, 1)} ${milli}`;
  if (seconds < 60) return `${number(seconds, 2)} ${second}`;
  const total = Math.round(seconds);
  const [h, m, s] = [Math.floor(total / 3600), Math.floor(total / 60) % 60, total % 60];
  return h > 0 ? `${h} ${hour} ${m} ${minute}` : `${m} ${minute} ${s} ${second}`;
}

export const dateTime = (epoch: number, lang: Lang) =>
  new Date(epoch * 1000).toLocaleString(lang, { dateStyle: "medium", timeStyle: "medium" });

/** Color family of a protocol; unknown ones stay neutral. */
export function hue(protocol: string): string {
  const families: Record<string, string> = {
    TCP: "blue", UDP: "violet", DNS: "green", mDNS: "green", MDNS: "green", DHCP: "green", TLS: "teal", QUIC: "teal",
    HTTP: "orange", ARP: "yellow", ICMP: "pink", ICMPv6: "pink",
  };
  return families[protocol] ?? "gray";
}

/** 16 bytes per line, from a hexadecimal string. */
export function hexLines(hex: string, limit: number): { offset: number; bytes: number[] }[] {
  const lines = [];
  const size = Math.min(hex.length / 2, limit);
  for (let offset = 0; offset < size; offset += 16) {
    const bytes = [];
    for (let i = offset; i < Math.min(offset + 16, size); i += 1) bytes.push(parseInt(hex.slice(i * 2, i * 2 + 2), 16));
    lines.push({ offset, bytes });
  }
  return lines;
}

export const printable = (byte: number) => (byte >= 0x20 && byte < 0x7f ? String.fromCharCode(byte) : "·");
