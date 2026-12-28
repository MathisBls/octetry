/** Demonstration data for `npm run dev` in a browser. Never part of a release build. */
import type { Api } from "./api";
import type { Detail, FilterStatus, Row, Status } from "./types";

const TOTAL = 2_000_000;
const protocols = ["TCP", "TLS", "DNS", "UDP", "ARP", "HTTP", "QUIC", "ICMP"];

function row(index: number): Row {
  const protocol = protocols[(index * 7 + (index >> 3)) % protocols.length] ?? "TCP";
  const bad = index % 23 === 11;
  return {
    number: index + 1, time: (index * 0.00137).toFixed(6), source: "192.168.1.10:53122", destination: index % 5 ? "93.184.216.34:443" : "[2001:db8:85a3::8a2e:370:7334]:443",
    way: index % 3 ? "in" : "out", protocol, length: 60 + ((index * 37) % 1400), headline: protocol === "DNS" ? "Asks for the address of example.com" : "Starts an encrypted session with example.com", info: protocol === "DNS" ? "Query A example.com" : "Client Hello example.com",
    severity: bad ? (index % 2 ? "error" : "warning") : null, problem: bad ? "IPv4: header checksum is wrong" : null,
  };
}

export function mockApi(): Api {
  let status: (status: Status) => void = () => {};
  let keys = false;
  let filter: (status: FilterStatus) => void = () => {};
  let session = 0;
  let generation = 0;
  let step = 1;
  const open = async (live = false) => {
    session += 1;
    step = 1;
    status({
      session, name: "demonstration.pcapng", state: "ready", error: null, packets: TOTAL, problems: 86_957, truncated: 3,
      bytes: 1_520_000_000, readBytes: 1, fileBytes: 1, duration: 2740, dropped: live ? 0 : null, unsaved: false, directed: true,
      protocols: protocols.map((name, i) => ({ name, count: Math.round(TOTAL / (i + 3)) })),
    });
    return session;
  };
  return {
    frame: async () => null, open: () => open(), openSample: () => open(), pickFile: async () => "demonstration.pcapng", save: async () => null, onClose: async () => {},
    rows: async (start, count) => {
      const total = Math.ceil(TOTAL / step);
      return Array.from({ length: Math.max(0, Math.min(count, total - start)) }, (_, i) => row((start + i) * step));
    },
    packet: async (number) => detail(number),
    locate: async (number) => Math.ceil((number - 1) / step),
    filter: async (query) => {
      const text = query.text || query.protocol || (query.conversation ?? (query.way || query.problems) ? "scope" : "");
      step = text ? 11 : 1;
      generation += 1;
      const error = text.includes("??") ? "Unexpected “?”" : null;
      if (text) filter({ session, generation, text, matched: error ? 0 : Math.ceil(TOTAL / 11), scanned: TOTAL, done: true, error });
      return generation;
    },
    suggest: async (prefix) => ["tcp.port", "tcp.srcport", "tcp.flags.syn", "dns.qry.name"].filter((n) => n.includes(prefix)).map((name) => ({ name, label: "A field" })),
    timeline: async (buckets) => {
      const counts = Array.from({ length: buckets }, (_, i) => Math.round(400 * (1 + Math.sin(i / 9)) + ((i * 97) % 300) + (i === 70 ? 6000 : 0)));
      return { counts, problems: counts.map((count, i) => (i % 31 === 7 ? Math.round(count / 8) : 0)) };
    },
    packetAt: async (position) => 1 + Math.floor(position * (TOTAL - 1)),
    conversations: async () => ({
      total: 40,
      items: Array.from({ length: 40 }, (_, id) => ({
        id, transport: id % 3 ? "TCP" : "UDP", client: `192.168.1.10:${53000 + id}`, server: `93.184.216.${id + 1}:443`, service: id % 2 ? "HTTPS" : null,
        sentPackets: 12 + id, sentBytes: 4000 * (id + 1), receivedPackets: 90 + id, receivedBytes: 90_000 * ((id * 7) % 13), start: id, duration: id * 1.7, guessed: id % 5 === 0, state: id % 4 ? null : "closed",
        program: id % 3 ? ["firefox", "Discord", "steam"][id % 4] ?? null : null,
      })),
    }),
    stream: async () => {
      const headers: [string, string][] = [["user-agent", "Mozilla/5.0"], ["accept", "text/html"], ["accept-language", "fr-FR,fr;q=0.9"]];
      const base = { client: "192.168.1.10:53122", truncated: false, mixed: false, incomplete: false };
      if (location.hash !== "#https")
        return {
          ...base, server: "93.184.216.34:80", serverName: null, lock: null,
          chunks: [
            { fromClient: true, packet: 4, gap: 0, size: 35, text: "GET / HTTP/1.1\r\nHost: example.com\r\n", http: null },
            { fromClient: false, packet: 6, gap: 120, size: 42, text: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n", http: null },
            { fromClient: false, packet: 7, gap: 0, size: 1400, text: null, http: null },
          ],
        };
      const secure = { ...base, server: "93.184.216.34:443", serverName: "example.com" };
      if (!keys) return { ...secure, lock: "noFile", chunks: [{ fromClient: true, packet: 4, gap: 0, size: 517, text: null, http: null }] };
      return {
        ...secure, lock: "open",
        chunks: [
          { fromClient: true, packet: 9, gap: 0, size: 0, text: "", http: { title: "GET https://example.com/", headers } },
          { fromClient: false, packet: 12, gap: 0, size: 61, text: '<!doctype html>\n<html lang="en">\n<h1>Example Domain</h1>\n</html>', http: { title: "200 OK", headers: [["content-type", "text/html"]] } },
          { fromClient: true, packet: 14, gap: 0, size: 0, text: "", http: { title: "GET https://example.com/images/logo.png?version=20261224&size=large", headers } },
          { fromClient: false, packet: 17, gap: 0, size: 18_422, text: null, http: { title: "200 OK", headers: [["content-type", "image/png"]] } },
        ],
      };
    },
    chooseKeys: async () => {
      keys = true;
      return "keys.txt";
    },
    forgetKeys: async () => void (keys = false),
    npcapPage: async () => undefined,
    interfaces: async () => [
      { name: "eth0", label: "Wi-Fi", addresses: ["192.168.1.10"], loopback: false, up: true, internet: true },
      { name: "lo", label: "Loopback", addresses: ["127.0.0.1"], loopback: true, up: true, internet: false },
    ],
    startCapture: async () => open(true), stopCapture: async () => {},
    version: async () => "0.0.0", checkUpdate: async () => (location.hash === "#update" ? "9.9.9" : null),
    downloadUpdate: () => new Promise((resolve) => setTimeout(resolve, 2000)), installUpdate: async () => {}, onUpdate: async (listener) => listener(40),
    onStatus: async (listener) => void (status = listener), onFilter: async (listener) => void (filter = listener), onDrop: async () => {},
  };
}

function detail(number: number): Detail {
  const shown = row(number - 1);
  const field = (id: number, name: string, label: string, value: string, start: number, end: number) =>
    ({ id, name, label, value, start, end, help: "One sentence saying what this field is for.", children: [] });
  return {
    number, time: shown.time, epoch: 1_790_000_000, length: 74, captured: 74, protocol: shown.protocol, conversation: 1, program: "firefox",
    summary: "192.168.1.10 asks to open a connection to 93.184.216.34 on port 443 (HTTPS).",
    layers: [
      { name: "Ethernet II", short: "Ethernet", help: "Carries data between two devices on the same local network.", start: 0, end: 14,
        fields: [field(1, "eth.dst", "Destination", "02:00:00:00:00:02", 0, 6), field(2, "eth.src", "Source", "02:00:00:00:00:01", 6, 12)] },
      { name: "Internet Protocol Version 4", short: "IPv4", help: "Gives the packet its source and destination addresses across networks.", start: 14, end: 34,
        fields: [field(3, "ip.ttl", "Time to Live", "64", 22, 23), field(4, "ip.src", "Source Address", "192.168.1.10", 26, 30)] },
      { name: "Transmission Control Protocol", short: "TCP", help: "Delivers data reliably and in order.", start: 34, end: 54,
        fields: [
          field(5, "tcp.srcport", "Source Port", "53122", 34, 36),
          { ...field(6, "tcp.flags", "Flags", "0x0002", 46, 48), children: [field(7, "tcp.flags.syn", "Syn", "yes", 47, 48)] },
        ] },
    ],
    problems: shown.severity ? [{ severity: shown.severity, protocol: "IPv4", text: "header checksum is wrong", help: "The network card often fills this value in after the capture, so on outgoing packets it is usually harmless.", start: 24, end: 26 }] : [],
    hex: Array.from({ length: 74 }, (_, i) => ((i * 37 + 11) % 256).toString(16).padStart(2, "0")).join(""),
  };
}
