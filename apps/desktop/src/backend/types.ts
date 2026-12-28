/** Contract with the Rust side (`src-tauri/src/dto.rs`). */
export type Lang = "en" | "fr" | "es" | "de" | "ru";
export type Way = "in" | "out";
export type Severity = "note" | "warning" | "error";

export interface Status {
  session: number;
  name: string;
  state: "loading" | "ready" | "live" | "damaged";
  /** Why reading stopped early. */
  error: string | null;
  packets: number;
  problems: number;
  truncated: number;
  bytes: number;
  readBytes: number;
  fileBytes: number;
  /** Seconds between the first and the last packet. */
  duration: number;
  protocols: { name: string; count: number }[];
  dropped: number | null;
  /** A live capture that exists only in a temporary file. */
  unsaved: boolean;
  /** Packets can be told incoming or outgoing. */
  directed: boolean;
}

export interface Saved {
  packets: number;
  /** Packets whose time does not fit in the file format. */
  clamped: number;
}

export interface FilterStatus {
  session: number;
  generation: number;
  text: string;
  matched: number;
  scanned: number;
  done: boolean;
  error: string | null;
}

export interface Row {
  number: number;
  time: string;
  source: string;
  destination: string;
  /** Seen from this computer; known only for a live capture. */
  way: Way | null;
  protocol: string;
  length: number;
  /** What happens, in plain words, then in the terms of the protocol. */
  headline: string;
  info: string;
  severity: Severity | null;
  problem: string | null;
}

export interface Field {
  id: number;
  name: string;
  label: string;
  value: string;
  start: number;
  end: number;
  help: string | null;
  children: Field[];
}

export interface Layer {
  name: string;
  short: string;
  help: string | null;
  start: number;
  end: number;
  fields: Field[];
}

export interface Problem {
  severity: Severity;
  protocol: string | null;
  text: string;
  help: string;
  start: number;
  end: number;
}

export interface Detail {
  number: number;
  time: string;
  epoch: number;
  length: number;
  captured: number;
  summary: string;
  protocol: string;
  layers: Layer[];
  problems: Problem[];
  hex: string;
  conversation: number | null;
  /** Known only for a live capture, and only for sure. */
  program: string | null;
}

export interface Timeline {
  counts: number[];
  problems: number[];
}

export interface Conversation {
  id: number;
  transport: string;
  client: string;
  server: string;
  service: string | null;
  sentPackets: number;
  sentBytes: number;
  receivedPackets: number;
  receivedBytes: number;
  start: number;
  duration: number;
  /** The opening was not captured: which side is the client is a guess. */
  guessed: boolean;
  state: "open" | "closing" | "closed" | "reset" | "partial" | null;
  /** Known only for a live capture, and only for sure. */
  program: string | null;
}

export interface StreamChunk {
  fromClient: boolean;
  packet: number;
  /** Bytes missing before this chunk. */
  gap: number;
  size: number;
  /** Null when the bytes are not text. */
  text: string | null;
  /** HTTP/2 request or response, whose content is `text`. */
  http: { title: string; headers: [string, string][] } | null;
}

/** What stands between the user and the content of an encrypted exchange. */
export type Lock = "open" | "noFile" | "noKeys" | "noHandshake" | "unsupported" | "wrongKeys";

export interface Stream {
  client: string;
  server: string;
  /** Name announced in a TLS Client Hello. */
  serverName: string | null;
  chunks: StreamChunk[];
  truncated: boolean;
  /** Null when the exchange is not encrypted with TLS. */
  lock: Lock | null;
  /** Some data could not be read, besides the holes shown. */
  incomplete: boolean;
  /** Another connection used the same ports: its data may be missing. */
  mixed: boolean;
}

export interface NetworkInterface {
  name: string;
  label: string;
  addresses: string[];
  loopback: boolean;
  up: boolean;
  /** Traffic to the internet goes through it. */
  internet: boolean;
}

/** What the packet list is narrowed to. Everything set must hold. */
export interface Query {
  text: string;
  problems: boolean;
  protocol: string | null;
  conversation: number | null;
  way: Way | null;
}

export interface Suggestion {
  name: string;
  label: string;
}
