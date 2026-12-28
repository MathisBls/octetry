import type {
  Conversation, Detail, FilterStatus, Lang, NetworkInterface, Query, Row, Saved, Status, Stream, Suggestion, Timeline,
} from "./types";

/** Controls of a window whose title bar is drawn by octetry. */
export interface Frame {
  minimize(): Promise<void>;
  toggleMaximize(): Promise<void>;
  /** Asks before losing unsaved packets, like every other way to close. */
  close(): Promise<void>;
  drag(): Promise<void>;
  /** Called now, then whenever it may have changed. */
  onMaximized(listener: (maximized: boolean) => void): Promise<void>;
}

export interface Api {
  /** Null where the system draws the title bar. */
  frame(): Promise<Frame | null>;
  open(path: string): Promise<number>;
  openSample(): Promise<number>;
  pickFile(): Promise<string | null>;
  /** Called before the window closes; resolving to false keeps it open. */
  onClose(allow: () => Promise<boolean>): Promise<void>;
  /** Asks where to save. Null if the user gave up. */
  save(filtered: boolean): Promise<Saved | null>;
  rows(start: number, count: number, lang: Lang): Promise<Row[]>;
  packet(number: number, lang: Lang): Promise<Detail>;
  /** Position of a packet in the current view, or of the next one if it is filtered out. */
  locate(number: number): Promise<number>;
  /** Returns the generation of the filter: its events carry it. */
  filter(query: Query): Promise<number>;
  suggest(prefix: string): Promise<Suggestion[]>;
  timeline(buckets: number): Promise<Timeline>;
  /** First packet at or after a position in time, between 0 and 1. */
  packetAt(position: number): Promise<number>;
  conversations(): Promise<{ items: Conversation[]; total: number }>;
  stream(id: number): Promise<Stream>;
  /** Asks for a key file. Null if the user gave up. */
  chooseKeys(): Promise<string | null>;
  forgetKeys(): Promise<void>;
  interfaces(): Promise<NetworkInterface[]>;
  /** Opens the download page of the capture driver, on Windows. */
  npcapPage(): Promise<void>;
  startCapture(name: string, filter: string): Promise<number>;
  stopCapture(): Promise<void>;
  /** Version of the running application. */
  version(): Promise<string>;
  /** A newer version, if there is one. */
  checkUpdate(): Promise<string | null>;
  downloadUpdate(): Promise<void>;
  /** Replaces the application and starts the new one. */
  installUpdate(): Promise<void>;
  /** Percentage of the update that is downloaded. */
  onUpdate(listener: (percent: number) => void): Promise<void>;
  onStatus(listener: (status: Status) => void): Promise<void>;
  onFilter(listener: (status: FilterStatus) => void): Promise<void>;
  onDrop(listener: (event: { over: boolean; path: string | null }) => void): Promise<void>;
}

const inTauri = "__TAURI_INTERNALS__" in window;

async function tauriApi(): Promise<Api> {
  const [{ getVersion }, { invoke }, { listen }, { getCurrentWebview }, { getCurrentWindow }, dialog] = await Promise.all([
    import("@tauri-apps/api/app"),
    import("@tauri-apps/api/core"),
    import("@tauri-apps/api/event"),
    import("@tauri-apps/api/webview"),
    import("@tauri-apps/api/window"),
    import("@tauri-apps/plugin-dialog"),
  ]);
  const filters = [{ name: "Packet capture", extensions: ["pcap", "pcapng", "cap"] }];
  const window = getCurrentWindow();
  const frame: Frame = {
    minimize: () => window.minimize(),
    toggleMaximize: () => window.toggleMaximize(),
    close: () => window.close(),
    drag: () => window.startDragging(),
    onMaximized: async (listener) => {
      const update = async () => listener(await window.isMaximized());
      await window.onResized(() => void update());
      await update();
    },
  };
  return {
    frame: async () => ((await window.isDecorated()) ? null : frame),
    open: (path) => invoke("open_capture", { path }),
    openSample: () => invoke("open_sample"),
    pickFile: () => dialog.open({ multiple: false, directory: false, filters }),
    onClose: async (allow) =>
      void (await window.onCloseRequested(async (event) => {
        if (!(await allow())) event.preventDefault();
      })),
    save: (filtered) => invoke("save_capture", { filtered }),
    rows: (start, count, lang) => invoke("rows", { start, count, lang }),
    packet: (number, lang) => invoke("packet", { number, lang }),
    locate: (number) => invoke("locate", { number }),
    filter: (query) => invoke("set_filter", { query }),
    suggest: (prefix) => invoke("suggest", { prefix }),
    timeline: (buckets) => invoke("timeline", { buckets }),
    packetAt: (position) => invoke("packet_at", { position }),
    conversations: () => invoke("conversations"),
    stream: (id) => invoke("stream", { id }),
    chooseKeys: () => invoke("choose_keys"),
    forgetKeys: () => invoke("forget_keys"),
    interfaces: () => invoke("interfaces"),
    npcapPage: () => invoke("npcap_page"),
    startCapture: (name, filter) => invoke("start_capture", { name, filter }),
    stopCapture: () => invoke("stop_capture"),
    version: () => getVersion(),
    checkUpdate: () => invoke("check_update"),
    downloadUpdate: () => invoke("download_update"),
    installUpdate: () => invoke("install_update"),
    onUpdate: async (listener) => void (await listen<number>("update", (e) => listener(e.payload))),
    onStatus: async (listener) => void (await listen<Status>("status", (e) => listener(e.payload))),
    onFilter: async (listener) => void (await listen<FilterStatus>("filter", (e) => listener(e.payload))),
    onDrop: async (listener) =>
      void (await getCurrentWebview().onDragDropEvent(({ payload }) => {
        if (payload.type === "drop") listener({ over: false, path: payload.paths[0] ?? null });
        else if (payload.type !== "over") listener({ over: payload.type === "enter", path: null });
      })),
  };
}

/** Outside Tauri, only the development server has something to show: demonstration data. */
export async function connect(): Promise<Api> {
  if (inTauri) return tauriApi();
  if (import.meta.env.DEV) return (await import("./mock")).mockApi();
  throw new Error("octetry must run as a desktop application");
}

/** Errors cross the bridge as `{ code, message }`. */
export function errorOf(error: unknown): { code: string; message: string } {
  if (typeof error === "object" && error !== null && "message" in error) {
    const code = "code" in error ? String(error.code) : "unknown";
    return { code, message: String(error.message) };
  }
  return { code: "unknown", message: String(error) };
}
