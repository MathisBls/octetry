import { errorOf, type Api } from "../backend/api";
import { languages, text, type Key } from "../text/i18n";
import type { Conversation, Detail, FilterStatus, Lang, Row, Status, Stream, Timeline, Way } from "../backend/types";

const PAGE = 128;
const MAX_PAGES = 24;
const BUCKETS = 160;
/** What to say for each error code of the Rust side. */
const ERRORS: Record<string, Key> = {
  open: "errorOpen", format: "errorFormat", save: "errorSave", keys: "errorKeys", capture: "errorCapture", temporary: "errorCapture", changed: "errorChanged", update: "errorUpdate",
};

function remembered<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  const value = localStorage.getItem(key);
  return allowed.find((candidate) => candidate === value) ?? fallback;
}

/** Only what is on screen is held here: packets stay on the Rust side. */
export class Store {
  lang = $state<Lang>(remembered("lang", languages.map(({ code }) => code), "en"));
  theme = $state<"dark" | "light">(
    remembered("theme", ["dark", "light"], matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"),
  );
  recent = $state<string[]>(readRecent());
  status = $state<Status | null>(null);
  query = $state("");
  filtering = $state<FilterStatus | null>(null);
  problemsOnly = $state(false);
  way = $state<Way | null>(null);
  /** Set from a protocol or conversation the user clicked, next to the typed text. */
  scope = $state<{ protocol: string | null; conversation: Conversation | null }>({ protocol: null, conversation: null });
  view = $state<"packets" | "conversations">("packets");
  /** Position in the current view, and the packet it stands for. */
  cursor = $state(-1);
  /** Tab of the inspector. */
  tab = $state<"overview" | "bytes" | "stream">("overview");
  /** Step of the guided tour of the sample, if it is running. */
  tour = $state<number | null>(null);
  detail = $state<Detail | null>(null);
  highlight = $state<{ start: number; end: number } | null>(null);
  stream = $state<{ id: number; data: Stream } | null>(null);
  timeline = $state<Timeline | null>(null);
  conversations = $state<{ items: Conversation[]; total: number } | null>(null);
  error = $state<{ title: string; detail: string } | null>(null);
  notice = $state<string | null>(null);
  /** Asked before losing something. */
  question = $state<{ title: string; body: string; accept: string } | null>(null);
  follow = $state(true);
  appVersion = $state("");
  /** Whether GitHub is asked for a newer version when the application starts. */
  autoUpdate = $state(remembered("updates", ["on", "off"], "on") === "on");
  /** A newer version, and how far its installation is. */
  update = $state<{ version: string; phase: "offered" | "loading" | "installing"; percent: number } | null>(null);
  /** Changes whenever loaded rows may be stale. */
  version = $state(0);

  #pages = $state<Record<number, Row[]>>({});
  #requested = new Set<number>();
  #order: number[] = [];
  #detailTicket = 0;
  #timelineAt = 0;
  /** The first match must be selected once it is known. */
  #openFirst = false;
  #resolve: ((accepted: boolean) => void) | null = null;
  #session = -1;
  #downloaded = false;
  /** Filter events below this generation are out of date. */
  #oldest = 0;

  constructor(readonly api: Api) {}

  async start() {
    await this.api.onStatus((status) => this.#onStatus(status));
    await this.api.onFilter((status) => this.#onFilter(status));
    await this.api.onClose(() => this.#mayDiscard());
    await this.api.onUpdate((percent) => {
      if (this.update) this.update.percent = percent;
    });
    this.appVersion = await this.api.version();
    if (this.autoUpdate) void this.#checkUpdate();
  }

  t = (key: Key, n?: number, total?: number) => text(this.lang, key, n, total);

  /** Rows of the current view. */
  get total(): number {
    if (this.filtering) return this.filtering.matched;
    return this.status?.packets ?? 0;
  }

  fail = (error: unknown) => {
    const { code, message } = errorOf(error);
    this.error = { title: this.t(ERRORS[code] ?? "errorOther"), detail: message };
  };

  setLang(lang: Lang) {
    this.lang = lang;
    localStorage.setItem("lang", lang);
    // The rows are written in the chosen language too.
    this.#clearRows();
    if (this.detail) void this.#load(this.detail.number);
  }

  setTheme(theme: "dark" | "light") {
    this.theme = theme;
    localStorage.setItem("theme", theme);
  }

  setAutoUpdate(on: boolean) {
    this.autoUpdate = on;
    localStorage.setItem("updates", on ? "on" : "off");
    if (on && !this.update) void this.#checkUpdate();
  }

  async installUpdate() {
    if (this.update?.phase !== "offered") return;
    try {
      if (!this.#downloaded) {
        this.update.phase = "loading";
        await this.api.downloadUpdate();
        this.#downloaded = true;
      }
      // Asked last: a capture may have started during the download.
      if (await this.#mayDiscard()) {
        this.update.phase = "installing";
        await this.api.installUpdate();
        return;
      }
    } catch (error) {
      if (errorOf(error).code !== "cancelled") this.fail(error);
    }
    this.update.phase = "offered";
  }

  async open(path?: string | null) {
    try {
      const target = path ?? (await this.api.pickFile());
      if (!target || !(await this.#mayDiscard())) return;
      await this.api.open(target);
      this.tour = null;
      this.recent = [target, ...this.recent.filter((known) => known !== target)].slice(0, 6);
      localStorage.setItem("recent", JSON.stringify(this.recent));
    } catch (error) {
      this.fail(error);
    }
  }

  async openSample() {
    if (!(await this.#mayDiscard())) return;
    try {
      await this.api.openSample();
      this.tour = 0;
    } catch (error) {
      this.fail(error);
    }
  }

  async startCapture(name: string, filter: string) {
    if (!(await this.#mayDiscard())) return;
    this.follow = true;
    await this.api.startCapture(name, filter);
    this.tour = null;
  }

  async stopCapture() {
    await this.api.stopCapture().catch(this.fail);
  }

  async save() {
    try {
      const saved = await this.api.save(this.filtering !== null);
      if (saved === null) return;
      const { packets, clamped } = saved;
      this.notice = clamped > 0 ? `${this.t("saved", packets)}. ${this.t("clamped", clamped)}.` : this.t("saved", packets);
    } catch (error) {
      this.fail(error);
    }
  }

  async applyFilter() {
    const { protocol, conversation } = this.scope;
    const query = { text: this.query.trim(), problems: this.problemsOnly, protocol, conversation: conversation?.id ?? null, way: this.way };
    const all = !query.text && !query.problems && this.way === null && protocol === null && conversation === null;
    this.#clearRows();
    if (all) this.filtering = null;
    const generation = await this.api.filter(query).catch(this.fail);
    if (!all || generation === undefined) return;
    // Late events and rows of the previous filter may have come in the meantime.
    this.#oldest = Math.max(this.#oldest, generation);
    if ((this.filtering?.generation ?? 0) > generation) return;
    this.filtering = null;
    this.#clearRows();
    await this.#relocate();
  }

  async narrow(scope: Partial<Store["scope"]>) {
    this.scope = { ...this.scope, ...scope };
    this.view = "packets";
    await this.applyFilter();
  }

  /** Shows what was said in a conversation. */
  async read(conversation: Conversation) {
    this.tab = "stream";
    this.#openFirst = true;
    await this.narrow({ conversation });
  }

  async clearFilter() {
    this.query = "";
    this.problemsOnly = false;
    this.way = null;
    await this.narrow({ protocol: null, conversation: null });
  }

  row(index: number): Row | undefined {
    return this.#pages[Math.floor(index / PAGE)]?.[index % PAGE];
  }

  /** Loads the pages covering a range of the view. */
  need(first: number, last: number) {
    for (let page = Math.floor(first / PAGE); page <= Math.floor(last / PAGE); page += 1) {
      const known = this.#pages[page]?.length ?? 0;
      const expected = Math.min(PAGE, this.total - page * PAGE);
      if (expected <= known || this.#requested.has(page)) continue;
      this.#requested.add(page);
      const version = this.version;
      this.api
        .rows(page * PAGE, PAGE, this.lang)
        .then((rows) => {
          if (version !== this.version) return;
          this.#pages[page] = rows;
          this.#order = [...this.#order.filter((known) => known !== page), page];
          for (const old of this.#order.splice(0, this.#order.length - MAX_PAGES)) delete this.#pages[old];
        })
        .catch(this.fail)
        .finally(() => {
          if (version === this.version) this.#requested.delete(page);
        });
    }
  }

  /** While a capture grows: where the last `count` rows start once they are all loaded.
   *  Null means that they are on their way, and that what is shown must stay. */
  tail(count: number): number | null {
    if (this.total === 0) return null;
    this.need(Math.max(0, this.total - count), this.total - 1);
    const page = Math.floor((this.total - 1) / PAGE);
    for (const candidate of [page, page - 1]) {
      const loaded = this.#pages[candidate]?.length ?? 0;
      if (loaded === 0) continue;
      const start = Math.max(0, candidate * PAGE + loaded - count);
      if (this.row(start)) return start;
    }
    return null;
  }

  async select(index: number) {
    if (this.total === 0) return;
    this.cursor = Math.max(0, Math.min(index, this.total - 1));
    const wanted = this.cursor;
    let row = this.row(wanted);
    if (!row) {
      [row] = await this.api.rows(wanted, 1, this.lang).catch((error: unknown) => (this.fail(error), []));
      if (wanted !== this.cursor) return;
    }
    if (row) await this.#load(row.number);
  }

  /** Goes to a packet by number; the filter is dropped if it hides that packet. */
  async goTo(number: number) {
    this.view = "packets";
    this.follow = false;
    try {
      const index = await this.api.locate(number);
      const [row] = await this.api.rows(index, 1, this.lang);
      if (row?.number !== number && this.filtering) {
        await this.clearFilter();
        await this.select(number - 1);
      } else {
        await this.select(index);
      }
    } catch (error) {
      this.fail(error);
    }
  }

  async goToTime(position: number) {
    try {
      const number = await this.api.packetAt(position);
      this.view = "packets";
      this.follow = false;
      await this.select(await this.api.locate(number));
    } catch (error) {
      this.fail(error);
    }
  }

  closeDetail() {
    this.#detailTicket += 1;
    this.detail = null;
    this.stream = null;
    this.highlight = null;
  }

  async openStream(id: number) {
    try {
      const session = this.#session;
      const data = await this.api.stream(id);
      if (session === this.#session && this.detail?.conversation === id) this.stream = { id, data };
    } catch (error) {
      this.fail(error);
    }
  }

  /** Asks for a key file, or forgets it, then reads the exchange again. */
  async setKeys(use: boolean) {
    try {
      if (use && (await this.api.chooseKeys()) === null) return;
      if (!use) await this.api.forgetKeys();
      const id = this.detail?.conversation;
      if (id !== undefined && id !== null) await this.openStream(id);
    } catch (error) {
      this.fail(error);
    }
  }

  async loadConversations() {
    try {
      const session = this.#session;
      const found = await this.api.conversations();
      if (session === this.#session) this.conversations = found;
    } catch (error) {
      this.fail(error);
    }
  }

  /** Without a connection, or if GitHub does not answer, the next start will ask again. */
  async #checkUpdate() {
    const version = await this.api.checkUpdate().catch(() => null);
    if (version) this.update = { version, phase: "offered", percent: 0 };
  }

  #mayDiscard(): Promise<boolean> {
    if (!this.status?.unsaved) return Promise.resolve(true);
    this.answer(false);
    this.question = { title: this.t("unsavedTitle"), body: this.t("unsavedAsk"), accept: this.t("discard") };
    return new Promise((resolve) => (this.#resolve = resolve));
  }

  /** Answers the question on screen. */
  answer(accepted: boolean) {
    this.question = null;
    this.#resolve?.(accepted);
    this.#resolve = null;
  }

  async #load(number: number) {
    const ticket = (this.#detailTicket += 1);
    try {
      const detail = await this.api.packet(number, this.lang);
      if (ticket !== this.#detailTicket) return;
      if (this.stream && this.stream.id !== detail.conversation) this.stream = null;
      this.detail = detail;
      this.highlight = null;
    } catch (error) {
      if (ticket === this.#detailTicket) this.fail(error);
    }
  }

  async #relocate() {
    if (!this.detail) {
      this.cursor = -1;
      return;
    }
    this.cursor = await this.api.locate(this.detail.number).catch(() => -1);
  }

  #clearRows() {
    this.version += 1;
    this.#pages = {};
    this.#order = [];
    this.#requested.clear();
  }

  #onStatus(status: Status) {
    if (status.session < this.#session) return;
    if (status.session !== this.#session) {
      this.#session = status.session;
      this.#clearRows();
      this.closeDetail();
      this.cursor = -1;
      this.query = "";
      this.problemsOnly = false;
      this.way = null;
      this.#oldest = 0;
      this.#openFirst = false;
      this.scope = { protocol: null, conversation: null };
      this.filtering = null;
      this.timeline = null;
      this.conversations = null;
      this.view = "packets";
      this.error = null;
      this.notice = null;
    }
    this.status = status;
    const settled = status.state === "ready" || status.state === "damaged";
    if (settled || Date.now() - this.#timelineAt > 1000) {
      this.#timelineAt = Date.now();
      const session = status.session;
      this.api
        .timeline(BUCKETS)
        .then((timeline) => {
          if (session === this.#session) this.timeline = timeline;
        })
        .catch(this.fail);
      if (this.view === "conversations") void this.loadConversations();
    }
  }

  #onFilter(status: FilterStatus) {
    if (status.session !== this.#session) return;
    if (status.generation < Math.max(this.#oldest, this.filtering?.generation ?? 0)) return;
    const fresh = status.generation !== this.filtering?.generation;
    this.filtering = status;
    if (fresh) this.#clearRows();
    if (this.#openFirst && status.matched > 0) {
      this.#openFirst = false;
      void this.select(0);
    } else if (status.done) {
      this.#openFirst = false;
      void this.#relocate();
    }
  }
}

function readRecent(): string[] {
  try {
    const stored: unknown = JSON.parse(localStorage.getItem("recent") ?? "[]");
    return Array.isArray(stored) ? stored.filter((path) => typeof path === "string") : [];
  } catch {
    return [];
  }
}
