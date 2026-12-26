<script lang="ts">
  import { untrack } from "svelte";
  import { count, hue } from "../../text/format";
  import Icon from "../../components/Icon.svelte";
  import type { Store } from "../../state/store.svelte";

  let { store }: { store: Store } = $props();

  const ROW = 34;
  let height = $state(0);
  let top = $state(0);
  let wheel = 0;
  let list = $state<HTMLElement>();

  // The list scrolls by row number, not by pixels: a browser cannot represent
  // the height of millions of rows.
  const live = $derived(store.status?.state === "live");
  const following = $derived(live && store.follow);
  const visible = $derived(Math.max(1, Math.floor(height / ROW)));
  const maxTop = $derived(Math.max(0, store.total - visible));
  const first = $derived(Math.min(top, maxTop));
  const indexes = $derived(
    Array.from({ length: Math.min(following ? visible : visible + 1, Math.max(0, store.total - first)) }, (_, i) => first + i),
  );
  const thumb = $derived(Math.max(36, (visible / Math.max(store.total, 1)) * height));

  $effect(() => {
    if (indexes.length > 0) store.need(first, first + indexes.length - 1);
  });
  $effect(() => {
    if (!following) return;
    const start = store.tail(visible);
    if (start !== null) top = start;
  });
  // Keeps the selected packet on screen.
  $effect(() => {
    const cursor = store.cursor;
    if (cursor < 0) return;
    // Only a new selection moves the list: scrolling away from it must stay possible.
    untrack(() => {
      if (cursor < first) top = cursor;
      else if (cursor >= first + visible) top = cursor - visible + 1;
    });
  });

  /** The list shows microseconds; the whole value is in the tooltip. */
  const micros = (time: string) => time.slice(0, time.indexOf(".") + 7);

  function scrollTo(target: number) {
    top = Math.max(0, Math.min(Math.round(target), maxTop));
    store.follow = top >= maxTop;
  }

  function onwheel(event: WheelEvent) {
    event.preventDefault();
    wheel += event.deltaMode === 1 ? event.deltaY : event.deltaY / ROW;
    const rows = Math.trunc(wheel);
    wheel -= rows;
    // Already at the end, which moves by itself.
    if (rows > 0 && following) return;
    if (rows !== 0) scrollTo(first + rows);
  }

  function onkeydown(event: KeyboardEvent) {
    const start = Math.max(store.cursor, 0);
    const targets: Record<string, number> = {
      ArrowDown: store.cursor + 1, ArrowUp: start - 1, PageDown: start + visible, PageUp: start - visible,
      Home: 0, End: store.total - 1,
    };
    const target = targets[event.key];
    if (target === undefined || event.ctrlKey || event.metaKey) return;
    event.preventDefault();
    store.follow = false;
    void store.select(target);
  }

  function drag(event: PointerEvent) {
    const track = event.currentTarget as HTMLElement;
    const box = track.getBoundingClientRect();
    const range = Math.max(1, box.height - thumb);
    const at = (y: number) => scrollTo(((y - box.top - thumb / 2) / range) * maxTop);
    track.setPointerCapture(event.pointerId);
    at(event.clientY);
    const move = (next: PointerEvent) => at(next.clientY);
    track.addEventListener("pointermove", move);
    track.addEventListener("pointerup", () => track.removeEventListener("pointermove", move), { once: true });
  }

  export function focus() {
    list?.focus();
  }

  // A wheel listener declared in markup may be passive, which forbids preventDefault.
  $effect(() => {
    const element = list;
    element?.addEventListener("wheel", onwheel, { passive: false });
    return () => element?.removeEventListener("wheel", onwheel);
  });
</script>

<div class="table" style:--time="{String(Math.floor(store.status?.duration ?? 0)).length * 8 + 62}px" style:--number="{Math.max(28, String(store.status?.packets ?? 0).length * 8 + 4)}px">
  <div class="head line">
    <span class="number">{store.t("number")}</span><span class="time">{store.t("time")}</span><span>{store.t("protocol")}</span><span>{store.t("from")}</span><span></span>
    <span>{store.t("to")}</span><span>{store.t("what")}</span><span class="size">{store.t("size")}</span>
  </div>
  <div
    class="rows" bind:this={list} bind:clientHeight={height} {onkeydown} tabindex="0" role="listbox"
    aria-label={store.t("packets")} aria-activedescendant={store.cursor >= 0 ? `row-${store.cursor}` : undefined}
  >
    {#each indexes as index (index)}
      {const row = $derived(store.row(index))}
      <!-- Keyboard handling is on the list itself. -->
      <!-- svelte-ignore a11y_click_events_have_key_events -->
      <div
        id="row-{index}" class={[`line row ${row?.severity ?? ''}`, { selected: index === store.cursor }]} role="option" tabindex="-1" aria-selected={index === store.cursor}
        onclick={() => { store.follow = false; void store.select(index); list?.focus(); }}
      >
        {#if row}
          <span class="number mono">{row.number}</span>
          <span class="time mono" data-tip={row.time}>{micros(row.time)}</span>
          <span><b class="pill" style:--hue="var(--{hue(row.protocol)})">{row.protocol}</b></span>
          <span class="mono cut" data-tip={row.source}>{row.source}</span>
          <span class={["arrow", row.way]} data-tip={row.way ? store.t(row.way) : undefined}><Icon name="arrow" size={14} /></span>
          <span class="mono cut" data-tip={row.destination}>{row.destination}</span>
          <span class="cut" data-tip={row.info}>
            {row.headline}{#if row.problem}<em class={row.severity}>{row.problem}</em>{:else if row.info}<small>{row.info}</small>{/if}
          </span>
          <span class="size mono">{count(row.length, store.lang)}</span>
        {/if}
      </div>
    {/each}
    {#if store.total === 0}
      <div class="empty">
        {#if store.filtering?.done}{store.t("noMatch")}
        {:else if live}{store.t("waiting")}
        {:else if store.status?.state === "ready" && !store.filtering}{store.t("noPackets")}{/if}
      </div>
    {/if}
  </div>
  {#if maxTop > 0}
    <div class="track" onpointerdown={drag} aria-hidden="true">
      <div class="thumb" style:height="{thumb}px" style:transform="translateY({(first / maxTop) * (height - thumb)}px)"></div>
    </div>
  {/if}
</div>

<style>
  .table { position: relative; display: flex; flex-direction: column; height: 100%; min-width: 0; container-type: inline-size; }
  .line { display: grid; grid-template-columns: var(--number) var(--time) 74px minmax(136px, .8fr) 14px minmax(136px, .8fr) minmax(140px, 2.8fr) 52px; gap: 10px; align-items: center; padding: 0 22px 0 18px; }
  .head { height: 32px; color: var(--faint); font-size: 12px; border-bottom: 1px solid var(--line); flex: none; }
  .rows { flex: 1; min-height: 0; overflow: hidden; outline: none; }
  .row { height: 34px; border-left: 3px solid transparent; padding-left: 15px; cursor: default; }
  .row:hover { background: var(--hover); }
  .row.warning { border-left-color: var(--warning); }
  .row.error { border-left-color: var(--error); }
  .row.selected { background: var(--selected); }
  .rows:focus-visible .row.selected { box-shadow: inset 0 0 0 1px var(--accent); }
  .mono { font-size: 12.5px; }
  .number, .time, .size { text-align: right; color: var(--soft); }
  .number { color: var(--faint); }
  small { margin-left: 10px; font-size: 12.5px; color: var(--faint); }
  .head .number, .head .time, .head .size { color: inherit; }
  .arrow { display: flex; color: var(--faint); }
  .arrow.in { color: var(--accent); }
  .arrow.out { color: var(--orange); }
  .cut { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  em { font-style: normal; margin-left: 10px; color: var(--note); }
  em.warning { color: var(--warning); }
  em.error { color: var(--error); }
  .track { position: absolute; right: 0; top: 32px; bottom: 0; width: 14px; }
  .thumb { width: 6px; margin: 0 4px; border-radius: 4px; background: var(--line); }
  .track:hover .thumb { background: var(--faint); }
  @container (max-width: 760px) {
    .line { grid-template-columns: var(--number) var(--time) 70px minmax(134px, 1fr) 12px minmax(134px, 1fr) minmax(90px, 1.6fr); gap: 8px; }
    .size { display: none; }
  }
</style>
