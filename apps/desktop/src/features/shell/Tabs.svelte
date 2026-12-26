<script lang="ts">
  import type { Status } from "../../backend/types";
  import type { Store } from "../../state/store.svelte";
  import { count } from "../../text/format";

  let { store, status }: { store: Store; status: Status } = $props();
  const reading = $derived(status.state === "loading" ? Math.round((status.readBytes / Math.max(status.fileBytes, 1)) * 100) : null);
</script>

<nav>
  <button class={{ on: store.view === "packets" }} onclick={() => (store.view = "packets")}>{store.t("packets")}</button>
  <button class={{ on: store.view === "conversations" }} onclick={() => (store.view = "conversations")}>{store.t("conversations")}</button>
  <span class="chips">
    {#if status.directed}
      {#each ["in", "out"] as const as way (way)}
        <button class={["chip", way, { on: store.way === way }]} aria-pressed={store.way === way} onclick={() => { store.way = store.way === way ? null : way; store.view = "packets"; void store.applyFilter(); }}>{store.t(way)}</button>
      {/each}
    {/if}
    {#each status.protocols.slice(0, 7) as item (item.name)}
      <button class="chip" data-tip={store.t("filterBy")} onclick={() => void store.narrow({ protocol: item.name })}>{item.name} <b>{count(item.count, store.lang)}</b></button>
    {/each}
  </span>
  <span class="spring"></span>
  {#if reading !== null}<span class="busy">{store.t("loading")} {reading} %</span>
  {:else if status.state === "live"}
    <span class="busy live">{store.t("capturing")}</span>
    {#if !store.follow}<button onclick={() => (store.follow = true)}>{store.t("follow")}</button>{/if}{/if}
  {#if store.filtering}
    <span class="busy">{store.t("matched", store.filtering.matched, status.packets)}{store.filtering.done ? "" : "…"}</span>
  {/if}
</nav>

<style>
  nav { display: flex; align-items: center; gap: 18px; padding: 0 18px; border-bottom: 1px solid var(--line); min-height: 38px; white-space: nowrap; }
  nav > button { height: 38px; color: var(--soft); font-weight: 550; border-bottom: 2px solid transparent; }
  nav > button:hover { color: var(--text); }
  nav > button.on { color: var(--text); border-color: var(--accent); }
  .chips { display: flex; gap: 4px; overflow: hidden; min-width: 0; }
  .chip { padding: 3px 9px; border-radius: 7px; color: var(--soft); font-size: 12.5px; }
  .chip.in { color: var(--accent); }
  .chip.out { color: var(--orange); }
  .chip.on { background: var(--raised); }
  .chip:hover { background: var(--raised); color: var(--text); }
  .chip b { font-weight: 500; color: var(--faint); }
  .busy { color: var(--soft); font-size: 13px; }
  .live { color: var(--error); }
  .spring { flex: 1; }
</style>
