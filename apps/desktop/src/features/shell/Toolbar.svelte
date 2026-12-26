<script lang="ts">
  import Icon from "../../components/Icon.svelte";
  import type { Store } from "../../state/store.svelte";
  import { count } from "../../text/format";
  import FilterBar from "../packets/FilterBar.svelte";
  import LanguageMenu from "./LanguageMenu.svelte";

  let { store, capture }: { store: Store; capture: () => void } = $props();
  let filterBar = $state<ReturnType<typeof FilterBar>>();
  const status = $derived(store.status);

  export function focusFilter() {
    filterBar?.focus();
  }
</script>

<header>
  <button class={["button", { quiet: status !== null }]} onclick={() => void store.open()} data-tip="{store.t('open')} (Ctrl+O)" aria-label={store.t("open")}><Icon name="open" />{#if !status}{store.t("open")}{/if}</button>
  {#if status?.state === "live"}
    <button class="button stop" onclick={() => void store.stopCapture()}><Icon name="stop" />{store.t("stop")}</button>
  {:else}
    <button class="button quiet" onclick={() => capture()}><Icon name="live" />{store.t("live")}</button>
  {/if}
  {#if status}
    <FilterBar {store} bind:this={filterBar} />
    <button
      class={["button quiet problems", { on: store.problemsOnly }]} aria-pressed={store.problemsOnly} aria-label={store.t("problemsOnly")}
      disabled={status.problems === 0 && !store.problemsOnly}
      onclick={() => { store.problemsOnly = !store.problemsOnly; store.view = "packets"; void store.applyFilter(); }}
    ><Icon name="alert" />{count(status.problems, store.lang)}</button>
  {/if}
  <span class="spring"></span>
  {#if status}
    <button class="button quiet" onclick={() => void store.save()} disabled={status.state === "loading"} data-tip={store.t(store.filtering ? "saveFiltered" : "save")} aria-label={store.t("save")}><Icon name="save" /></button>
  {/if}
  <LanguageMenu {store} />
  <button class="button quiet" onclick={() => store.setTheme(store.theme === "dark" ? "light" : "dark")} data-tip={store.t("theme")} aria-label={store.t("theme")}><Icon name={store.theme === "dark" ? "sun" : "moon"} /></button>
</header>

<style>
  header { display: flex; align-items: center; gap: 6px; padding: 10px 12px; background: var(--surface); border-bottom: 1px solid var(--line); }
  .spring { flex: 1; }
  .stop { background: color-mix(in srgb, var(--error) 20%, transparent); color: var(--error); }
  .problems.on { background: color-mix(in srgb, var(--error) 18%, transparent); color: var(--error); }
</style>
