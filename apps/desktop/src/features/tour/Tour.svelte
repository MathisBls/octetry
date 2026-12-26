<script lang="ts">
  import Icon from "../../components/Icon.svelte";
  import type { Store } from "../../state/store.svelte";
  import { steps } from "../../text/tour";

  let { store }: { store: Store } = $props();
  const at = $derived(store.tour ?? 0);
  const step = $derived(store.tour === null ? undefined : steps[at]);
  const last = $derived(at === steps.length - 1);

  function go(to: number) {
    store.tour = to < steps.length ? to : null;
    const next = steps[to];
    if (!next || next.packet === null) return;
    store.tab = next.tab;
    void store.goTo(next.packet);
  }
</script>

{#if step}
  <aside aria-live="polite">
    <button class="close" onclick={() => (store.tour = null)} aria-label={store.t("close")}><Icon name="close" size={16} /></button>
    <h2>{step.text[store.lang].title}</h2>
    <p>{step.text[store.lang].body}</p>
    <div>
      <span>{at + 1} / {steps.length}</span>
      {#if at > 0}<button class="button quiet" onclick={() => go(at - 1)}>{store.t("back")}</button>{/if}
      <button class="button primary" onclick={() => go(at + 1)}>{store.t(last ? "finish" : "next")}</button>
    </div>
  </aside>
{/if}

<style>
  aside { position: fixed; left: 24px; bottom: 24px; width: min(400px, 90vw); padding: 18px 20px 16px; border-radius: 14px; background: var(--surface); border: 1px solid var(--accent); box-shadow: 0 14px 40px rgb(0 0 0 / .28); z-index: 9; }
  h2 { margin: 0 24px 6px 0; font-size: 16px; font-weight: 650; }
  p { margin: 0 0 14px; color: var(--soft); }
  div { display: flex; align-items: center; gap: 8px; }
  span { margin-right: auto; color: var(--faint); font-size: 13px; }
  .close { position: absolute; top: 16px; right: 16px; display: flex; color: var(--soft); }
</style>
