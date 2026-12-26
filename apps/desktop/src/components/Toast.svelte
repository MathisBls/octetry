<script lang="ts">
  import type { Store } from "../state/store.svelte";
  import Icon from "./Icon.svelte";

  let { store }: { store: Store } = $props();
</script>

{#if store.error || store.notice}
  <div class={["toast", { bad: store.error }]} role={store.error ? "alert" : "status"}>
    <span class="selectable">{store.error?.title ?? store.notice}{#if store.error}<small>{store.error.detail}</small>{/if}</span>
    <button onclick={() => { store.error = null; store.notice = null; }} aria-label={store.t("close")}><Icon name="close" size={16} /></button>
  </div>
{/if}

<style>
  .toast { position: fixed; bottom: 20px; left: 50%; transform: translateX(-50%); display: flex; gap: 14px; align-items: center; max-width: min(680px, 90vw); padding: 11px 16px; border-radius: 11px; background: var(--raised); border: 1px solid var(--line); box-shadow: 0 10px 30px rgb(0 0 0 / .3); z-index: 10; }
  .toast.bad { border-color: var(--error); }
  small { display: block; color: var(--soft); }
  .toast button { display: flex; color: var(--soft); }
</style>
