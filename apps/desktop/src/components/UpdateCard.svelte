<script lang="ts">
  import type { Store } from "../state/store.svelte";

  let { store }: { store: Store } = $props();
  const update = $derived(store.update);
</script>

{#if update}
  <section aria-labelledby="update">
    <h2 id="update">{store.t("updateTitle").replace("{version}", update.version)}</h2>
    {#if update.phase === "loading"}
      <p role="status">{store.t("updateLoading")}</p>
      <progress max="100" value={update.percent} aria-labelledby="update"></progress>
    {:else if update.phase === "installing"}
      <p role="status">{store.t("updateInstalling")}</p>
    {:else}
      <p>{store.t("updateBody")}</p>
      <div>
        <button class="button quiet" onclick={() => (store.update = null)}>{store.t("updateLater")}</button>
        <button class="button primary" onclick={() => void store.installUpdate()}>{store.t("updateInstall")}</button>
      </div>
    {/if}
  </section>
{/if}

<style>
  section { position: fixed; right: 20px; bottom: 20px; width: min(340px, 90vw); padding: 16px 18px; border-radius: 14px; background: var(--surface); border: 1px solid var(--line); box-shadow: 0 10px 30px rgb(0 0 0 / .3); z-index: 9; }
  h2 { margin: 0 0 4px; font-size: 15px; }
  p { margin: 0; color: var(--soft); }
  div { display: flex; justify-content: flex-end; gap: 8px; margin-top: 14px; }
  progress { display: block; appearance: none; width: 100%; height: 6px; margin-top: 14px; border: 0; border-radius: 3px; overflow: hidden; background: var(--raised); }
  progress::-webkit-progress-bar { background: var(--raised); }
  progress::-webkit-progress-value { background: var(--accent); }
</style>
