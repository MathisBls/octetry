<script lang="ts">
  import onDark from "../../../../../assets/logo-on-dark.svg";
  import onLight from "../../../../../assets/logo-on-light.svg";
  import Icon from "../../components/Icon.svelte";
  import type { Store } from "../../state/store.svelte";

  let { store, capture }: { store: Store; capture: () => void } = $props();
  const fileName = (path: string) => path.split(/[\\/]/).pop() ?? path;
</script>

<main>
  <div>
    <img src={store.theme === "dark" ? onDark : onLight} width="88" height="88" alt="octetry" />
    <h1>{store.t("tagline")}</h1>
    <div class="choices">
      <button class="button primary" onclick={capture}><Icon name="live" />{store.t("live")}</button>
      <button class="button" onclick={() => void store.open()}><Icon name="open" />{store.t("open")}</button>
    </div>
    <p>{store.t("dropHint")}</p>
    <p>{store.t("newHere")} <button class="sample" onclick={() => void store.openSample()}>{store.t("openSample")}</button></p>
    {#if store.recent.length > 0}
      <h2>{store.t("recent")}</h2>
      <ul>{#each store.recent as path (path)}<li><button onclick={() => void store.open(path)} data-tip={path}>{fileName(path)}</button></li>{/each}</ul>
    {/if}
  </div>
  <footer>
    <span>octetry {store.appVersion}</span>
    <label><input type="checkbox" checked={store.autoUpdate} onchange={(event) => store.setAutoUpdate(event.currentTarget.checked)} />{store.t("updateAuto")}</label>
  </footer>
</main>

<style>
  .sample { color: var(--accent); text-decoration: underline; text-underline-offset: 3px; }
  main { position: relative; flex: 1; min-height: 0; display: grid; place-content: center; justify-items: center; }
  img { display: block; margin: 0 0 26px -4px; }
  h1 { font-size: clamp(28px, 4vw, 44px); line-height: 1.1; letter-spacing: -.025em; font-weight: 650; max-width: 15ch; margin: 0 0 28px; text-wrap: balance; }
  .choices { display: flex; gap: 10px; }
  .choices .button { height: 42px; padding: 0 20px; border-radius: 11px; }
  p { color: var(--faint); }
  h2 { font-size: 13px; font-weight: 550; color: var(--soft); margin: 34px 0 6px; }
  ul { list-style: none; margin: 0; padding: 0; }
  footer { position: absolute; left: 20px; bottom: 16px; display: flex; gap: 16px; font-size: 12px; color: var(--faint); }
  label { display: flex; align-items: center; gap: 6px; cursor: pointer; }
  input { margin: 0; accent-color: var(--accent); }
  li button { padding: 4px 0; }
  li button:hover { color: var(--accent); }
</style>
