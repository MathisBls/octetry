<script lang="ts">
  import { tick } from "svelte";
  import { errorOf } from "../../backend/api";
  import type { Store } from "../../state/store.svelte";
  import type { NetworkInterface } from "../../backend/types";

  let { store, close }: { store: Store; close: () => void } = $props();
  let dialog = $state<HTMLDialogElement>();
  let primary = $state<HTMLButtonElement>();
  let interfaces = $state<NetworkInterface[]>([]);
  let chosen = $state("");
  let filter = $state("");
  let problem = $state<string | null>(null);
  let busy = $state(false);
  /** Windows needs a driver that octetry may not ship. */
  let missing = $state(false);
  /** Linux shows its own password dialog when the user may not capture. */
  const linux = navigator.userAgent.includes("Linux");
  let starting = $state(false);

  async function refresh() {
    busy = true;
    problem = null;
    missing = false;
    try {
      interfaces = await store.api.interfaces();
      chosen = interfaces[0]?.name ?? "";
    } catch (error) {
      const { code, message } = errorOf(error);
      if (code === "npcap") missing = true;
      else problem = message;
    }
    busy = false;
    // Otherwise the dialog gives the focus to "Close", and Enter closes it.
    await tick();
    primary?.focus();
  }

  async function download() {
    try {
      await store.api.npcapPage();
    } catch (error) {
      problem = errorOf(error).message;
    }
  }

  async function start(event: SubmitEvent) {
    event.preventDefault();
    busy = starting = true;
    problem = null;
    try {
      await store.startCapture(chosen, filter);
      dialog?.close();
    } catch (error) {
      const { code, message } = errorOf(error);
      // Closing the password dialog is a choice, not a problem.
      if (code !== "cancelled") problem = message;
    }
    busy = starting = false;
  }

  $effect(() => {
    dialog?.showModal();
    void refresh();
  });
</script>

<dialog bind:this={dialog} onclose={close}>
  <form onsubmit={start}>
    <h2>{store.t(missing ? "npcapTitle" : "chooseInterface")}</h2>
    {#if problem}<p class="problem selectable" role="alert">{store.t("errorCapture")}<small>{problem}</small></p>{/if}
    {#if missing}
      <p>{store.t("npcapWhy")}</p>
      <ol>
        <li>{store.t("npcapStep1")}</li>
        <li>{store.t("npcapStep2")}</li>
        <li>{store.t("npcapStep3")}</li>
      </ol>
    {/if}
    <div class="list">
      {#each interfaces as item (item.name)}
        <label>
          <input type="radio" name="interface" value={item.name} bind:group={chosen} />
          <span>
            <strong>{item.label}{#if item.internet}<em>Internet</em>{/if}</strong>
            <small class="mono">{item.addresses.join(", ")}{#if item.loopback} ({store.t("loopback")}){:else if !item.up} ({store.t("inactive")}){/if}</small>
          </span>
        </label>
      {/each}
    </div>
    {#if interfaces.length > 0}
      <input class="filter mono" bind:value={filter} placeholder={store.t("captureFilter")} aria-label={store.t("captureFilter")} spellcheck="false" />
      <p class="privacy">{store.t("privacy")}</p>
      {#if linux}<p class="privacy" role="status">{store.t(starting ? "passwordWait" : "passwordHint")}</p>{/if}
    {/if}
    <div class="actions">
      <button type="button" class="button quiet" onclick={() => dialog?.close()}>{store.t("close")}</button>
      <button type="button" class="button" onclick={refresh} disabled={busy}>{store.t("refresh")}</button>
      {#if missing}
        <button bind:this={primary} type="button" class="button primary" onclick={download}>{store.t("npcapGet")}</button>
      {:else}
        <button bind:this={primary} class="button primary" disabled={busy || !chosen}>{store.t("start")}</button>
      {/if}
    </div>
  </form>
</dialog>

<style>
  dialog { width: min(560px, 92vw); background: var(--surface); color: var(--text); border: 1px solid var(--line); border-radius: 16px; padding: 22px; }
  dialog:focus-visible { outline: none; }
  dialog::backdrop { background: rgb(0 0 0 / .5); }
  h2 { margin: 0 0 14px; font-size: 18px; }
  .list { max-height: 300px; overflow: auto; margin: 0 -8px; }
  label { display: flex; gap: 12px; padding: 9px 8px; border-radius: 9px; align-items: center; }
  label:hover { background: var(--hover); }
  label:has(:checked) { background: var(--selected); }
  input[type="radio"] { accent-color: var(--accent); }
  em { margin-left: 8px; padding: 1px 8px; border-radius: 99px; font-size: 12px; font-style: normal; background: var(--accent); color: var(--bg); }
  small { display: block; color: var(--soft); overflow-wrap: anywhere; }
  .filter { width: 100%; height: 36px; margin-top: 12px; padding: 0 12px; border-radius: 9px; border: 1px solid var(--line); background: var(--bg); font-size: 13px; }
  ol { margin: 0; padding-left: 20px; line-height: 1.9; }
  .privacy { color: var(--faint); font-size: 13px; }
  .problem { color: var(--error); white-space: pre-line; }
  .actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 18px; }
</style>
