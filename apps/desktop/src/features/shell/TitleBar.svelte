<script lang="ts">
  import onDark from "../../../../../assets/logo-on-dark.svg";
  import onLight from "../../../../../assets/logo-on-light.svg";
  import type { Frame } from "../../backend/api";
  import type { Store } from "../../state/store.svelte";
  import { text } from "../../text/i18n";

  /** Without a store, octetry could not start: the window can still be moved and closed. */
  let { frame, store }: { frame: Frame; store: Store | undefined } = $props();
  let bar = $state<HTMLElement>();
  let maximized = $state(false);
  let active = $state(true);
  const t = (key: "minimize" | "maximize" | "restore" | "close") => (store ? store.t(key) : text("en", key));

  $effect(() => void frame.onMaximized((value) => (maximized = value)));

  /** An open dialog makes the rest of the page inert, but a window must still move and close:
   *  presses on the backdrop, above the bar, are passed to it. */
  function throughDialog(event: PointerEvent) {
    if (!bar || event.button !== 0 || !(event.target instanceof HTMLDialogElement)) return;
    if (event.clientY >= bar.getBoundingClientRect().bottom) return;
    const pressed = [...bar.querySelectorAll("button")].find((button) => {
      const box = button.getBoundingClientRect();
      return event.clientX >= box.left && event.clientX < box.right;
    });
    if (pressed) pressed.click();
    else void frame.drag();
  }
</script>

<svelte:window onfocus={() => (active = true)} onblur={() => (active = false)} onpointerdown={throughDialog} />

<div class={["bar", { idle: !active }]} bind:this={bar} data-tauri-drag-region>
  <img src={store?.theme === "light" ? onLight : onDark} width="18" height="18" alt="" data-tauri-drag-region />
  <span data-tauri-drag-region>octetry</span>
  <!-- Like the buttons of the system: the keyboard uses Alt+F4 and Win+arrows instead. -->
  <button tabindex="-1" data-tip="" aria-label={t("minimize")} onclick={() => void frame.minimize()}>
    <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><path d="M0 5.5h10" /></svg>
  </button>
  <button tabindex="-1" data-tip="" aria-label={t(maximized ? "restore" : "maximize")} onclick={() => void frame.toggleMaximize()}>
    <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><path d={maximized ? "M.5 2.5h7v7h-7zM2.5 2.5v-2h7v7h-2" : "M.5.5h9v9h-9z"} /></svg>
  </button>
  <button class="close" tabindex="-1" data-tip="" aria-label={t("close")} onclick={() => void frame.close()}>
    <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><path d="M.5.5l9 9M9.5.5l-9 9" /></svg>
  </button>
</div>

<style>
  .bar { flex: none; display: flex; align-items: center; height: 36px; padding-left: 14px; background: var(--surface); }
  span { flex: 1; align-self: stretch; display: flex; align-items: center; padding-left: 9px; font-size: 13px; font-weight: 600; letter-spacing: .01em; }
  .idle img, .idle span { opacity: .55; }
  button { display: grid; place-content: center; width: 46px; height: 100%; color: var(--soft); }
  button:hover { background: var(--raised); color: var(--text); }
  .close:hover { background: #c42b1c; color: #fff; }
  svg { fill: none; stroke: currentColor; }
</style>
