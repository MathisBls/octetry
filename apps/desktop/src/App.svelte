<script lang="ts">
  import { onMount } from "svelte";
  import { connect, type Frame } from "./backend/api";
  import Confirm from "./components/Confirm.svelte";
  import Icon from "./components/Icon.svelte";
  import Toast from "./components/Toast.svelte";
  import UpdateCard from "./components/UpdateCard.svelte";
  import Tooltip from "./components/Tooltip.svelte";
  import CaptureDialog from "./features/capture/CaptureDialog.svelte";
  import Conversations from "./features/conversations/Conversations.svelte";
  import Inspector from "./features/inspector/Inspector.svelte";
  import PacketList from "./features/packets/PacketList.svelte";
  import Overview from "./features/shell/Overview.svelte";
  import Tabs from "./features/shell/Tabs.svelte";
  import TitleBar from "./features/shell/TitleBar.svelte";
  import Toolbar from "./features/shell/Toolbar.svelte";
  import Tour from "./features/tour/Tour.svelte";
  import Welcome from "./features/welcome/Welcome.svelte";
  import { Store } from "./state/store.svelte";

  let store = $state<Store>();
  let frame = $state.raw<Frame | null>(null);
  let broken = $state("");
  let over = $state(false);
  let choosing = $state(false);
  let toolbar = $state<ReturnType<typeof Toolbar>>();
  let width = $state(Number(localStorage.getItem("inspector")) || 510);
  const status = $derived(store?.status ?? null);

  onMount(async () => {
    try {
      const api = await connect();
      frame = await api.frame();
      const created = new Store(api);
      await created.start();
      await api.onDrop((event) => {
        over = event.over;
        if (event.path) void created.open(event.path);
      });
      store = created;
    } catch (error) {
      broken = String(error);
    }
  });

  $effect(() => {
    if (!store) return;
    document.documentElement.dataset.theme = store.theme;
    document.documentElement.lang = store.lang;
  });

  function onkeydown(event: KeyboardEvent) {
    const command = event.ctrlKey || event.metaKey;
    if (!store || choosing || store.question) return;
    if (command && event.key === "o") void store.open();
    else if (command && event.key === "f") toolbar?.focusFilter();
    else if (command && event.key === "s" && status) void store.save();
    else if (event.key === "Escape" && store.detail) store.closeDetail();
    else return;
    event.preventDefault();
  }

  function resize(event: PointerEvent) {
    const handle = event.currentTarget as HTMLElement;
    handle.setPointerCapture(event.pointerId);
    const move = (next: PointerEvent) => (width = Math.max(340, Math.min(innerWidth - 420, innerWidth - next.clientX)));
    handle.addEventListener("pointermove", move);
    handle.addEventListener(
      "pointerup",
      () => {
        handle.removeEventListener("pointermove", move);
        localStorage.setItem("inspector", String(width));
      },
      { once: true },
    );
  }
</script>

<svelte:window {onkeydown} />

<div class="app">
  {#if frame}<TitleBar {frame} {store} />{/if}
  {#if broken}
    <div class="empty">{broken}</div>
  {:else if store}
    <Toolbar {store} capture={() => (choosing = true)} bind:this={toolbar} />
    {#if status}
      <Overview {store} {status} />
      <Tabs {store} {status} />
      {#if status.state === "damaged"}
        <p class="banner" role="status"><Icon name="alert" /><span>{store.t("damaged")} <small class="selectable">{status.error}</small></span></p>
      {/if}
      <main style:--inspector="{width}px" class={{ split: store.detail && store.view === "packets" }}>
        {#if store.view === "conversations"}
          <Conversations {store} />
        {:else}
          <PacketList {store} />
          {#if store.detail}
            <div class="side">
              <div class="handle" onpointerdown={resize} aria-hidden="true"></div>
              <Inspector {store} detail={store.detail} />
            </div>
          {/if}
        {/if}
      </main>
    {:else}
      <Welcome {store} capture={() => (choosing = true)} />
    {/if}
    <Tour {store} />
    <Toast {store} />
    <UpdateCard {store} />
    <Tooltip />
    <Confirm {store} />
    {#if over}<div class="drop">{store.t("dropHere")}</div>{/if}
    {#if choosing}<CaptureDialog {store} close={() => (choosing = false)} />{/if}
  {/if}
</div>

<style>
  .app { height: 100%; display: flex; flex-direction: column; }
  .banner { display: flex; gap: 10px; align-items: center; margin: 0; padding: 9px 18px; color: var(--warning); background: color-mix(in srgb, var(--warning) 11%, transparent); }
  .banner small { color: var(--soft); }
  main { flex: 1; min-height: 0; display: grid; grid-template-columns: minmax(0, 1fr); }
  main.split { grid-template-columns: minmax(0, 1fr) min(var(--inspector), 62vw); }
  main > :global(*) { min-height: 0; }
  .side { position: relative; min-width: 0; }
  .handle { position: absolute; left: -4px; top: 0; bottom: 0; width: 8px; cursor: col-resize; z-index: 2; }
  .handle:hover { background: color-mix(in srgb, var(--accent) 35%, transparent); }
  .drop { position: fixed; inset: 12px; display: grid; place-content: center; border: 2px dashed var(--accent); border-radius: 18px; background: color-mix(in srgb, var(--bg) 88%, transparent); font-size: 24px; font-weight: 600; z-index: 20; pointer-events: none; }
</style>
