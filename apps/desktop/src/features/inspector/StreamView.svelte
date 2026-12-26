<script lang="ts">
  import { count } from "../../text/format";
  import type { Store } from "../../state/store.svelte";
  import type { Stream } from "../../backend/types";

  let { store, stream }: { store: Store; stream: Stream } = $props();
</script>

{#if stream.serverName}<p class="name selectable">TLS: <strong>{stream.serverName}</strong></p>{/if}
{#if stream.chunks.length === 0}
  <p class="empty">{store.t("emptyStream")}</p>
{/if}
{#each stream.chunks as chunk, i}
  {#if chunk.gap > 0}<p class="gap">{store.t("missing", chunk.gap)}</p>{/if}
  <div class={["chunk", { client: chunk.fromClient }]}>
    {#if stream.chunks[i - 1]?.fromClient !== chunk.fromClient}
      <h3>{store.t(chunk.fromClient ? "client" : "server")} <span class="mono">{chunk.fromClient ? stream.client : stream.server}</span></h3>
    {/if}
    {#if chunk.text !== null}<pre class="selectable">{chunk.text}</pre>{:else}<p class="opaque">{store.t("notText", chunk.size)}</p>{/if}
    <button onclick={() => void store.goTo(chunk.packet)}>{store.t("packet")} {count(chunk.packet, store.lang)}</button>
  </div>
{/each}
{#if stream.mixed}<p class="gap">{store.t("mixed")}</p>{/if}
{#if stream.truncated}<p class="gap">{store.t("streamCut")}</p>{/if}

<style>
  .chunk { --side: var(--orange); margin-bottom: 10px; }
  .chunk.client { --side: var(--accent); }
  h3 { margin: 14px 0 6px; font-size: 13px; color: var(--side); font-weight: 600; }
  h3 span { font-weight: 400; color: var(--soft); }
  pre { margin: 0; padding: 10px 12px; border-radius: 9px; background: color-mix(in srgb, var(--side) 9%, transparent); font: 12px/1.55 var(--mono); white-space: pre-wrap; overflow-wrap: anywhere; }
  .chunk button { color: var(--faint); font-size: 12px; margin-top: 3px; }
  .chunk button:hover { color: var(--text); text-decoration: underline; }
  .opaque { margin: 0; padding: 8px 12px; border-radius: 9px; color: var(--soft); background: color-mix(in srgb, var(--side) 6%, transparent); }
  .name { margin: 0 0 8px; }
  .gap { text-align: center; color: var(--warning); }
</style>
