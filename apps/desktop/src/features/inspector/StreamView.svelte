<script lang="ts">
  import Icon from "../../components/Icon.svelte";
  import { count } from "../../text/format";
  import type { Store } from "../../state/store.svelte";
  import type { Stream } from "../../backend/types";

  let { store, stream }: { store: Store; stream: Stream } = $props();
  const reasons = { noFile: "lockedWhy", noKeys: "lockNoKeys", noHandshake: "lockNoHandshake", unsupported: "lockUnsupported", wrongKeys: "lockWrongKeys" } as const;
</script>

{#if stream.serverName}<p class="name selectable">TLS: <strong>{stream.serverName}</strong></p>{/if}
{#if stream.lock === "open"}
  <p class="open"><Icon name="check" size={16} />{store.t("unlocked")}<button class="button quiet" onclick={() => void store.setKeys(false)}>{store.t("keysForget")}</button></p>
{:else if stream.lock}
  <div class="lock">
    <h3><Icon name="lock" />{store.t("lockedTitle")}</h3>
    <p>{store.t(reasons[stream.lock])}</p>
    {#if stream.lock === "noFile"}
      <ol>
        <li>{store.t("keysStep1")}</li>
        <li>{store.t("keysStep2")}</li>
        <li>{store.t("keysStep3")}</li>
      </ol>
      <p class="warn">{store.t("keysWarning")}</p>
    {/if}
    {#if stream.lock !== "unsupported" && stream.lock !== "noHandshake"}
      <button class="button primary" onclick={() => void store.setKeys(true)}>{store.t("keysChoose")}</button>
    {/if}
  </div>
{/if}
{#if stream.chunks.length === 0}
  <p class="empty">{store.t("emptyStream")}</p>
{/if}
{#each stream.chunks as chunk, i}
  {#if chunk.gap > 0}<p class="gap">{store.t("missing", chunk.gap)}</p>{/if}
  <div class={["chunk", { client: chunk.fromClient }]}>
    {#if stream.chunks[i - 1]?.fromClient !== chunk.fromClient}
      <h3>{store.t(chunk.fromClient ? "client" : "server")} <span class="mono">{chunk.fromClient ? stream.client : stream.server}</span></h3>
    {/if}
    {#if chunk.http}
      <p class="title mono selectable">{chunk.http.title}</p>
      {#if chunk.http.headers.length > 0}
        <details>
          <summary>{store.t("headers", chunk.http.headers.length)}</summary>
          <dl class="selectable">{#each chunk.http.headers as [name, value]}<div><dt>{name}</dt><dd>{value}</dd></div>{/each}</dl>
        </details>
      {/if}
    {/if}
    {#if chunk.http && chunk.size === 0}<!-- nothing more to show -->{:else if chunk.text !== null}<pre class="selectable">{chunk.text}</pre>{:else}<p class="opaque">{store.t("notText", chunk.size)}</p>{/if}
    <button onclick={() => void store.goTo(chunk.packet)}>{store.t("packet")} {count(chunk.packet, store.lang)}</button>
  </div>
{/each}
{#if stream.incomplete}<p class="gap">{store.t("streamIncomplete")}</p>{/if}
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
  .title { margin: 0 0 4px; font-size: 13px; font-weight: 600; overflow-wrap: anywhere; }
  details { margin: 0 0 6px; font-size: 12px; }
  summary { color: var(--soft); cursor: pointer; }
  dl { margin: 4px 0 0; }
  dl div { overflow-wrap: anywhere; }
  dt { display: inline; color: var(--soft); }
  dt::after { content: ": "; }
  dd { display: inline; margin: 0; }
  .lock { padding: 14px 16px; margin-bottom: 14px; border-radius: 12px; background: var(--raised); }
  .lock h3 { display: flex; align-items: center; gap: 8px; margin: 0 0 6px; font-size: 15px; color: var(--text); }
  .lock p { margin: 0 0 10px; line-height: 1.5; }
  .lock ol { margin: 0 0 10px; padding-left: 20px; line-height: 1.6; }
  .lock .warn { color: var(--warning); }
  .open { display: flex; align-items: center; gap: 6px; margin: 0 0 8px; color: var(--accent); }
  .open .button { margin-left: auto; height: 28px; font-size: 12px; }
  .name { margin: 0 0 8px; }
  .gap { text-align: center; color: var(--warning); }
</style>
