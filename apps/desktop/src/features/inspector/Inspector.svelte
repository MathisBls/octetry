<script lang="ts">
  import Bytes from "./Bytes.svelte";
  import FieldNode from "./FieldNode.svelte";
  import { count, dateTime, hue } from "../../text/format";
  import Icon from "../../components/Icon.svelte";
  import type { Store } from "../../state/store.svelte";
  import StreamView from "./StreamView.svelte";
  import type { Detail } from "../../backend/types";

  let { store, detail }: { store: Store; detail: Detail } = $props();
  let shut = $state<Record<string, boolean>>({});
  const current = $derived(store.tab === "stream" && detail.conversation === null ? "overview" : store.tab);

  $effect(() => {
    const id = detail.conversation;
    if (current === "stream" && id !== null && store.stream?.id !== id) void store.openStream(id);
  });
</script>

<section aria-label="{store.t('packet')} {detail.number}">
  <header>
    <div class="title">
      <h2>{store.t("packet")} {count(detail.number, store.lang)}</h2>
      <b class="pill" style:--hue="var(--{hue(detail.protocol)})">{detail.protocol}</b>
      <button class="button quiet" onclick={() => store.closeDetail()} aria-label={store.t("close")}><Icon name="close" /></button>
    </div>
    <p class="summary selectable">{detail.summary}</p>
    <p class="meta">
      {dateTime(detail.epoch, store.lang)}, {store.t("onWire", detail.length)}{#if detail.captured < detail.length}, {store.t("captured", detail.captured)}{/if}
      {#if detail.program}<br />{store.t("program")}{store.lang === "fr" ? "\u00a0" : ""}: <b>{detail.program}</b>{/if}
    </p>
    <div class="tabs" role="tablist">
      <button role="tab" aria-selected={current === "overview"} onclick={() => (store.tab = "overview")}>{store.t("overview")}</button>
      <button role="tab" aria-selected={current === "bytes"} onclick={() => (store.tab = "bytes")}>{store.t("bytes")}</button>
      {#if detail.conversation !== null}
        <button role="tab" aria-selected={current === "stream"} onclick={() => (store.tab = "stream")}>{store.t("stream")}</button>
      {/if}
    </div>
  </header>

  <div class="body">
    {#if current === "stream"}
      {#if store.stream}<StreamView {store} stream={store.stream.data} />{/if}
    {:else if current === "bytes"}
      <Bytes {store} hex={detail.hex} />
    {:else}
      {#each detail.problems as problem}
        <button class="problem {problem.severity}" onclick={() => (store.highlight = { start: problem.start, end: problem.end })}>
          <Icon name="alert" />
          <span><strong>{problem.protocol ? `${problem.protocol}${store.lang === "fr" ? "\u00a0" : ""}: ` : ""}{problem.text}</strong><span class="why">{problem.help}</span></span>
        </button>
      {/each}
      {#each detail.layers.toReversed() as layer (layer.start + layer.name)}
        <article>
          <button class="layer" onclick={() => (shut[layer.name] = !shut[layer.name])} aria-expanded={!shut[layer.name]}>
            <b class="pill" style:--hue="var(--{hue(layer.short)})">{layer.short}</b>
            <span>{layer.name}</span>
          </button>
          {#if !shut[layer.name]}
            {#if layer.help}<p class="about">{layer.help}</p>{/if}
            <ul>{#each layer.fields as field (field.id)}<FieldNode {field} {store} />{/each}</ul>
          {/if}
        </article>
      {/each}
    {/if}
  </div>
  {#if current === "overview"}
    <footer><Bytes {store} hex={detail.hex} /></footer>
  {/if}
</section>

<style>
  section { display: flex; flex-direction: column; height: 100%; background: var(--surface); border-left: 1px solid var(--line); min-width: 0; }
  header { padding: 14px 18px 0; border-bottom: 1px solid var(--line); }
  .title { display: flex; align-items: center; gap: 10px; }
  .title .button { margin-left: auto; margin-right: -8px; }
  h2 { font-size: 14px; font-weight: 600; margin: 0; color: var(--soft); }
  .summary { font-size: 18px; line-height: 1.4; margin: 6px 0; font-weight: 550; overflow-wrap: anywhere; text-wrap: pretty; }
  .meta { color: var(--faint); margin: 0 0 8px; font-size: 13px; }
  .meta b { color: var(--text); font-weight: 550; }
  .tabs { display: flex; gap: 18px; }
  .tabs button { padding: 8px 0; color: var(--soft); border-bottom: 2px solid transparent; font-weight: 550; }
  .tabs button:hover { color: var(--text); }
  .tabs button[aria-selected="true"] { color: var(--text); border-color: var(--accent); }
  .body { flex: 1; overflow: auto; padding: 14px 18px; min-height: 0; }
  .problem { display: flex; gap: 12px; width: 100%; text-align: left; padding: 12px; border-radius: 10px; margin-bottom: 12px; color: var(--tone); background: color-mix(in srgb, var(--tone) 12%, transparent); }
  .problem.error { --tone: var(--error); }
  .problem.warning { --tone: var(--warning); }
  .problem.note { --tone: var(--note); }
  .why { display: block; color: var(--text); margin-top: 3px; }
  article { margin-bottom: 16px; }
  .layer { display: flex; gap: 10px; align-items: center; width: 100%; text-align: left; font-weight: 600; padding: 4px 0; }
  .about { margin: 4px 0 6px; color: var(--soft); }
  ul { list-style: none; margin: 0 -12px; padding: 0; }
  footer { max-height: 32%; overflow: auto; padding: 12px 18px; border-top: 1px solid var(--line); flex: none; }
</style>
