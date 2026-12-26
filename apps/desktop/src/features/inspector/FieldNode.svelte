<script lang="ts">
  import FieldNode from "./FieldNode.svelte";
  import Icon from "../../components/Icon.svelte";
  import type { Store } from "../../state/store.svelte";
  import type { Field } from "../../backend/types";

  let { field, store, depth = 0 }: { field: Field; store: Store; depth?: number } = $props();
  let open = $state(false);
  const active = $derived(
    store.highlight !== null && field.end > field.start && store.highlight.start === field.start && store.highlight.end === field.end,
  );

  function choose() {
    if (field.end > field.start) store.highlight = { start: field.start, end: field.end };
    open = !open;
  }
</script>

<li>
  <button class={["field", { active }]} onclick={choose} aria-expanded={open} style:padding-left="{12 + depth * 14}px">
    <span class="label">{field.label}</span>
    <span class="value mono">{field.value}</span>
    <span class={["turn", { open }]}><Icon name="chevron" size={14} /></span>
  </button>
  {#if open}
    <div class="help" style:padding-left="{12 + depth * 14}px">
      {#if field.help}<p>{field.help}</p>{/if}
      <code class="selectable">{field.name}</code>
    </div>
    {#if field.children.length > 0}
      <ul>{#each field.children as child (child.id)}<FieldNode field={child} {store} depth={depth + 1} />{/each}</ul>
    {/if}
  {/if}
</li>

<style>
  .field { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 3fr) 16px; gap: 10px; align-items: baseline; width: 100%; padding: 6px 10px 6px 12px; text-align: left; border-radius: 7px; }
  .field:hover { background: var(--hover); }
  .field.active { background: var(--selected); }
  .label { color: var(--soft); }
  .value { font-size: 12.5px; overflow-wrap: anywhere; }
  .turn { color: var(--faint); align-self: center; display: flex; transition: transform .12s; }
  .turn.open { transform: rotate(90deg); }
  .help { padding: 2px 34px 8px 12px; color: var(--soft); }
  .help p { margin: 0 0 4px; }
  code { font: 12px var(--mono); color: var(--faint); }
  ul { list-style: none; margin: 0; padding: 0; }
</style>
