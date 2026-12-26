<script lang="ts">
  import { hexLines, printable } from "../../text/format";
  import type { Store } from "../../state/store.svelte";

  let { store, hex }: { store: Store; hex: string } = $props();
  const PREVIEW = 1024;
  let all = $state(false);
  const lines = $derived(hexLines(hex, all ? Infinity : PREVIEW));
  const range = $derived(store.highlight);
  const lit = (at: number) => range !== null && at >= range.start && at < range.end;
  let box = $state<HTMLElement>();

  $effect(() => {
    if (range) box?.querySelector(".lit")?.scrollIntoView({ block: "nearest" });
  });
</script>

<div class="bytes mono selectable" bind:this={box}>
  {#each lines as line (line.offset)}
    <div class="row">
      <span class="offset">{line.offset.toString(16).padStart(4, "0")}</span>
      <span class="hex">{#each line.bytes as byte, i}<i class={{ lit: lit(line.offset + i), gap: i === 8 }}>{byte.toString(16).padStart(2, "0")}</i>{/each}</span>
      <span class="ascii">{#each line.bytes as byte, i}<i class={{ lit: lit(line.offset + i) }}>{printable(byte)}</i>{/each}</span>
    </div>
  {/each}
  {#if !all && hex.length / 2 > PREVIEW}
    <button class="button quiet" onclick={() => (all = true)}>{store.t("showAll")}</button>
  {/if}
</div>

<style>
  .bytes { font-size: 12px; line-height: 1.75; overflow-x: auto; }
  .row { display: flex; gap: 14px; white-space: nowrap; }
  .offset { color: var(--faint); user-select: none; }
  .hex { width: calc(32ch + 7em); flex: none; }
  i { font-style: normal; }
  .hex i { padding: 1px .2em; }
  .hex i.gap { margin-left: .6em; }
  .ascii { color: var(--soft); }
  .lit { background: var(--accent); color: var(--on-accent); }
</style>
