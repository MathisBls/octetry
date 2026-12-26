<script lang="ts">
  import type { Timeline } from "../../backend/types";
  import type { Store } from "../../state/store.svelte";
  import { count, duration } from "../../text/format";

  let { store, data }: { store: Store; data: Timeline } = $props();
  const HEIGHT = 40;
  let pointed = $state<number | null>(null);
  const bars = $derived(data.counts.length);
  const peak = $derived(Math.max(1, ...data.counts));
  const total = $derived(Math.max(store.status?.duration ?? 0, 1e-9));
  /** Bar of the selected packet. */
  const current = $derived(store.detail ? Math.max(0, Math.min(bars - 1, Math.floor((Number(store.detail.time) / total) * bars))) : null);
  // A square root keeps quiet moments visible next to bursts.
  const scale = (value: number) => (value === 0 ? 0 : Math.max(2, Math.sqrt(value / peak) * HEIGHT));

  function position(event: MouseEvent): number {
    const box = (event.currentTarget as HTMLElement).getBoundingClientRect();
    return Math.max(0, Math.min(0.999999, (event.clientX - box.left) / box.width));
  }

  function jump(event: MouseEvent) {
    void store.goToTime(position(event));
    // A mouse click must not leave a frame around the whole timeline.
    if (event.detail > 0) (event.currentTarget as HTMLElement).blur();
  }
</script>

<button
  onclick={jump} onpointermove={(event) => (pointed = Math.floor(position(event) * bars))} onpointerleave={() => (pointed = null)}
  aria-label={store.t("timeline")} data-tip=""
>
  <svg viewBox="0 0 {bars} {HEIGHT}" preserveAspectRatio="none" aria-hidden="true">
    {#if current !== null}<rect class="here" x={current} width="1" y="0" height={HEIGHT} />{/if}
    {#each data.counts as value, i}
      {const problems = $derived(data.problems[i] ?? 0)}
      <rect class={{ lit: i === pointed || i === current }} x={i + 0.12} width="0.76" y={HEIGHT - scale(value)} height={scale(value)} />
      {#if problems > 0}
        <rect class="bad" x={i + 0.12} width="0.76" y={HEIGHT - scale(problems)} height={scale(problems)} />
      {/if}
    {/each}
  </svg>
  {#if pointed !== null}
    <span style:left="{Math.max(6, Math.min(94, ((pointed + 0.5) / bars) * 100))}%">
      {duration((pointed / bars) * total, store.lang)}, {store.t("packetsOf", data.counts[pointed] ?? 0)}
    </span>
  {/if}
</button>

<style>
  button { position: relative; display: block; width: 100%; height: 40px; }
  svg { width: 100%; height: 100%; display: block; }
  rect { fill: var(--accent); opacity: .55; }
  rect.lit { opacity: 1; }
  rect.here { fill: var(--text); opacity: .14; }
  rect.bad { fill: var(--error); opacity: 1; }
  span { position: absolute; top: 100%; margin-top: 4px; transform: translateX(-50%); padding: 2px 8px; border-radius: 6px; background: var(--raised); font-size: 12px; white-space: nowrap; pointer-events: none; z-index: 3; }
</style>
