<script lang="ts">
  /** One tooltip for the whole window. An element opts in with `data-tip`; a button with only
   *  an `aria-label` shows it, unless `data-tip` is empty. */
  const DELAY = 450;
  let tip = $state<{ text: string; x: number; y: number; below: boolean } | null>(null);
  let timer = 0;
  let target: Element | null = null;

  function hide() {
    clearTimeout(timer);
    target = null;
    tip = null;
  }

  function show(event: PointerEvent | FocusEvent) {
    const found = event.target instanceof Element ? event.target.closest("[data-tip], button[aria-label]") : null;
    if (found === target) return;
    hide();
    const text = found?.getAttribute("data-tip") ?? found?.getAttribute("aria-label");
    if (!found || !text) return;
    target = found;
    timer = window.setTimeout(() => {
      // The list may have moved on in the meantime.
      if (!found.isConnected) return hide();
      const box = found.getBoundingClientRect();
      const below = box.bottom + 44 < innerHeight;
      tip = { text, x: Math.max(12, Math.min(box.left, innerWidth - 340)), y: below ? box.bottom + 6 : box.top - 6, below };
    }, DELAY);
  }
</script>

<svelte:document onpointerover={show} onpointerdown={hide} onwheel={hide} onkeydown={hide} onpointerleave={hide} />

{#if tip}
  <div role="tooltip" class={{ above: !tip.below }} style:left="{tip.x}px" style:top="{tip.y}px">{tip.text}</div>
{/if}

<style>
  div { position: fixed; max-width: 328px; padding: 5px 10px; border-radius: 8px; background: var(--raised); color: var(--text); border: 1px solid var(--line); box-shadow: 0 6px 20px rgb(0 0 0 / .25); font-size: 12.5px; overflow-wrap: anywhere; pointer-events: none; z-index: 30; }
  .above { transform: translateY(-100%); }
</style>
