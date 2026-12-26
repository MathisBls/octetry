<script lang="ts">
  import type { Status } from "../../backend/types";
  import type { Store } from "../../state/store.svelte";
  import { bytes, count, duration } from "../../text/format";
  import Timeline from "../packets/Timeline.svelte";

  let { store, status }: { store: Store; status: Status } = $props();
</script>

<div class="overview">
  <div class="facts">
    <h1 data-tip={status.name}>{status.name}</h1>
    <p>
      {store.t("packetsOf", status.packets)}, {bytes(status.bytes, store.lang)}, {duration(status.duration, store.lang)}{#if status.dropped}, <b>{store.t("dropped", status.dropped)}</b>{/if}
    </p>
  </div>
  <div class="time">{#if store.timeline}<Timeline {store} data={store.timeline} />{/if}</div>
</div>

<style>
  .overview { display: grid; grid-template-columns: minmax(200px, 340px) 1fr; gap: 24px; align-items: end; padding: 14px 18px 10px; }
  .facts { min-width: 0; }
  .facts h1 { margin: 0; font-size: 17px; font-weight: 650; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .facts p { margin: 1px 0 0; color: var(--soft); font-size: 13px; }
  .facts b { color: var(--warning); font-weight: 550; }
  .time { height: 40px; min-width: 0; }
</style>
