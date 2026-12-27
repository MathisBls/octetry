<script lang="ts">
  import { bytes, count, duration } from "../../text/format";
  import type { Store } from "../../state/store.svelte";
  import type { Conversation } from "../../backend/types";

  let { store }: { store: Store } = $props();
  type Column = "program" | "client" | "server" | "sentBytes" | "receivedBytes" | "start" | "duration";
  let column = $state<Column>("receivedBytes");
  let descending = $state(true);
  let shown = $state(200);
  const items = $derived(
    (store.conversations?.items ?? []).toSorted((a, b) => {
      const [x, y] = [a[column] ?? "", b[column] ?? ""];
      // Unknown programs come last in both directions.
      if ((x === "") !== (y === "")) return x === "" ? 1 : -1;
      const order = typeof x === "string" ? x.localeCompare(String(y), undefined, { numeric: true }) : x - Number(y);
      return descending ? -order : order;
    }),
  );
  const heaviest = $derived(Math.max(1, ...items.map((item) => item.sentBytes + item.receivedBytes)));
  // The system only tells it while the connection exists.
  const live = $derived(store.status?.dropped != null);
  const columns = $derived<{ key: Column; label: "program" | "client" | "server" | "sent" | "received" | "duration" }[]>([
    ...(live ? [{ key: "program", label: "program" } as const] : []),
    { key: "client", label: "client" }, { key: "server", label: "server" }, { key: "sentBytes", label: "sent" },
    { key: "receivedBytes", label: "received" }, { key: "duration", label: "duration" },
  ]);

  $effect(() => {
    void store.loadConversations();
  });
  function sort(key: Column) {
    descending = column === key ? !descending : key !== "program";
    column = key;
  }
  const show = (item: Conversation) => void store.read(item);
</script>

<div class="scroll">
  {#if store.conversations && items.length === 0}
    <div class="empty">{store.t("noConversations")}</div>
  {:else}
    <table>
      <thead>
        <tr>
          <th>{store.t("protocol")}</th>
          {#each columns as { key, label }}
            <th aria-sort={column === key ? (descending ? "descending" : "ascending") : undefined} class={{ number: key !== "program" && key !== "client" && key !== "server" }}>
              <button onclick={() => sort(key)} class={{ on: column === key }}>{store.t(label)}</button>
            </th>
          {/each}
          <th>{store.t("state")}</th>
        </tr>
      </thead>
      <tbody>
        {#each items.slice(0, shown) as item (item.id)}
          <tr onclick={() => show(item)}>
            <td><b class="pill" style:--hue="var(--{item.transport === 'TCP' ? 'blue' : 'violet'})">{item.service ?? item.transport}</b></td>
            {#if live}
              <td>{#if item.program}{item.program}{:else}<small data-tip={store.t("unknownProgramWhy")}>{store.t("unknownProgram")}</small>{/if}</td>
            {/if}
            <td class="mono"><button onclick={() => show(item)}>{item.client}</button>{#if item.guessed}<small data-tip={store.t("guessedWhy")}>{store.t("guessed")}</small>{/if}</td>
            <td class="mono">{item.server}</td>
            <td class="number">{bytes(item.sentBytes, store.lang)} <span>{count(item.sentPackets, store.lang)}</span></td>
            <td class="number weight" style:--share="{((item.sentBytes + item.receivedBytes) / heaviest) * 100}%">{bytes(item.receivedBytes, store.lang)} <span>{count(item.receivedPackets, store.lang)}</span></td>
            <td class="number">{duration(item.duration, store.lang)}</td>
            <td>{item.state ? store.t(`state_${item.state}`) : ""}</td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if items.length > shown}
      <button class="button more" onclick={() => (shown += 500)}>+ {count(Math.min(500, items.length - shown), store.lang)}</button>
    {/if}
  {/if}
</div>

<style>
  .scroll { height: 100%; overflow: auto; }
  table { width: 100%; border-collapse: collapse; }
  th { position: sticky; top: 0; background: var(--bg); text-align: left; font-weight: 400; font-size: 12px; color: var(--faint); height: 32px; box-shadow: 0 1px var(--line); }
  th button:hover, th button.on { color: var(--text); }
  th, td { padding: 0 14px; white-space: nowrap; }
  th:first-child, td:first-child { padding-left: 18px; }
  td { height: 38px; }
  td.mono { font-size: 12.5px; }
  tbody tr { cursor: pointer; }
  tbody tr:hover { background: var(--hover); }
  .number { text-align: right; }
  .number span { color: var(--faint); display: inline-block; min-width: 4ch; margin-left: 8px; }
  .weight { background: linear-gradient(var(--line), var(--line)) right 0 bottom 3px / var(--share) 2px no-repeat; }
  .mono small { margin-left: 10px; }
  small { color: var(--faint); font-family: var(--ui); }
  .more { margin: 12px 18px; }
</style>
