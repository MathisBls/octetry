<script lang="ts">
  import Icon from "../../components/Icon.svelte";
  import type { Store } from "../../state/store.svelte";
  import type { Suggestion } from "../../backend/types";

  let { store }: { store: Store } = $props();
  let input = $state<HTMLInputElement>();
  let suggestions = $state<Suggestion[]>([]);
  let active = $state(-1);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const invalid = $derived(store.filtering?.error ?? null);

  /** The word being typed, if it can be a field name. */
  const word = () => /[a-z][\w.]*$/i.exec(store.query.slice(0, input?.selectionStart ?? undefined))?.[0] ?? "";

  function oninput() {
    clearTimeout(timer);
    timer = setTimeout(() => void store.applyFilter(), 250);
    const prefix = word();
    active = -1;
    if (prefix.length < 2) {
      suggestions = [];
      return;
    }
    store.api
      .suggest(prefix)
      .then((found) => {
        if (word() === prefix) suggestions = found.filter((item) => item.name !== prefix).slice(0, 8);
      })
      .catch(() => (suggestions = []));
  }

  function accept(suggestion: Suggestion) {
    const at = input?.selectionStart ?? store.query.length;
    store.query = store.query.slice(0, at - word().length) + suggestion.name + store.query.slice(at);
    suggestions = [];
    input?.focus();
    void store.applyFilter();
  }

  function onkeydown(event: KeyboardEvent) {
    const chosen = suggestions[active];
    if (event.key === "ArrowDown" && suggestions.length > 0) active = (active + 1) % suggestions.length;
    else if (event.key === "ArrowUp" && suggestions.length > 0) active = (active + suggestions.length) % (suggestions.length + 1) - 1;
    else if (event.key === "Tab" && suggestions[0]) accept(chosen ?? suggestions[0]);
    else if (event.key === "Enter" && chosen) accept(chosen);
    else if (event.key === "Enter") {
      suggestions = [];
      clearTimeout(timer);
      void store.applyFilter();
    } else if (event.key === "Escape" && suggestions.length > 0) suggestions = [];
    else if (event.key === "Escape") void store.clearFilter();
    else return;
    event.preventDefault();
    event.stopPropagation();
  }

  export function focus() {
    input?.select();
  }
</script>

<div class={["bar", { invalid }]}>
  <Icon name="search" size={16} />
  {#if store.scope.protocol}
    <button class="tag" onclick={() => void store.narrow({ protocol: null })}>{store.scope.protocol}<Icon name="close" size={12} /></button>
  {/if}
  {#if store.scope.conversation}
    {const conversation = $derived(store.scope.conversation)}
    <button class="tag mono" data-tip="{conversation.client} ↔ {conversation.server}" onclick={() => void store.narrow({ conversation: null })}><span>{conversation.client} ↔ {conversation.server}</span><Icon name="close" size={12} /></button>
  {/if}
  <input
    bind:this={input} bind:value={store.query} {oninput} {onkeydown} onblur={() => (suggestions = [])}
    placeholder={store.t("filter")} aria-label={store.t("filter")} aria-invalid={invalid !== null}
    role="combobox" aria-expanded={suggestions.length > 0} aria-controls="suggestions" aria-autocomplete="list"
    aria-activedescendant={active >= 0 ? `suggestion-${active}` : undefined} spellcheck="false" autocomplete="off"
  />
  {#if store.query || store.scope.protocol || store.scope.conversation}
    <button onclick={() => void store.clearFilter()} aria-label={store.t("clear")}><Icon name="close" size={15} /></button>
  {/if}
  {#if suggestions.length > 0}
    <ul id="suggestions" role="listbox">
      {#each suggestions as item, i (item.name)}
        <!-- Keyboard handling is on the input; pressing must not take its focus. -->
        <li id="suggestion-{i}" role="option" aria-selected={i === active} onpointerdown={(e) => { e.preventDefault(); accept(item); }}>
          <span class="mono">{item.name}</span><small>{item.label}</small>
        </li>
      {/each}
    </ul>
  {:else if invalid}
    <p role="alert"><strong>{store.t("errorFilter")}</strong><span class="mono">{invalid}</span></p>
  {/if}
</div>

<style>
  .bar { position: relative; display: flex; align-items: center; gap: 9px; flex: 1; min-width: 140px; max-width: 640px; height: 34px; padding: 0 10px 0 12px; border-radius: 9px; background: var(--raised); color: var(--faint); border: 1px solid transparent; }
  .bar:focus-within { border-color: var(--accent); }
  .bar.invalid { border-color: var(--error); }
  input { flex: 1; min-width: 0; background: none; border: 0; outline: 0; color: var(--text); text-overflow: ellipsis; }
  input::placeholder { color: var(--faint); }
  button { display: flex; }
  button:hover { color: var(--text); }
  .tag { align-items: center; gap: 6px; flex: 0 1 auto; min-width: 0; padding: 2px 8px; border-radius: 6px; background: var(--selected); color: var(--text); font-size: 12px; }
  .tag span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  ul, p { position: absolute; z-index: 5; left: 0; right: 0; top: 40px; margin: 0; padding: 6px; border-radius: 11px; background: var(--raised); border: 1px solid var(--line); box-shadow: 0 10px 30px rgb(0 0 0 / .28); }
  p { padding: 10px 12px; color: var(--error); }
  p span { display: block; margin-top: 4px; color: var(--soft); font-size: 12.5px; white-space: pre-wrap; }
  li { list-style: none; display: flex; justify-content: space-between; gap: 16px; padding: 6px 9px; border-radius: 7px; color: var(--text); font-size: 13px; }
  li:hover, li[aria-selected="true"] { background: var(--selected); }
  small { color: var(--soft); }
</style>
