<script lang="ts">
  import Icon from "../../components/Icon.svelte";
  import type { Store } from "../../state/store.svelte";
  import { languages } from "../../text/i18n";

  let { store }: { store: Store } = $props();
  let open = $state(false);
  let active = $state(0);
  let root = $state<HTMLElement>();
  const current = $derived(languages.find(({ code }) => code === store.lang)?.name);

  function toggle() {
    open = !open;
    active = languages.findIndex(({ code }) => code === store.lang);
  }

  function choose(index: number) {
    const language = languages[index];
    if (language) store.setLang(language.code);
    open = false;
  }

  function onkeydown(event: KeyboardEvent) {
    if (!open) return;
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (step) active = (active + step + languages.length) % languages.length;
    else if (event.key === "Enter" || event.key === " ") choose(active);
    else if (event.key === "Escape") open = false;
    else return;
    event.preventDefault();
    event.stopPropagation();
  }
</script>

<svelte:document onpointerdown={(event) => { if (event.target instanceof Node && !root?.contains(event.target)) open = false; }} />

<div class="menu" bind:this={root}>
  <button
    class="button quiet" onclick={toggle} {onkeydown} onblur={() => (open = false)} role="combobox" aria-haspopup="listbox"
    aria-expanded={open} aria-controls="languages" aria-label={store.t("language")} data-tip={open ? "" : store.t("language")}
    aria-activedescendant={open ? `language-${active}` : undefined}
  >{current}<span class={{ open }}><Icon name="chevron" size={14} /></span></button>
  {#if open}
    <ul id="languages" role="listbox" aria-label={store.t("language")}>
      {#each languages as { code, name }, i (code)}
        <!-- Keyboard handling is on the button, which keeps the focus. -->
        <li
          id="language-{i}" lang={code} role="option" aria-selected={code === store.lang} class={{ active: i === active }}
          onpointerdown={(event) => { event.preventDefault(); choose(i); }} onpointerenter={() => (active = i)}
        >{name}{#if code === store.lang}<Icon name="check" size={16} />{/if}</li>
      {/each}
    </ul>
  {/if}
</div>

<style>
  .menu { position: relative; }
  .menu span { display: flex; transform: rotate(90deg); color: var(--soft); }
  .menu span.open { transform: rotate(-90deg); }
  ul { position: absolute; top: calc(100% + 6px); right: 0; min-width: 170px; margin: 0; padding: 6px; border-radius: 12px; background: var(--raised); border: 1px solid var(--line); box-shadow: 0 10px 30px rgb(0 0 0 / .28); z-index: 12; }
  li { display: flex; justify-content: space-between; align-items: center; list-style: none; padding: 7px 10px; border-radius: 8px; }
  li.active { background: var(--hover); }
  li[aria-selected="true"] { color: var(--accent); }
</style>
