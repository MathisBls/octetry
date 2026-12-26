<script lang="ts">
  import type { Store } from "../state/store.svelte";

  let { store }: { store: Store } = $props();
  let dialog = $state<HTMLDialogElement>();

  $effect(() => dialog?.showModal());
</script>

{#if store.question}
  <dialog bind:this={dialog} oncancel={(event) => { event.preventDefault(); store.answer(false); }} aria-labelledby="question">
    <h2 id="question">{store.question.title}</h2>
    <p>{store.question.body}</p>
    <div>
      <button class="button" onclick={() => store.answer(false)}>{store.t("cancel")}</button>
      <button class="button danger" onclick={() => store.answer(true)}>{store.question.accept}</button>
    </div>
  </dialog>
{/if}

<style>
  dialog { width: min(440px, 92vw); background: var(--surface); color: var(--text); border: 1px solid var(--line); border-radius: 16px; padding: 22px; }
  dialog:focus-visible { outline: none; }
  dialog::backdrop { background: rgb(0 0 0 / .5); }
  h2 { margin: 0 0 8px; font-size: 18px; }
  p { margin: 0; color: var(--soft); }
  div { display: flex; justify-content: flex-end; gap: 8px; margin-top: 20px; }
  .danger { color: var(--error); background: color-mix(in srgb, var(--error) 16%, transparent); }
</style>
