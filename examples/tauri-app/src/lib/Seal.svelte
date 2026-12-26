<script>
import { open, remove, seal } from "@sosweetham/tauri-plugin-crypto-hw-api";

const HELD_BY = {
	hardware: "Held by a security chip",
	system: "Held by the system",
	software: "Held in a file",
};

let name = $state("diary");
let text = $state("The spare key is under the blue pot");
// An app would write this to its own storage. It is not secret.
let sealed = $state("");
// null until something was opened: an empty text can be sealed too.
let opened = $state(null);
let backing = $state("");
let problem = $state("");

async function run(task) {
	problem = "";
	opened = null;
	try {
		await task();
	} catch (error) {
		problem = `${error}`;
	}
}

const sealIt = () =>
	run(async () => {
		({ sealed, backing } = await seal(name, text));
	});

const openIt = () =>
	run(async () => {
		const answer = await open(name, sealed);
		opened = answer.plaintext;
		backing = answer.backing;
	});

const forget = () =>
	run(async () => {
		const removed = await remove(name);
		if (!removed) problem = "Nothing was kept under that name.";
		backing = "";
	});
</script>

<section>
  <h2>Secret</h2>
  <label>
    <span class="label">Name</span>
    <input autocapitalize="off" bind:value={name} />
  </label>
  <label>
    <span class="label">Text</span>
    <input
      autocapitalize="off"
      autocomplete="off"
      autocorrect="off"
      spellcheck="false"
      bind:value={text}
    />
  </label>
  <button onclick={sealIt}>Seal</button>
</section>

{#if sealed}
  <section>
    <header>
      <h2>Sealed</h2>
      {#if backing}
        <span class="pill" class:good={backing === "hardware"}>
          {HELD_BY[backing]}
        </span>
      {/if}
    </header>
    <p class="code">{sealed}</p>
    <div class="row">
      <button onclick={openIt}>Open</button>
      <button class="quiet" onclick={forget}>Delete the key</button>
    </div>
    {#if opened !== null}
      <p class="answer good">{opened}</p>
    {/if}
  </section>
{/if}

{#if problem}
  <p class="problem" role="alert">{problem}</p>
{/if}
