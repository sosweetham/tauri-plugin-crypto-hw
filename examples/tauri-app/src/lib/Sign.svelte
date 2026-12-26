<script>
import {
	exists,
	generate,
	getPublicKey,
	remove,
	signPayload,
	verifySignature,
} from "@sosweetham/tauri-plugin-crypto-hw-api";
import { onMount } from "svelte";

const KEY = "ham-phone";

let publicKey = $state("");
let message = $state("Ham books the 9:40 ferry, 2 seats");
let signature = $state("");
let valid = $state(null);
let problem = $state("");
// One call at a time, so an answer never arrives for a key or a message that has changed.
let busy = $state(false);

// Every call rejects with a sentence that says what went wrong.
async function run(task) {
	problem = "";
	busy = true;
	try {
		await task();
	} catch (error) {
		problem = `${error}`;
	}
	busy = false;
}

onMount(() =>
	run(async () => {
		if (await exists(KEY)) publicKey = await getPublicKey(KEY);
	}),
);

const makeKey = () =>
	run(async () => {
		await generate(KEY);
		publicKey = await getPublicKey(KEY);
	});

const deleteKey = () =>
	run(async () => {
		await remove(KEY);
		publicKey = "";
		signature = "";
		valid = null;
	});

const sign = () =>
	run(async () => {
		signature = await signPayload(KEY, message);
		valid = null;
	});

const verify = () =>
	run(async () => {
		valid = await verifySignature(KEY, message, signature);
	});
</script>

<section>
  <header>
    <h2>Signing key</h2>
    <span class="pill" class:good={publicKey}>
      {publicKey ? "Ready" : "No key yet"}
    </span>
  </header>
  {#if publicKey}
    <p class="label">Public key</p>
    <p class="code">{publicKey}</p>
    <button class="quiet" disabled={busy} onclick={deleteKey}>Delete the key</button>
  {:else}
    <p>The private half is made in the phone's security chip and stays there.</p>
    <button disabled={busy} onclick={makeKey}>Make a key</button>
  {/if}
</section>

{#if problem}
  <p class="problem" role="alert">{problem}</p>
{/if}

{#if publicKey}
  <section>
    <h2>Message</h2>
    <input aria-label="Message" disabled={busy} bind:value={message} oninput={() => (valid = null)} />
    <div class="row">
      <button disabled={busy} onclick={sign}>Sign</button>
      <button class="quiet" disabled={busy || !signature} onclick={verify}>Verify</button>
    </div>
    {#if signature}
      <p class="label">Signature</p>
      <p class="code">{signature}</p>
    {/if}
    {#if valid !== null}
      <p class="answer" class:good={valid} class:bad={!valid}>
        {valid ? "This key signed this message" : "The signature does not match"}
      </p>
    {/if}
  </section>
{/if}
