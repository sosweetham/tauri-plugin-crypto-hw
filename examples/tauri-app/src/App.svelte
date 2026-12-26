<script>
import Seal from "./lib/Seal.svelte";
import Sign from "./lib/Sign.svelte";

let view = $state("sign");
</script>

<main>
  <h1>Pocket keys</h1>

  <nav>
    <button class:on={view === "sign"} onclick={() => (view = "sign")}>
      Sign
    </button>
    <button class:on={view === "seal"} onclick={() => (view = "seal")}>
      Keep a secret
    </button>
  </nav>

  {#if view === "sign"}
    <Sign />
  {:else}
    <Seal />
  {/if}
</main>
