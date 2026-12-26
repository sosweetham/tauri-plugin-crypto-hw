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

  <!-- both stay, so that switching keeps what is on them -->
  <div hidden={view !== "sign"}><Sign /></div>
  <div hidden={view !== "seal"}><Seal /></div>
</main>
