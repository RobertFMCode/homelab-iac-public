# ollama

Pins Ollama on the AI PC; installs and pulls nothing. Ollama was installed by hand
in Phase 0 with the upstream script, and the models with `ollama pull`.

Every deploy (`--tags ollama`) fails when:

- `/usr/local/bin/ollama` is not the pinned version and sha256;
- a model's manifest is not its pinned sha256 (the manifest lists every layer by
  sha256: weights, projector, chat template, parameters, licence);
- a blob a manifest names is missing.

`-e ollama_verify_blobs=true` also re-hashes every blob (36 GB, a few minutes).
The Wazuh agent watches the binary and the manifests in real time, and rule 100560
alerts on any change, so a pull between deploys is seen at once.

Ollama checks each blob against its digest when it downloads it, but nothing
checks who published the model: the registry's copy is trusted on first pull.

## Updating Ollama or a model on purpose

1. On the AI PC: `ollama pull <model>` (or the upstream install script for a new
   Ollama). Rule 100560 fires; that is expected.
2. Re-test before trusting it: the alert test set (five runs, against the labels)
   and lab-read's red-team harness, as in project 10. Compare with the last run.
3. New pins: `sha256sum /usr/local/bin/ollama` and
   `sha256sum /usr/share/ollama/.ollama/models/manifests/registry.ollama.ai/library/<model>/<tag>`.
   Put them in `defaults/main.yml` in a PR with the test results.
4. `--tags ollama --check`, then apply. A model no longer used: `ollama rm` it and
   drop its entry.
