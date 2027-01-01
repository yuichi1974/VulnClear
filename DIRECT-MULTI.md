# VulnClear direct official engines — local connector (next version)

Requires a user-managed Linux computer with Python 3 and Docker. Initial setup only, inspect source and licenses before installation. No owner-funded cloud execution; no automatic image pull at analysis time. Initial preparation of all groups uses the pinned upstream dependencies in `setup_local.py`.

```sh
python3 setup_local.py --prepare
PYTHONPATH="$PWD" python3 candidate-multi/direct_bridge.py --images images.json
```

Open http://127.0.0.1:47653/ on the same computer and copy the temporary pairing code to the VulnClear product comparison screen. Connect, then select an original once. Results and evidence appear on the same screen. Supported inputs: ELF (up to 320 MiB), C source / flat `.csrc.zip`, C#, `.nupkg` / `project.assets.json`, recorded HAR, CycloneDX JSON (each non-ELF up to 8 MiB). Only the applicable engines prepared on this host are executed. Generic product archives are not executed. Keep the port local. Never share the pairing code or permit a remote host to access the Docker socket.

ASan, UBSan and llvm-cov execute code: off by default. Only for a program you already trust and explicitly authorize, restart the local connector with `--allow-dynamic` and opt in again on the screen. Unknown inputs must not be dynamically executed. Container isolation does not prove safety for arbitrary untrusted code. The existing v292 BLint-only connector still works for ELF. Not an automatic product-impact decision or whole-product equivalence claim.
