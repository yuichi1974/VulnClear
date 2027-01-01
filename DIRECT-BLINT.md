# VulnClear direct BLint (local connector)

Use a user-managed Linux machine with Python 3 and Docker. iOS/iPadOS without a local Docker host does not support this feature. No cloud execution or owner-funded execution. Setup requires a local user who can access the Docker socket. Inspect the source and licenses before installing. From a checkout of this revision, prepare the official BLint image once:

```sh
docker build --tag vulnclear-direct-blint -f native/Dockerfile.blint native
python3 -c 'import json,subprocess,pathlib; p=pathlib.Path("direct-images.json"); p.open("x").write(json.dumps({"blint":subprocess.check_output(["docker","image","inspect","--format","{{.Id}}","vulnclear-direct-blint"],text=True).strip()}))'
python3 direct_bridge.py --images direct-images.json
```

Leave the connector running. On the same computer, open http://127.0.0.1:47653/ to copy the one-time-per-start pairing code. Open https://vulnclear.com/products (Compare product builds → Direct official-engine analysis). Enter the code and select Connect. Allow the browser's local-network permission only for this site if prompted. Select an ELF file once; the browser sends it only to the loopback connector and verifies the returned official BLint report against the original SHA-256, showing normalized evidence without saving/re-importing a report. No upload is sent to the public site or GitHub; the connector uses an existing immutable local image, network-none, resource limits, no default dynamic execution. If the connector is unavailable the screen reports not executed. Do not expose the port to other hosts or share the pairing code. Other engines remain separately usable through the existing local runner/report import, not this direct route. This is not whole-product coverage.
