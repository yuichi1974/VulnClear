# VulnClear — container archive SCA extension (candidate)
This extension adds official Syft 1.38.2 and Trivy 0.68.2, using pinned upstream images and locally downloaded vulnerability database. Existing direct runner remains intact. Verified official execution on Alpine 3.20, 14 name/version matches per engine; this alone is not a public UI verification.
## Prepare once
Follow DIRECT-MULTI.md first on your own Linux Docker host. From the same checked-out directory:
```sh
PYTHONPATH="$PWD:$PWD/candidate-multi" python3 candidate-multi/sca_extension.py --images images.json --prepare-sca images-sca.json
PYTHONPATH="$PWD:$PWD/candidate-multi" python3 candidate-multi/sca_extension.py --images images-sca.json
```
Open http://127.0.0.1:47653/ and use the pairing code at https://vulnclear.com/products#official-engine-direct. Choose a Docker save archive named *.docker.tar or *.docker.tar.gz (8 MiB compressed/original, 96 MiB decompressed). Do not provide untrusted images to Docker daemon; only scan already saved archives. No image pull/DB download occurs in analysis; opt-in preparation fetches public tools and database. Previous 11 engines retain their existing input rules. No iOS-native execution. No owner API, hosted runner, or cloud submission in user analysis. Trivy database is the snapshot from preparation, not necessarily current; Java database is not provisioned, so Java scans requiring it may fail. Retain failure and do not infer absence.
## Upstream and licenses
- Syft 1.38.2 (Apache-2.0): https://github.com/anchore/syft/tree/v1.38.2 — https://github.com/anchore/syft/blob/v1.38.2/LICENSE
- Trivy 0.68.2 (Apache-2.0): https://github.com/aquasecurity/trivy/tree/v0.68.2 — https://github.com/aquasecurity/trivy/blob/v0.68.2/LICENSE
- Trivy vulnerability DB: https://github.com/aquasecurity/trivy-db ; individual sources' terms apply. The extension does not redistribute upstream images or database; the user retrieves them from upstream during preparation. Keep upstream license/NOTICE when redistributing derived images; no registry push is performed here.
Verified on standard x86-64 Linux runner only. Container isolation reduces but does not eliminate parser risk. Do not publish a remote connector, share a pairing code, or allow an external Docker socket.
