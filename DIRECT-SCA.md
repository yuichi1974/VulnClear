# VulnClear — verified local Syft and Trivy update / ローカルSCA更新手順
This setup is qualified on Linux x86-64 Docker using Syft 1.58.0 and Trivy 0.77.0. No hosted analysis or owner-funded AI is used. The public site must also support the updated connection before selecting an archive. Updating the site alone does not update a user's Docker host.

Linux x86-64 DockerでSyft 1.58.0、Trivy 0.77.0を実機確認済みです。サイト更新だけでは端末側は更新されません。画面で新版接続が確認できるまで新規アーカイブ解析を開始しないでください。他の解析系統と過去レポート閲覧は別です。

## Prepare / 準備
1. Stop your existing persistent local connector; preserve its old manifest and reports. / 旧常駐プロセスを停止し、旧マニフェストと過去レポートを保存。
2. Use the same checked-out revision and your own trusted Docker installation. If new, follow [DIRECT-MULTI.md](DIRECT-MULTI.md) first. Existing users reuse their valid other-engine manifest. / 新規導入は基本準備手順から開始。既存利用者は他系統の有効なマニフェストを再利用。
3. Install Cosign from its [official release](https://github.com/sigstore/cosign/releases/tag/v3.1.7), verifying its distribution through the official release information. Check that the qualified Linux amd64 binary SHA-256 is `51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe`; make it available on PATH. / 正規配布元からCosignを取得し、実行版とハッシュを確認。
4. Use a fresh output manifest name; the existing manifest is not overwritten. / 新しいマニフェスト名で準備。
```sh
PYTHONPATH="$PWD:$PWD/candidate-multi" python3 candidate-multi/sca_extension.py --images images.json --prepare-sca images-sca-update.json
PYTHONPATH="$PWD:$PWD/candidate-multi" python3 candidate-multi/sca_extension.py --images images-sca-update.json
```
The preparation verifies the pinned Trivy image signature and Syft signed release checksums, verifies the copied Syft binary matches the signed release, builds the local image and prepares the Trivy DB. A checksum match is distinct from signature verification. Preparation fails closed on failed verification. Analysis runs without network, using the prepared DB snapshot. / 公式署名と取得物、実行版を確認しDBを準備。不一致時は停止。解析時はネットワークなし。

## Connect and verify / 再接続・確認
Open http://127.0.0.1:47653/ and use its code on https://vulnclear.com/products#official-engine-direct. Never share your pairing code. Confirm the updated versions are recognized before selecting a non-sensitive Docker-save archive. The connector rejects old or unqualified SCA inputs before accepting the body; the site's verified update is also required. / 接続コードを公式画面で使用し、新版の認識を確認。出所不明資料は更新検証前に使わないでください。

Only saved archives named *.docker.tar or *.docker.tar.gz (8 MiB original/compressed, 96 MiB expanded) are accepted for these engines. Do not load untrusted images into Docker. Java DB is not provisioned. Failure or incomplete coverage is not a safe result. Both reports and evidence should remain visible. / 処理失敗や未評価を影響なしと扱わないでください。

## Qualification and licenses / 確認範囲・権利
Actual upstream verification and Linux Docker loopback QA: https://github.com/yuichi1974/VulnClear/actions/runs/53249224916 . This is not itself verification of the production browser connection. No iPhone/iPad standalone execution.
- [Syft 1.58.0](https://github.com/anchore/syft/tree/v1.58.0), [Apache-2.0 license](https://github.com/anchore/syft/blob/v1.58.0/LICENSE)
- [Trivy 0.77.0](https://github.com/aquasecurity/trivy/tree/v0.77.0), [Apache-2.0 license](https://github.com/aquasecurity/trivy/blob/v0.77.0/LICENSE)
- [Trivy DB](https://github.com/aquasecurity/trivy-db): individual upstream terms apply. No container images or databases are redistributed by this guide.
