# VulnWatch — 製品サイバーセキュリティ向けワンストッププラットフォーム

[English](README.md) | **[公式サイト](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/)** | [利用ガイド](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/guide) | [機能仕様書](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification) | [ご意見・Issues](https://github.com/yuichi1974/VulnWatch/issues)

製品サイバーセキュリティに従事する中で、ソースコードからSBOMを作るなら同時に静的解析や実行時の観測資料も扱い、そのまま脆弱性管理につなげたいと考えてきました。製品影響評価には、設計仕様書、ビルド資料、MDS2、ハードニング設定、通信構成、ソースコードなどの根拠も必要です。さらに評価結果をVEXとして提供するところまで、一つの仕組みで支援できるはずです。

VulnWatchはこの考え方を形にした、医療機器・IVD・組み込み機器を含む製品セキュリティ／PSIRT向けの個人開発Webアプリです。

## 実際の操作画面とデモ

**[▶ 公開デモを試す](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/)** · **[実画面7枚付きデモガイド（日英）](docs/demo.md#日本語の操作手順)**

機密資料やソースコードは不要です。内蔵の架空サンプルSBOMを利用し、製品・構成管理からCVE照合、製品影響評価、報告書、VEX案まで確認できます。

![公開サイトの実画面（2026年12月28日撮影・英語版）](docs/01-home.jpg)

| 製品・構成一覧 | CVE候補照合 |
| --- | --- |
| [![架空のサンプル製品一覧](docs/07-products.jpg)](docs/demo.md#3-explore-product-and-component-views) | [![脆弱性候補と版条件の画面](docs/03-matching.jpg)](docs/demo.md#4-match-vulnerabilities) |
| **製品影響・レポート** | **VEX案** |
| [![要確認の評価レポート案](docs/05-report.jpg)](docs/demo.md#6-review-the-report-draft) | [![CycloneDX VEX案](docs/06-vex.jpg)](docs/demo.md#7-review-the-vex-draft) |

2026年12月28日に公開英語UIで撮影した実画面です。架空の製品・資料を用いた操作記録であり、実製品への影響を確定したものではありません。実測値・操作範囲は[デモガイド](docs/demo.md)をご覧ください。

## 主な機能

- ソースコード・バイナリからのコンポーネント識別、SBOMの取り込み・作成、設計・ビルド資料との突合
- 脆弱性検索、製品／コンポーネント照合、CPEとPURLの独立評価
- 根拠に基づく製品影響・アタックパス分析、静的所見と既存の受動的な実行時観測資料の区別
- ライフサイクル管理、リスク評価、報告・VEX案の出力
- 通常の照合はブラウザ内で実施。公開版は任意のアップロードプログラムを実行せず、外部照会は利用者の許可に基づく

公開版の分析は生成AIに依存しない決定論的な再現性を目指しています。最終判断・VEX承認は担当者が行います。

## 公開データの規模

2026年12月28日（JST）の公式サイトの取得成功表示を確認した値です。

| 指標 | 件数 |
|---|---:|
| C/C++公開ソース指紋 | 2,315,677 |
| 歴代参照バージョン | 20,655 |
| 参照リポジトリ | 634 |
| パッケージ名称 | 8,320,254 |
| パッケージバージョン | 20,957,397 |
| 配布物指紋 | 2,588,237 |
| CVE収録件数 | 433,716 |

母集団の異なる指標は合算しません。全版・全バイナリの識別が可能という意味ではありません。観測日はDB更新確定日と区別します。

## 技術と検証

- [技術仕様（概要）](docs/technical-specification.md)
- [性能・試験結果・制約](docs/validation.md)
- [ロードマップ](docs/roadmap.md)
- [公開データ収録状況](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/coverage)
- [日本語の詳細仕様・過去の検証記録](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification?archive=ja#chapter-18)

公開済み試験には、同一npmロックファイルの版付きPURL 878件一致、OSV由来の陽性924対中913対の候補取得、合成12,000レコード比較で6回平均約402ms（通信・描画除外）などがあります。限定試験や過去版の結果であり、商用製品との同等性や製品影響評価の全般的な精度を示すものではありません。

## 試してみる

[公式サイト](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/)のサンプルSBOMから操作できます。独自の評価には機密情報を含まない入力をご使用ください。詳細な仕様・検証範囲は公開ガイドをご確認ください。

このリポジトリは石川有一による個人開発プロジェクトの**紹介・公開資料・フィードバック専用**です。ソースコード、非公開開発資料、本番認証情報は公開していません。開発中のため、検証範囲と未検証部分を区別して公開します。

[Issues](https://github.com/yuichi1974/VulnWatch/issues)で機能提案・非機密の再現情報・文書修正を受け付けます。機密SBOM、ソース、資格情報、悪用可能な脆弱性詳細は投稿しないでください。[投稿ガイド](CONTRIBUTING.md)もご確認ください。

© 2026 Yuichi Ishikawa. All rights reserved. 第三者データ・ソフトウェアには各ライセンスが適用されます。
