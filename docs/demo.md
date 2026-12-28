# Live product walkthrough

[日本語の操作手順](#日本語の操作手順) · **[Launch the live demo](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/en)** · [Technical specification](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification?lang=en) · [Validation](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification?archive=ja#chapter-18)

Try the complete SBOM-to-VEX workflow with the built-in fictional products. No proprietary files are needed. These are real screenshots captured from the publicly accessible English UI on **28 December 2026 JST** (v175 displayed on the home page), not mockups or generated artwork.

## 1. Start with the live public application

Open the [English home page](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/en). Select **Both products · Analyzer + Gateway v1.1 (12 components each)**, then press **Register sample**.

![Public VulnWatch home page and database growth indicators](01-home.jpg)

## 2. Register the sample SBOMs

The registry shows two fictional products, Demo Analyzer and Demo Gateway, each with 12 components. Choose Demo Analyzer for the following steps. Identical SBOMs are designed to be selected rather than duplicated. The sample includes version uncertainty and conflicting identifiers to illustrate review boundaries.

![Two registered fictional sample SBOMs](02-sbom.jpg)

## 3. Explore product and component views

Select **Products** to compare both configurations, their component inventory and CVE candidates. Select **SBOM / VEX** to continue.

![Sample product inventory and candidate counts](07-products.jpg)

## 4. Match vulnerabilities

Select **2 Match vulnerabilities**. The quick match uses available public indexes; the displayed candidate count varies as public data and matching results change. In the observed demo, Demo Analyzer displayed **75 CVEs, 77 component–CVE candidates**. Candidate status, version evidence and exclusion evidence are separated. A candidate is not a confirmed vulnerability in a real product.

![Observed vulnerability matching screen with candidate and range states](03-matching.jpg)

## 5. Assess product impact with evidence

Select **3 Assess product impact**. Use only the supplied fictional examples; do not upload confidential product information. **Add fictional example** loads illustrative relationships to review. Evidence and reviewer confirmation are required before accepting conclusions. The public application does not execute arbitrary uploaded code.

![Product evidence and impact assessment screen](04-impact.jpg)

## 6. Review the report draft

Select **4 Analysis report**. After loading the fictional example, the observed draft displayed 113 assessment records, with 113 under investigation and 0/3 relationships reviewed. This is intentionally not a final impact assessment. Excel and JSON report controls are visible.

![Preliminary product-impact report; review still required](05-report.jpg)

## 7. Review the VEX draft

Select **5 Create VEX**. In the observed demo, the interface displayed 113 assessment records and 76 VEX draft vulnerability records. The counts represent different units. CycloneDX 1.6 and 1.4 draft controls are available. Unverified applicability remains in triage. Final approval requires a responsible reviewer; no approval was performed in this demonstration.

![CycloneDX VEX draft and review controls](06-vex.jpg)

## What was actually demonstrated?

| Observable action | Observed result |
|---|---|
| Built-in sample registration | 2 fictional products, 12 components each |
| Product and component view | Both configurations visible |
| Candidate matching | Demo Analyzer: 75 CVEs / 77 component–CVE candidates (snapshot) |
| Fictional evidence example | 3 illustrative relationships; none reviewed |
| Report draft | 113 records under investigation |
| VEX draft UI | 76 draft vulnerability records; no final approval |

The numbers are a dated UI observation, not an independent accuracy benchmark or a guarantee of current counts. No file export, live product assessment, approval, or arbitrary target execution was performed. For published measured test results and limitations, see [validation.md](validation.md).

## 日本語の操作手順

[日本語サイト](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/)を開き、サンプルSBOMで「2製品一括」を選択し登録します。上の実画面は英語版の2026年12月28日（JST）の記録です。

1. サンプルのAnalyzer／Gateway（各12コンポーネント）を登録。
2. 製品一覧とコンポーネント一覧で構成を確認。
3. SBOM／VEXで脆弱性照合を開き、候補と版条件を確認。
4. 製品影響評価で架空の資料例を追加し、根拠と要確認事項を確認。
5. 分析レポート案を確認。
6. VEX案を確認。未検証項目は引き続き調査対象とし、最終承認は担当者が行います。

上記は公開サンプルを用いた実操作の記録です。実製品の脆弱性や安全性を確定したものではなく、ファイル出力・最終承認は実施していません。機密資料や非公開ソースを投稿しないでください。

[公開利用ガイド](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/guide) · [機能仕様](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification) · [検証結果](validation.md) · [Public feedback](https://github.com/yuichi1974/VulnWatch/issues)
