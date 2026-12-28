# Technical specification / 技術仕様

This overview summarizes the [public specification](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification) ([English](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification?lang=en)); the live specification is authoritative. No implementation source is included.

| Workflow stage | Scope |
|---|---|
| Intake | SBOM and product evidence, source archives, binaries, build information; sample CycloneDX/SPDX JSON, Excel and CSV workflows |
| Identification | Names, versions, exact fingerprints and optional partial/similarity matching; evidence, uncertainty and unsupported inputs distinguished |
| Vulnerability matching | Public CVE information, CPE/PURL separate evaluation, version ranges, evidence and conflicting identity retained for review |
| Product impact | Mapping public vulnerability conditions to design, product configuration, interfaces, hardening, static evidence and runtime observations |
| Evidence and outputs | Product/component records, lifecycle, assessment rationale, reports, SBOM and VEX drafts; reviewer approval required |

## Analysis design

- Ordinary source, SBOM and product-document matching executes on the user's device. Public reference indexes are fetched from the site. Optional external lookups are permission-based.
- Static analysis and passive runtime evidence interpretation are distinct; the public web app does not execute arbitrary target programs. Absence of observation is not proof of safety.
- Exact, partial and fuzzy identification are different kinds of evidence. Ambiguous identities and versions must remain candidates or require review. Name, version, publisher and distribution lineage must not be conflated.
- Reference counts and verified coverage are deliberately separate. Validation distinguishes reference re-matching, development regression, synthetic data and independent datasets.
- Product impact and VEX status require context and reviewer approval; component/CVE matches alone do not establish exploitability or non-impact.

## Japanese summary / 日本語概要

構成・脆弱性・製品資料・静的解析・受動観測の根拠を統合し、製品影響評価から報告・VEX案を支援します。公開版は通常の資料照合を端末内で行い、生成AIに依存しない再現性を目指します。候補／確定／保留／未対応を区別し、実機影響と資料上の知見を混同しません。

[最新の日本語仕様](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification) | [公開ガイド](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/guide) | [Validation](validation.md)
