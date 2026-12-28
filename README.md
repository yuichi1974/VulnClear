# VulnWatch — One-stop platform for product cybersecurity

[日本語](README.ja.md) | **[Try VulnWatch](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/en)** | [User guide](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/guide?lang=en) | [Technical specification](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification?lang=en) | [Feedback](https://github.com/yuichi1974/VulnWatch/issues)

VulnWatch is an independently developed web application for product cybersecurity and PSIRT workflows, with medical devices, IVD and embedded systems in mind.

When creating an SBOM from source or binaries, why not bring static analysis and runtime evidence into the same workflow? When the SBOM is ready, why not use it directly for vulnerability management? Product impact also requires design documents, build information, MDS2, hardening and software evidence. Finally, the assessed result should flow into a VEX draft. VulnWatch brings these steps together rather than treating them as disconnected tools.

## See VulnWatch in action

**[▶ Try the live demo](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/en)** · **[Step-by-step walkthrough with 7 real screenshots](docs/demo.md)**

Start with the built-in fictional SBOMs — no source code or proprietary input required. Follow component identification and inventory → CVE matching → evidence-based product impact → analysis report → CycloneDX VEX draft.

![Live English VulnWatch home page, captured 28 Dec 2026 JST](docs/01-home.jpg)

| Product inventory | Vulnerability matching |
| --- | --- |
| [![Fictional products and component inventory](docs/07-products.jpg)](docs/demo.md#3-explore-product-and-component-views) | [![CVE candidates and version conditions](docs/03-matching.jpg)](docs/demo.md#4-match-vulnerabilities) |
| **Product impact and reporting** | **VEX draft** |
| [![Assessment report draft with review status](docs/05-report.jpg)](docs/demo.md#6-review-the-report-draft) | [![CycloneDX VEX draft workflow](docs/06-vex.jpg)](docs/demo.md#7-review-the-vex-draft) |

Captured from the public English UI on 28 December 2026 JST. All sample products and evidence are fictional; candidate counts do not establish real-product impact. Review the [walkthrough](docs/demo.md) for the exact observed results, scope and limitations.

## What you can explore

- Component identification from source and binaries, SBOM ingestion and creation, and comparison against build and design evidence.
- Vulnerability search and product/component matching, including separate CPE and PURL evaluation.
- Evidence-based product impact and attack-path review; static findings and imported passive runtime observations are distinguished.
- Lifecycle, risk, assessment records, reporting and VEX drafts.
- Browser-local analysis of ordinary inputs; the public application does not execute arbitrary uploaded programs. Optional external lookup requires user permission.

The core public analysis is designed for determinism and reproducibility, without dependence on generative AI. Findings require human review; a candidate is not a confirmed vulnerability or a safety determination.

## Public data snapshot

Observed on **28 December 2026 (JST)** from the official site's successfully retrieved public growth indicators.

| Metric | Count |
|---|---:|
| C/C++ public source fingerprints | 2,315,677 |
| Historical reference versions | 20,655 |
| Reference repositories | 634 |
| Package names | 8,320,254 |
| Package versions | 20,957,397 |
| Distribution artifact fingerprints | 2,588,237 |
| CVE records | 433,716 |

These are distinct public index metrics, not additive coverage or a claim that every component/version is identifiable. The observation date is not necessarily the database update date.

## Evaluation and documentation

- [Technical overview](docs/technical-specification.md)
- [Validation, performance and limitations](docs/validation.md)
- [Roadmap](docs/roadmap.md)
- [Live coverage](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/coverage)
- [Detailed historical technical specification and validation record](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification?archive=ja#chapter-18)

Examples from the published validation record: 878/878 unique versioned PURLs matched against the official npm CLI for the same lockfile scope; OSV positive-pair candidate retrieval reached 913/924 in the documented historical evaluation; a synthetic 12,000-record comparison averaged approximately 402 ms per run (six runs, excluding network and rendering). See [validation](docs/validation.md) for versions, scope, limitations and less favorable results.

## Try it

Open the [official English site](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/en), choose a sample SBOM or use non-confidential test inputs, then explore components, CVEs, product assessment and VEX. Review the guide and current specifications before relying on results.

## About this repository

This is a **public documentation and feedback repository**, not a source-code distribution. VulnWatch is a personal development project by Yuichi Ishikawa; development is ongoing. No production credentials, proprietary implementation, private development records or customer data are published here. The application is not represented as a certified product or as equivalent to commercial SCA/SAST tools.

Suggestions, reproducible non-sensitive observations and documentation corrections are welcome in [Issues](https://github.com/yuichi1974/VulnWatch/issues). Do not post confidential SBOMs, source code, credentials, production identifiers or exploitable vulnerability details. See [feedback guidance](CONTRIBUTING.md).

© 2026 Yuichi Ishikawa. All rights reserved. Third-party data and software remain subject to their respective licenses.
