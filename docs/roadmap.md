# Roadmap / ロードマップ

This is a public, directional roadmap, not a release-date commitment. Current behavior and verified scope are described in the [live specification](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification?lang=en) and [validation notes](validation.md).

## Priorities

1. **Identify components and versions more accurately.** Expand verified historical source/release and artifact references, prioritize C/C++ for embedded and medical products, handle forks, modified and partial sources, static linking and stripped binaries. Improve CPE/PURL and version confidence without forcing ambiguous matches.
2. **Validate independently.** Use held-out official distributions, complete real-product SBOM ground truth and negative controls. Report per-language/version accuracy, false positives/negatives, uncertain results and performance separately.
3. **Deepen product evidence analysis.** Improve static findings, safe interpretation of existing passive runtime observations, design/build/configuration evidence and product impact traceability; preserve human review and VEX approval.
4. **Expand validated ecosystems.** Python, JavaScript/TypeScript, Rust, Go, Java, C# and package ecosystems such as Maven and NuGet, distinguishing reference metadata from actual verified fingerprints.
5. **Improve usability and transparency.** Maintain Japanese/English guide and specification, public data coverage and historical evaluation; consider permission-based user access if there is demonstrated demand.

## Quality conditions

Expand coverage without weakening upstream provenance, applicable license, integrity/checksum, signature, concurrency, capacity, independent evaluation or readback requirements. Do not count candidates or unverified records as public production additions.

## 日本語

C/C++を重視した名称・版識別、歴代参照データ、静的リンク・改変・部分利用に対する検証、独立正解による定量評価、安全な観測資料の取り込み、製品影響とVEXの根拠追跡、各言語／レジストリの収録拡充を優先します。日英資料を維持し、未検証結果は検証済み扱いしません。

[Public feedback](https://github.com/yuichi1974/VulnWatch/issues) is welcome.
