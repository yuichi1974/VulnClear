# Public validation and performance / 公開検証・性能

Source: the official [current public specification](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification#chapter-18), [historical validation record](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification?archive=ja#chapter-18), and [live public homepage](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/). Checked 28 December 2026 JST. These are project-published test results, not a new independent audit carried out for this repository.

## Performance and functional tests

| Published test | Recorded result | Scope and limitations |
|---|---|---|
| v119–120, 22 Dec 2026, synthetic comparison of two 12,000-record sets | 6 runs in 2,409 ms total; approximately 402 ms/run | Excludes network and rendering |
| v119–120, 30-second repeated test | 1,505 iterations, 0 mismatches; median 17 ms, p95 29 ms; peak RSS 193 MiB | Short test, not a long-duration stability guarantee |
| v120, one actual npm lockfile | 878 unique versioned PURLs matched with official npm CLI; 0 one-sided identifiers | Same declared scope; no independent ground truth for source/binary identification |
| v119–120 regression and recovery | 19 existing tests and type checking; 21 simulated recovery checks passed | Simulated rather than proof of production infrastructure recovery |

Source: [historical specification §18.2](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/specification?archive=ja#current-18-2).

## Accuracy and coverage tests

| Published test | Recorded result | Interpretation |
|---|---|---|
| OSV-derived 924 deduplicated positive pairs against GHSA snapshot (21 Dec 2026) | TP 913, FN 11; candidate recall 98.81% (95% Wilson CI 97.88–99.33%) | Positive-only; precision, specificity and product impact accuracy not measured |
| Debian Security Tracker, 10,000 positive + 10,000 negative version pairs | Candidate retrieval TP 9,617; TN 9,997; FP 3; FN 383 | Candidate retrieval distinct from affected-version determination |
| v144, held-out public C/C++ sources | 265 distributions, 34 projects, 20,873 files; fingerprint path name matches 53→53 and erroneous version attributions 53→0 for the stated subset | Unverified versions remain unconfirmed; not complete SBOM coverage |
| v144, 75 GCC x86-64 ELF builds | Dynamic target-name TP 48 / FN 0; static TP 0 / FN 48 | A substantial static-link identification limitation; no general equivalence claim |
| Current specification, fixed synthetic C/C++ observation-report test | TP 8, TN 8, FP 0, FN 0 in the reported 16-case series; precision/recall 100%, each 95% Wilson CI 67.6–100% | Report interpretation only; not real-world dynamic vulnerability detection or raw evidence authenticity |
| Public artifact matching (home display) | 51 component versions with confirmed single candidates | Limited tested set; overall coverage unevaluated |

Historical results apply only to the versions, inputs and settings in their published records. No benchmark here is an independently replicated result from this repository. The public app is under active development.

## Public data snapshot / 公開データ

Retrieved growth indicators dated 28 Dec 2026 JST: C/C++ public source fingerprints **2,315,677**; historical reference versions **20,655**; reference repositories **634**; package names **8,320,254**; versions **20,957,397**; artifact fingerprints **2,588,237**; CVE records **433,716**.

Do not add these heterogeneous metrics or infer full identification coverage. Candidate counts, independently acquired data, validated/public entries and production net additions are different metrics. See the [live site](https://vulnwatch-psirt-16.twiggyginger9.chatgpt.site/) for subsequent observations.

## What still needs validation / 未検証範囲

Broad independent ground truth across complete product SBOMs, static-linked and stripped binaries (including other architectures), version-specific patches/backports, full product impact, sandboxed execution of arbitrary code, long-running reliability and controlled comparisons to commercial SCA/SAST tools remain future evaluation areas.

公開値は開発者が公開仕様に記録した結果で、再現条件・母数・陰性対照・保留を区別します。本リポジトリ作成時に新たに独立試験を実施したものではありません。候補取得率を脆弱性確定精度や実製品影響評価の精度と混同しません。
