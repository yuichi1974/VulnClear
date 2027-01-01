# Five additional official-engine connector candidate (v305)

This directory contains the exact native bridge sources used by the five-engine candidate CI, extracted from the existing proof workflow. It is not the live VulnClear production release. The site candidate is `../site-v305.patch`.

## Local preparation (Linux Docker, explicit user-managed installation)

Retain an existing valid immutable-image manifest for the previous engines. Review the Dockerfiles, their upstream sources, dependencies and license notices first. This candidate preparation can download and build upstream images, but analysis requests never pull images or use cloud execution. The images are recorded by inspected local SHA-256 ID. No production credentials are required. Retire.js pins its rule data SHA-256; if upstream content has changed, preparation must fail rather than silently accept a replacement.

From this directory, explicitly prepare the new images using `python3 prepare_five.py --existing /path/to/existing-images.json --output /path/to/images18.json`. Start the candidate with `PYTHONPATH="$PWD" python3 candidate-multi/five_extension.py --images /path/to/images18.json`. Dynamic execution remains disabled unless separately opted in under existing trusted-code rules. Only files supported by the applicable engines are eligible. For the five additions: requirements.txt, .npm-project.zip (exact package.json and package-lock.json), .js, supported ELF with Rust audit metadata, and supported text/source files. Ordinary inputs are at most 8 MiB. Large ELF remains on the previous BLint-only path.

This is an isolated QA/source delivery, not a claim of all-engine production confirmation, license compliance, or whole-product accuracy. Existing production deployment and cost controls are unchanged.
