# spdx-doc-check

Offline checker for synthetic SPDX 2.3.1 JSON SBOM files with optional CISA 2026 field presence reporting.

[![Checks](https://github.com/bde-labs/spdx-doc-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/spdx-doc-check/actions/workflows/checks.yml) ![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.12+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/spdx-doc-check spdx-doc-check path/to/sbom.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/spdx-doc-check
spdx-doc-check --json --profile cisa-2026 path/to/sbom.json

# Or clone the repository and run on bundled samples
git clone https://github.com/bde-labs/spdx-doc-check.git && cd spdx-doc-check
python3 -B -m spdx_doc_check samples/valid.json
```

The bundled synthetic sample exits 0:

```
samples/valid.json: 0 errors, 0 warnings, 0 info
```

## Overview

This is an engineering demo for synthetic SPDX 2.3.1 JSON files only. It is not a compliance verdict. It runs offline with Python 3.12 or later and uses only the standard library.

Run `python3 -B -m spdx_doc_check [--json] [--profile cisa-2026] FILE.json...`. Exit status is 0 when there are no errors, 1 for findings with errors, and 2 for invalid input or options. A `downloadLocation` URL may hold at most one `#` fragment delimiter, after the path and optional query. JSON nested too deeply for the decoder is invalid input (exit 2). Run `bash check` for the tests.

The optional CISA 2026 profile reports field presence against SPDX 2.3.1 Annex L.2. It does not establish compliance. A signature is external to the format. The Annex L.2 reference to clause 7.1 for component version is a typo; the correct clause is 7.3. NOASSERTION cannot distinguish unknown from withheld information. Tool name and version use a last-hyphen split heuristic. The document namespace is an approximation for SBOM version. Component Identifiers count `PACKAGE-MANAGER` package types, `PERSISTENT-ID` `swh` or `gitoid`, `SECURITY` `cpe22Type`, `cpe23Type` or `swid` (SPDX 2.3 Annex F), and `OTHER` `swid` or `gitoid` (Annex L.2).

## Contributing

Bug reports, edge cases, and pull requests are welcome via [GitHub Issues](https://github.com/bde-labs/spdx-doc-check/issues) and [Discussions](https://github.com/bde-labs/spdx-doc-check/discussions). Run `bash check` before submitting changes.
