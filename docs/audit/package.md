# Prepare and verify an audit package

The producer needs Git, Node 26 with OpenSSL support for the composite fixtures, npm with
CycloneDX support, a tar implementation with gzip support and the installed development tools.
Use a dedicated checkout. Start with `npm ci` and `npx playwright install chromium` during
provisioning. The packaging command runs npm in offline mode and uses the installed Chromium.
If the browser cache is outside the default location, set `PLAYWRIGHT_BROWSERS_PATH` to
the same directory used during installation.
It rebuilds the normal `dist` directory. Run it without concurrent edits or other build jobs.

```sh
npm run audit:package
```

A clean checkout is the default. For local work in progress, run
`npm run audit:package -- --allow-dirty` after inspecting `git status --short --untracked-files=all`.
A draft names the base commit and records the differences by path. The file inventory binds the
actual working bytes including line endings. Unmerged paths and unexpected untracked files
are refused. Untracked audit Markdown and JSON, project scripts and TypeScript sources under
src, tests and examples can enter a draft. Review the contents before transferring it.
Ignored build products, dependency directories, Git metadata and previous reports are not source inputs.
Keep the populated npm cache available for the two [offline rebuilds](reproducibility.md).

## Sign a release archive

Use GnuPG with an OpenPGP signing key and a clean, signed Git commit. Git's
`user.signingkey` must be the full fingerprint of the exact key that signed HEAD
(`git show -s --format=%GF HEAD`). For a signing subkey, use its fingerprint.
The producer checks the commit signature and key before collecting evidence.

```sh
npm run audit:package -- --sign
```

The producer requests a detached ASCII-armored signature over the final compressed bytes
using SHA-256, verifies it locally and writes the companion `.tar.gz.asc` file.
Keep the private key under the producer's control. Signing and `--allow-dirty` are mutually
exclusive. Without `--sign`, the result is unsigned even for a clean checkout.

## Inspect the result

On success the command prints the path of a fresh `artifacts/audit-*.tar.gz` archive, its
SHA-256 and the digest of the inner manifest. There is also a companion `.tar.gz.sha256`
file and a local run directory containing `evidence/`. Treat an interrupted run directory
as incomplete. Start a new run after correcting any failure.

| Path under evidence | Use |
| --- | --- |
| README.md, revision.json | Review the base commit, draft flag, working changes, source digest, clock, tool versions, platform, successful steps and test counts. |
| source/, source.sha256 | Read the exact project files including the audit guide, matrix, threat and trust models, lockfile, examples, tests and vectors. File names in this list are relative to source. |
| dist/ | Inspect the rebuilt distribution and declarations checked by the bundle tests. |
| reports/node.json, bundle.json, browser.json | Inspect the three Vitest results. Suite paths are relative to the source root. |
| reports/requirements.json | Follow declared rules to passing test instances and inspect specification ranges, gaps and keyword positions. |
| reports/reproducibility.json | Compare both npm archive hashes, the file inventories and the captured distribution. |
| reports/software-boundary.json | Inspect the [module roles](software-separation.md), dependencies, host APIs and source digests. |
| reports/coverage.json | Inspect the full Node run's statement, line, function and branch counts. The focused per-module CI thresholds are a separate check. |
| reports/verification-report.json | Replay the A17 report with the [offline example](verification-report.md). The package builder checks replay before archiving the original canonical JSON. |
| reports/accepted.json, revoked.json, openssl.txt | Compare the local revocation decision and the independent composite signature checks. |
| reports/vectors.sha256 | Compare the checked-in fixtures by path relative to source. |
| reports/sbom.cdx.json, installed.json | Compare the CycloneDX lockfile inventory with the installed npm tree. Platform-specific optional dependencies may differ. |
| reports/benchmark.json | Inspect samples, percentiles and operation counters for the current host. |
| SHA256SUMS | Check every other regular file in the evidence directory. |

The producer checks the Git state and source digests again after testing. Test reports are
created in a new directory. A failed stage stops archive publication. Two independent runs
can have different archive hashes because times, measurements, tool metadata and platform
details vary. Compare source inventories and decision outcomes separately.

## Check integrity before replay

For a signed release, obtain the expected signing key fingerprint through an independent
authenticated channel. Provision the public key and current revocation material in a local
GnuPG keyring. Use a trusted copy of the standalone script **before extraction**.

```sh
node scripts/audit-signature.mjs audit-example.tar.gz "$TRUSTED_SIGNING_FINGERPRINT"
```

The equivalent npm command is `npm run audit:signature -- <archive> <fingerprint>`.
Keep the adjacent signature under its original name. The verifier disables automatic key
retrieval and requires a single valid signature by the pinned key. Offline revocation
checks depend on the supplied keyring and local clock. Stop if the signature is required
and missing or invalid. After extraction, check the intended commit, `dirty: false` and
`expectedSigningFingerprint` in revision.json. A fingerprint inside the archive cannot
establish trust. The manifest verifier accepts legacy format 1 and requires the additional
review and build evidence in format 2.

For unsigned packages, authenticate the archive digest independently before extraction.
A checksum delivered next to it only
detects accidental corruption. For example, in the archive directory on a system with GNU
coreutils, substitute the actual file name for `audit-example.tar.gz`.

```sh
sha256sum -c audit-example.tar.gz.sha256
mkdir review
tar -xzf audit-example.tar.gz -C review
```

Use a trusted copy of the verifier from a separate checkout. It requires only Node built-ins.
Supply the producer's trusted SHA256SUMS digest as the optional final argument.

```sh
node scripts/verify-audit.mjs review/evidence
npm run audit:verify -- review/evidence
```

The two commands perform the same check. The verifier reconstructs the file list and rejects
missing, additional or altered files and symbolic links. Without an independently trusted
digest this only establishes internal consistency. A checksum cannot identify the author.
Verify the release signature and the expected source revision independently. Review any
draft differences before relying on the result.

For replay, copy `evidence/source` to a separate working directory and follow the
[review guide](README.md). Provision matching dependencies and browser binaries separately.
Run `node scripts/audit.mjs --report ../reports/node.json` from the extracted source with
TypeScript installed to check the recorded mappings, or `npm run audit:test` to regenerate
the Node evidence. Keep the original extracted directory unchanged for subsequent integrity checks.
External consumers such as ChargyCore require their own separately identified checkout.
