# Reproduce the npm distribution

Use a disposable checkout of the reviewed revision. Record the exact source bytes,
Node and npm versions, OS and CPU architecture. Provision the npm cache with `npm ci`
before disconnecting. Keep the same cache and install settings for both rebuilds.
A missing cached dependency stops the check.

```sh
npm run build
npm run build:reproduce -- --against-dist
```

The first command prepares the local distribution. The second runs two builds at different
directory depths with separate installations. Each receives only the source tree, package
metadata and lockfile, TypeScript and tsup configuration, README, changelog and license.
Each runs `npm ci --offline --ignore-scripts --no-audit --no-fund`, `npm run build` and
`npm pack --json --ignore-scripts`. Both build processes use UTC. Run
`npm run build:reproduce` without the flag to compare the two clean builds alone.

Read `artifacts/reproducibility.json` after a successful exit. The audit package includes
the same check against its local build in `reports/reproducibility.json`.

- Compare `inputSHA256` and `lockSHA256` before comparing independent runs. The input digest
  covers sorted lines of the form SHA-256, two spaces, relative path, LF. Line endings matter.
- Check `identical`, `archivesMatch` and `againstDist`. Each build records the SHA-256 of
  the raw npm tarball and every file listed by npm, including JavaScript, declarations,
  source maps and package documents. Missing or extra files also fail the check.
- Inspect `diff` for disagreements between clean builds and `localDiff` for disagreements
  with the working distribution. A null digest indicates an absent path. If only archive
  bytes differ, inspect npm versions and tar metadata. An incomplete report records no verdict.

These runs share a host, toolchain and dependency cache. Repeat on an independently provisioned
machine to assess that environment. CI checks each matrix entry separately. It does not assert
that different platforms or compiler versions produce identical bytes. The larger
[audit archive](package.md) includes run times and benchmark samples and will vary across runs.
