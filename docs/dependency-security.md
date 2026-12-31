# Dependency security exceptions

## Temporary exception: Pillow CVE-2026-137940

**Status:** temporary, narrowly scoped audit exception  
**Reviewed:** 2026-12-31  
**Affected dependency:** Pillow 13.0.0 (transitive through the UI stack)  
**Advisory:** https://github.com/advisories/GHSA-rr9w-vmjp-9cg9

The GitHub-reviewed advisory currently lists Pillow versions through 13.0.0 as
affected and does not list a patched PyPI release. The issue is a denial of
service in Pillow's `ImageMath` integer division/modulo path for a specially
crafted mode-I image. It is not a blanket failure of ordinary image decoding.
OpsForge's tracked source does not currently call Pillow's `ImageMath` API.

The CI audit ignores only `CVE-2026-137940` while the upstream PyPI fix is
unavailable. All other dependency advisories remain blocking under
`pip-audit --strict`. Remove the ignore and upgrade Pillow as soon as an
upstream patched release is published and compatible with the UI dependency
range. Do not copy this exception into production deployment policy without
reviewing the actual deployed Pillow version and image-processing call paths.

## Setuptools

The CI dependency-audit environment upgrades setuptools to at least 84.1.0,
which is beyond the fixed versions identified by the current advisories.
The project build-system also requires setuptools 84.1.0 or newer so isolated
source builds do not select an older vulnerable build backend.

Review this document whenever the dependency audit changes. Temporary
exceptions must name one advisory, contain a removal condition, and never
turn off strict auditing globally.
