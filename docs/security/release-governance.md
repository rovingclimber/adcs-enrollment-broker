# Release governance and provenance

A public candidate is a fresh, history-free export from a reviewed protected
source commit. The public manifest inventories every payload file while a
separate private record binds the export to its protected source. Private
source history, deployment evidence, and operational identifiers never enter
the candidate.

The owner selected Apache License 2.0 for the project. The canonical license
text is unmodified; `NOTICE` identifies the public copyright attribution as
`Copyright 2026 RovingClimber`. RovingClimber is a pseudonym, not a claim that
the project is published by a registered company, brand, or separate entity.

The candidate must pass disclosure, locked dependency restore, contract,
provider, static-analysis, dependency, repository, SBOM, provenance, image, and
clean-room gates. A passing pipeline supplies evidence; it does not authorize a
release. The repository owner makes the publication decision, and the exact
reviewed candidate is mirrored without edits. The license decision does not
authorize a visibility change or release.

Static analysis uses only the repository-controlled policy in
`security/semgrep/pkiproxy-security.yml`; network registry aliases are forbidden.
The retained SARIF must prove warning-free execution of the complete policy.
The public CodeQL workflow uses immutable actions, the extended query suite,
local-source threat modeling, and an explicit locked .NET build on `main` and
same-repository pull requests. Generated `gh-pages` output is outside that
source-analysis boundary.
Runtime assurance builds a local archive from the exact CI application artifact,
then scans that archive for both OS and application dependencies. Canonical
evidence binds source, provenance, image/archive identities, scanner identity
and report bytes, and refuses High or Critical vulnerabilities. Neither step
pushes or deploys an image.

The private release evidence remains an unsigned hash chain binding source tree,
public manifest, complete source inventory, build output, application SBOM,
runtime package inventory, container labels, and admitted image. Public Docker
Hub releases add a GitHub artifact attestation over the exact registry digest
after the same local image passes runtime and vulnerability checks. This does
not replace an independently governed production signing identity.

Stable version tags require the **CodeQL release readiness** check on the
exact protected `main` commit. It verifies the completed CodeQL run and its
uploaded analysis and refuses any open code scanning alert, including alerts
outside the pull request diff. Review and resolve any open alerts before
rerunning readiness on `main`.

Container publication verifies the version tag and checked-out revision, then
repeats the full CodeQL check before the build and before registry
authentication. A missing, stale, failed, or unreadable scan blocks the
release. `latest` advances only with an admitted stable release.

Use the root `RELEASE_CHECKLIST.md` for every candidate. A changed file,
dependency, manifest, pipeline input, or generated artifact creates a new
candidate and invalidates earlier approval.


## Continuous security checks

The daily read-only security workflow runs at 05:17 UTC and can also be
started manually. OSV checks application, test and documentation locks.
Trivy checks the published linux/amd64 latest image for High and Critical
findings. Investigate failed runs before cutting a release.

The container workflow runs TruffleHog on Git history and every saved image
layer before registry login. Credential verification is disabled. Scanner
errors, incomplete reports and new matches fail the build. Each exception
binds a detector, path and SHA-256 of a reviewed match. The current exceptions
cover documentation hashes, Microsoft runtime binaries and Ubuntu package
metadata. Never add a credential to the exception list.

The full GitLab assurance pipeline also runs the upstream Semgrep C# language
and .NET security rules alongside the project rules. The scanner downloads
a checksum-pinned archive from the Semgrep rules repository. Its rules are
used during CI only and remain subject to the Semgrep Rules License.
