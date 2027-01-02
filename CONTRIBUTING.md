# Contributing to glsec

## Reporting a bug

Open an [issue](https://github.com/glsec/glsec/issues/new/choose) and pick the form that fits:

- **Bug**: glsec crashes, errors, or does something its documentation says it doesn't.
- **False positive**: a finding for something that is actually fine.
- **False negative or missing rule**: an insecure pattern glsec doesn't report.

Include your glsec version (`glsec --version`), the command or integration you use, and the smallest pipeline snippet that shows the problem, with anything private removed. A vulnerability in glsec itself goes through [private vulnerability reporting](https://github.com/glsec/glsec/security/advisories/new) instead; [SECURITY.md](SECURITY.md) explains what counts.

## Dev environment

**Requirements:** Go 1.26+

```sh
git clone https://github.com/glsec/glsec.git
cd glsec
go build ./...
go test ./...
```

`go build` is all you need to build. After adding or changing a rule's patterns, run `go generate ./rules` (see [Performance](#performance)) and commit the regenerated `rules/prefilter_table.go`. The `Makefile` has shortcuts (`make build`, `make test`, `make lint`).

## Dependencies

glsec keeps its dependencies few and checked:

- **Go modules.** `go.mod` lists the direct dependencies (currently only `gopkg.in/yaml.v3`) and `go.sum` pins their hashes; CI runs `go mod verify` and fails if `go mod tidy` would change either file. A new dependency needs a reason in the pull request: prefer the standard library, and pick maintained, widely used modules.
- **Updates.** Dependabot proposes updates for Go modules, GitHub Actions, the CI's Python tools and the Docker base images. Version updates wait 7 days after an upstream release (`cooldown` in `.github/dependabot.yml`), the window in which a compromised release is usually caught; security updates and base images are not delayed. Updates go through the same pull request checks as any change.
- **Pinning.** GitHub Actions are pinned to commit SHAs with a version comment that `pinact` verifies against the SHA in CI, the CI's Python tools (zizmor, check-jsonschema, reuse) to versions with hashes (`.github/requirements/`), Docker base images to digests, and GoReleaser to an exact version.
- **Checks.** govulncheck and OSV-Scanner run on every pull request and push, and dependency review on every pull request; all three are required checks. OSV-Scanner covers `go.mod` and the CI's Python requirements against known vulnerabilities and known malicious packages. Trivy scans the container image.

What blocks a merge or a release:

- **Vulnerabilities.** Any known vulnerability, of any severity, in a dependency added or changed by a pull request; any vulnerability that govulncheck finds reachable from glsec's code; any OSV finding; any HIGH or CRITICAL finding in the image for which a fix exists. A finding that doesn't affect glsec (for example, unreachable code) may be accepted only with a written reason in the pull request and, once it reaches users, a VEX statement as described in [SECURITY.md](SECURITY.md#vulnerabilities-that-dont-affect-glsec).
- **Malicious packages.** Always. The dependency is removed, and if a release contained it, the release is withdrawn and a security advisory is published.
- **Licenses.** Dependencies must be under a permissive or weak-copyleft license compatible with glsec's Apache-2.0 license: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, MPL-2.0, PSF-2.0, Unlicense or 0BSD. Dependency review fails on any other license; adding one needs a maintainer decision, recorded in the pull request.

## Running tests

[TESTING.md](TESTING.md) gives the overview: which tests exist, what each protects against and when it runs.

```sh
go test ./...                   # all packages
go test -race ./...             # with race detector, as CI does on Linux, macOS and Windows
go test ./rules/... -v -run GL001  # single rule
```

### Report schemas

Each machine-readable format has a golden report in `internal/output/testdata/` (`sarif.golden.json`, `codequality.golden.json`, `junit.golden.xml`, `gitlab-sast.golden.json`) and the inventory one in `internal/inventory/testdata/`. The Go tests compare the writers' output with them, and CI validates them against the formats' schemas, pinned by URL and SHA-256: SARIF 2.1.0, GitLab's SAST report schema, the JUnit XSD of Jenkins' xUnit plugin and CycloneDX 1.6. GitLab publishes no schema for Code Quality; `codequality.schema.json` encodes the fields it documents as required. When a writer changes on purpose, regenerate the golden files and check the diff:

```sh
go test ./internal/output -run 'TestSchemaGoldenReports|TestWriteGitLabSAST|TestTemplateExamples' -update
go test ./internal/inventory -run TestWriteCycloneDX -update
git diff -- internal/output/testdata/ internal/inventory/testdata/
```

### Finding identity snapshots

`TestFindingIdentities` pins the report fingerprints, identifiers and baseline key fields of a fixed set of real rule findings in `internal/output/testdata/finding-identities.golden.json`. It runs with relative and absolute input paths, and loads the saved JSON and ignore-file keys through the baseline matcher. This catches message, job, path or fingerprint changes that would make existing findings appear new after an upgrade.

If the test fails, inspect the difference before updating anything. Keep its pipeline inputs and rule selection fixed: changing them to make the test pass would hide a compatibility change. For an intentional change, add an upgrade note to the PR description identifying affected report formats or baselines and any one-time resolved/new findings users should expect. Then update and review the snapshot:

```sh
go test ./internal/output -run '^TestFindingIdentities$' -update
git diff -- internal/output/testdata/finding-identities.golden.json
go test ./internal/output -run '^TestFindingIdentities$'
```

The golden file stores portable key fields rather than the baseline matcher's private in-memory keys; the matcher tests check the compatibility users depend on. No new public API is needed to expose those internals.

### Coverage

CI fails when statement coverage (`go test -cover`) drops below 96.5 % or branch coverage below 92.5 %, or when a pull request covers less than 80 % of the lines it changes. Up to three uncovered lines always pass, so one error path doesn't fail a small change. There are no exclusions. To check a change locally:

```sh
go test ./... -coverprofile=coverage.out
git diff --unified=0 main -- '*.go' ':!*_test.go' > change.diff
go run ./cmd/patchcoverage -diff change.diff
```

The floors are about half a point below the stable values, so they catch a real drop. Raise them on purpose, never lower one to make a change pass.

Codecov runs on `main` only and reports `codecov/patch` after the merge. `codecov.yml` gives it the same 80 % as the pull request gate; keep the two in step.
Branch coverage is measured with [gobco](https://github.com/rillig/gobco), one package at a time:

```sh
go install github.com/rillig/gobco@v1.3.4
gobco -branch ./rules
```

gobco lists every branch the tests never take. Both totals are on the summary page of each CI run.

### Fuzzing

glsec reads pipeline files other people wrote, so it has native Go fuzz targets for the parser, the rules, one document through all report formats (`FuzzScan`), and small file graphs through the production scan path (`FuzzScanGraph`). `go test ./...` replays their seed corpus like ordinary tests: the fixtures, and for `FuzzScanGraph` a table of graph shapes (shared includes, cycles, independent child pipelines, conflicting configuration). To fuzz one target:

```sh
go test ./internal/parser -run '^$' -fuzz '^FuzzParse$' -fuzztime 2m
go test ./rules           -run '^$' -fuzz '^FuzzRules$' -fuzztime 2m
go test ./cmd/glsec       -run '^$' -fuzz '^FuzzScan$'  -fuzztime 2m
go test ./cmd/glsec       -run '^$' -fuzz '^FuzzScanGraph$' -fuzztime 2m -fuzzminimizetime 100x
```

`FuzzPrefiltered` (`rules`) checks that the literal prefilter never hides a regexp match. It isn't in the `Fuzz` workflow, so it only replays its seeds in `go test`.

`FuzzScanGraph` writes up to four files of 16 KiB each to a temporary directory and calls `scanRoot`, so it covers file validation, includes, child pipelines, pipeline context, rules and every report format, including a fixed template. It uses no network and no ShellCheck.

These layers stay outside fuzzing: flag parsing and target discovery (`run`, `--recursive`), `.glsec.yml` and `.glsec-ignore`, the result cache, the baseline diff of `--new-only`, stdin input, symbolic links, and the ShellCheck integration. Their unit and CLI tests cover them.

The `Fuzz` workflow runs each target for 45 s on pull requests and pushes to `main`, and for 10 minutes every week. When a target fails, Go writes the input to `<package>/testdata/fuzz/<Target>/`, and CI uploads it as an artifact. Fix the bug and commit that file with the fix: it then replays on every `go test`.

## Linting

CI runs [golangci-lint](https://golangci-lint.run/) v2. To run it locally:

```sh
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
golangci-lint run   # or: make lint
```

Enabled linters: `errcheck`, `govet`, `staticcheck`, `revive`, `gosec`, `misspell`, plus the `gofmt` formatter. The full config is in `.golangci.yml`.

CI also checks the workflows with [actionlint](https://github.com/rhysd/actionlint), including the shell in their `run:` blocks, and the repository's scripts with [ShellCheck](https://www.shellcheck.net/). To run them locally, with `shellcheck` in `PATH`:

```sh
go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
actionlint
shellcheck .github/scripts/*.sh bin/glsec
```

The scripts are POSIX `sh` or `bash`, as their first line says. Switch off a diagnostic only where it applies, with a `# shellcheck disable=SCxxxx` comment that gives the reason.

## How to add a rule

Each rule lives in two files under `rules/`:

```text
rules/glNNN.go        # implementation
rules/glNNN_test.go   # tests
```

And one fixture under `testdata/fixtures/`:

```text
testdata/fixtures/glNNN-short-name.yml   # must be valid GitLab CI YAML
```

### Before you start — does an existing rule cover it?

Most ideas fit an existing rule. Another package manager, shell syntax or flag for a pattern glsec already reports goes into that rule's table or pattern, not into a new `GLNNN`: for example the install commands of GL023, the verification bypasses of GL069, or the PowerShell forms of GL004 and GL044. A new rule costs a doc page, a fixture, OWASP/CWE/ASVS mappings and its own false-positive surface; a table entry costs a line.

Add a new rule only when the case needs its own detection logic and threat model. If you are unsure, ask in the issue first.

### Step 1 — assign an ID

Once it is clear that a new rule is needed, pick the next available `GLNNN` number and open an issue describing what the rule detects and why it matters.

### Step 2 — create the rule file

```go
// rules/glNNN.go
package rules

import (
    "github.com/glsec/glsec/internal/finding"
    "github.com/glsec/glsec/internal/parser"
    "gopkg.in/yaml.v3"
)

type glNNN struct{}

var GLNNN = &glNNN{}

func (r *glNNN) ID() string { return "GLNNN" }

func (r *glNNN) Check(doc *yaml.Node, file string) []finding.Finding {
    var findings []finding.Finding
    mapping := parser.Unwrap(doc)

    // ... inspect the YAML tree and append findings ...

    return findings
}
```

Key helpers in `internal/parser`:

| Helper | What it does |
|--------|-------------|
| `parser.Unwrap(doc)` | Returns the top-level mapping node |
| `parser.FindKey(node, "key")` | Returns the value node for a key, or nil |
| `parser.FindKeyNode(node, "key")` | Returns both key and value nodes (use when you need the line number of the key itself) |
| `parser.EachJob(doc, fn)` | Calls fn for each job definition, skipping reserved top-level keys |

A rule that needs the `spec:` header of a component template implements `rule.SpecRule` (`CheckWithSpec`), and one that needs the whole parsed `Document` implements `rule.DocumentRule` (`CheckDocument`), both in `internal/rule`. `rules.Check(r, doc, file)` calls the right method, so tests of such a rule go through it.

Every `finding.Finding` needs `RuleID`, `Severity`, `Message`, `File`, `Line`, and `Job` when the finding belongs to a job: the corpus snapshots, the metamorphic test and the finding identities include it. Set `Col` when you have it.

Severities: `finding.Error` (must fix), `finding.Warn` (should fix), `finding.Info` (informational).

Shared helpers live in `rules/helpers.go` and `rules/shell.go` (and `runsInheritedJob` in `rules/gl017.go`). Check there before writing a new helper function. Most bugs fixed in 1.24.0 came from rules that skipped one of these:

**Jobs and inheritance.** GitLab merges keys from `extends:` and `default:` into a job, and never runs hidden jobs (names starting with `.`).

| Helper | What it does |
|--------|-------------|
| `NewInheritance(doc)` | Indexes the file once; build it at the start of `Check` |
| `in.Key(job, "key")` | The value of a key that applies to the job: its own, else from the jobs it extends in this file, else from `default:` |
| `in.Effective(job)` / `in.Has(job, "key")` | The job with its `extends:` templates deep-merged as GitLab does (not `default:`), for mappings such as `rules:` targets or `id_tokens:`; `Has` checks cheaply whether any template sets the key |
| `in.Chain(job, "key")` | The values of a key along the `extends:` chain, for keys GitLab deep-merges (`artifacts:`, `trigger:`) |
| `in.ExtendsResolved(job)` | Whether every template the job extends is in this file, so `Key` sees everything it inherits |
| `runsInheritedJob(in, name, job)` | Not a hidden template and `ExtendsResolved`: the usual guard for job-level rules that read inherited keys |
| `IsDeployLikeJob(jobName, job)` | Whether the job name, stage or `environment:` indicates deployment or release activity (the job's own keys only) |

**Scripts.** Read a script one command at a time, not as one block of text: a `|` inside quotes is not a pipe, and a word in a here-document is not a command.

| Helper | What it does |
|--------|-------------|
| `EachScriptBlock(doc, file, fn)` | Calls `fn` for every script sequence: global and `default:` sections, each job's scripts, hooks and `run:` steps. A sequence shared through a YAML anchor is visited once |
| `EachScriptBlockPerJob` / `EachScriptLinePerJob` | The same, visiting a shared sequence once per job, for rules whose result depends on the job; cache per-line work with `nodeMemo` |
| `EachScriptLine(doc, file, fn)` | Calls `fn` for every script line in the document |
| `CollectJobScriptLines(job)` | All scalar script lines of a single job |
| `in.WithDefaultScripts(job, view)` / `in.EffectiveScripts(job)` | The job (or its `Effective`) with the `before_script`, `after_script` and `hooks:` it takes from `default:` or the top level, leaving out shell functions it never calls: pass the result to `CollectJobScriptLines` so a rule sees what the job runs |
| `shellCommands(item)` | Splits a script item into simple commands, respecting quotes, escapes, comments and here-documents |
| `commandWords(text)` / `commandName(words)` | The words of a command without keywords, assignments, `env` and quotes, and the base name of the program it runs |
| `commandEnvironment(text)` | A command's assignments by scope: `local` ones before a program apply to that command only, `persistent` ones (`export X=1`, or a command of assignments only) to the commands after it in the same shell |
| `printsOnly(cmd, words)` | `echo`/`printf` without an output redirection to a file: what it prints is text, not a command or a setting |
| `logicalLines(item)` | The lines of an item, joining backslash continuations, with the index of the line each starts on |
| `parser.ScalarContentLine(item, i)` | The source line of the item's `i`-th line, so a finding inside a `\|` block points at the line that triggers it |

If you find that two or more rules need the same detection logic, extract it into `helpers.go` rather than duplicating it. Use unexported names for helpers that are only used within the `rules` package.

### Step 3 — register the rule

Add it to `rules/all.go`:

```go
func All() []rule.Rule {
    return []rule.Rule{
        GL001,
        // ...
        GLNNN,
    }
}
```

Then add its ID to the rule IDs the `.glsec.yml` schema lists, so editors accept `rules: {GL0NN: …}`:

```sh
go test ./cmd/glsec -run TestConfigSchema -update
```

A new config key goes into `schema/glsec.schema.json` by hand, with a description, and into `docs/glsec.example.yml`; `TestConfigSchema` and `TestConfigExampleLoads` fail until both have it.

### Step 4 — satisfy the consistency tests

`rules/consistency_test.go` and `rules/docexamples_test.go` run as part of `go test ./rules/` and check every rule returned by `All()`:

| Check | Requirement |
|-------|-------------|
| ID format | Matches `GL\d{3}` (e.g. `GL089`) and is not registered twice |
| Fixture | At least one `testdata/fixtures/glnnn-*.yml` (lowercase rule ID as prefix), and the fixtures produce at least one finding for the rule. A `DocumentRule` that needs the file's place in a pipeline (a child pipeline, one a merge request pipeline starts, such as GL098) gets that context from an entry in `fixtureContext` in `rules/consistency_test.go`, which the fixture and doc-example checks apply |
| OWASP | An entry in `rules/owasp.go`, and a `**OWASP:**` line in `docs/rules/GLNNN.md` naming the same categories |
| CWE | An entry in `rules/cwe.go`, with the CWE's name in `cweNames` |
| Rules overview | A `[GLNNN](rules/GLNNN.md)` link in `docs/rules.md`, under the `##` section of the rule's OWASP category |
| README | The "N rules across …" count equals the number of registered rules, and the rule's ID appears once, in the row of the README category table for its OWASP category |
| Doc sections | The rule doc has a `## Risk` or `## What glsec checks` section and a `## Safe alternative(s)` section; a doc with safe alternatives also has a YAML trigger example |
| Doc examples | Every YAML block under `## Trigger example(s)` in the rule doc produces a finding for the rule; every block under `## Safe alternative(s)` produces none, unless it contains `glsec:ignore GLNNN`. Each block must be a pipeline glsec accepts, without a script line YAML reads as a mapping (GL086) or a duplicate key (GL087) |

Steps 6 and 7 add the fixture, docs and README entries these checks look for.

### Step 5 — write unit tests

```go
// rules/glNNN_test.go
package rules

import (
    "testing"

    "github.com/glsec/glsec/internal/finding"
    "github.com/glsec/glsec/internal/parser"
)

func findingsNNN(t *testing.T, yaml string) []finding.Finding {
    t.Helper()
    doc, err := parser.Parse([]byte(yaml), "test.yml")
    if err != nil {
        t.Fatalf("parse error: %v", err)
    }
    return GLNNN.Check(doc.Root, "test.yml")
}

func TestGLNNN_Flagged(t *testing.T) {
    f := findingsNNN(t, `...`) // YAML that should trigger the rule
    if len(f) == 0 {
        t.Fatal("expected at least one finding")
    }
}

func TestGLNNN_Clean(t *testing.T) {
    f := findingsNNN(t, `...`) // YAML that should be clean
    if len(f) != 0 {
        t.Fatalf("expected no findings, got %v", f)
    }
}
```

Cover the happy path (flagged), the clean path, and any edge cases (empty values, missing keys, nested structures).

### Avoiding false positives

Before finishing a rule, work through this checklist:

**1. Verify the YAML key exists and does what you think**

Check the [GitLab CI/CD YAML syntax reference](https://docs.gitlab.com/ci/yaml/) to confirm the key you are inspecting is actually used by GitLab Runner, not just valid YAML syntax. A key that GitLab silently ignores cannot be a real vulnerability.

Common areas to check:

- [`artifacts:`](https://docs.gitlab.com/ci/yaml/#artifacts) — paths, exclude, reports, expire_in
- [`variables:`](https://docs.gitlab.com/ci/yaml/#variables) — job-level vs. global, `expand`/`value`/`description` sub-keys
- [`rules:`](https://docs.gitlab.com/ci/yaml/#rules) — if, changes, exists, when, variables
- [`trigger:`](https://docs.gitlab.com/ci/yaml/#trigger) — forward, strategy, branch

**2. Consider common legitimate patterns**

Before flagging a pattern, search for how it is used in real-world GitLab CI configs. If a pattern appears constantly in legitimate pipelines (e.g. `dist/$CI_COMMIT_REF_NAME` as an artifact path), the rule will create noise and get ignored or suppressed.

Ask: _is there a realistic, benign configuration that would trigger this finding?_ If yes, refine the detection or raise the threshold.

**3. Understand variable constraints**

[Predefined CI/CD variables](https://docs.gitlab.com/ci/variables/predefined_variables/) are not all equal. Variables derived from Git ref names (`CI_COMMIT_REF_NAME`, `CI_COMMIT_BRANCH`, `CI_COMMIT_TAG`, `CI_MERGE_REQUEST_SOURCE_BRANCH_NAME`) are constrained by [`git check-ref-format`](https://git-scm.com/docs/git-check-ref-format) and cannot contain sequences like `..`. Free-form text variables (`CI_COMMIT_MESSAGE`, `CI_MERGE_REQUEST_TITLE`, `CI_PIPELINE_NAME`, etc.) can contain arbitrary content. Treat them differently when assessing injection risk.

**4. Write an explicit no-finding test**

Every rule must have at least one test that asserts _zero_ findings for a realistic, valid config. Name it `TestGLNNN_<CommonPattern>NoFinding` or `TestGLNNN_Clean` so its intent is clear:

```go
func TestGLNNN_CommonPatternNoFinding(t *testing.T) {
    f := findingsNNN(t, `
build:
  script: [make]
  artifacts:
    paths:
      - dist/$CI_COMMIT_REF_NAME   # common pattern — must not be flagged
    expire_in: 1 week
`)
    if len(f) != 0 {
        t.Fatalf("expected no findings for common artifact path, got %d", len(f))
    }
}
```

### Step 6 — add a fixture

Create `testdata/fixtures/glNNN-short-name.yml` with a realistic example that exercises the rule. The fixture must be valid GitLab CI YAML — CI validates all fixtures against the GitLab CI JSON schema via `check-jsonschema`. Only a rule that reports something the schema itself rejects may skip this: start its fixture with a `# schema: skip` comment that says why, and put `<!-- schema: skip … -->` before the trigger example in its docs file.

After the schema check, CI also sends every fixture and every trigger and safe example to GitLab's CI Lint API, which rejects things the schema can't see: a `stage:` missing from `stages:`, a `needs:` on a job that doesn't exist, a file without a visible job. So a fixture or example is a complete pipeline, not a fragment. Where GitLab can't accept a block by design (a placeholder include, a component template whose inputs have no values, invalid YAML the rule is about), add a `# lint: skip — reason` line to the fixture's header comment (after `# schema: skip` if it has both) or put `<!-- lint: skip — reason -->` before the block. This job needs a repository secret, so on a pull request from a fork it is skipped and the files are linted after the merge. Examples that use a recent GitLab feature should name the minimum version in the text, since the lint runs against the current gitlab.com release.

### Step 7 — add a docs file and update the overviews

Create `docs/rules/GLNNN.md` with the full rule documentation (see existing files for structure). Required sections:

- `# GLNNN — title`, then the `**Severity:**` and `**OWASP:**` lines (and `**CWE:**`, as in the newer docs)
- `## Risk` or `## What glsec checks`: why the pattern is dangerous and what exactly is reported
- `## Trigger example` (or `examples`): YAML the rule flags
- `## Safe alternative` (or `alternatives`): YAML it doesn't flag
- Notes on what is deliberately not reported, where it helps

`glsec explain` and the SARIF rule metadata (GitHub code scanning shows it as the rule's help) read the `Risk` / `What glsec checks` and `Safe alternative(s)` sections by name, so keep those headings exactly.

Then:

- add a row ``| [GLNNN](rules/GLNNN.md) | `warn` | one-line description |`` to the table of the rule's OWASP category in `docs/rules.md`
- add the rule ID to the matching row of the category table in `README.md` and raise the "N rules across …" count

### Step 8 — record a known attack

If the rule or a change to it relates to a known attack, or its doc cites a CVE or GHSA, add or update the entry in [`docs/advisories.yml`](docs/advisories.yml); the top of that file explains the keys:

- List an attack when it depends on something `.gitlab-ci.yml` can carry. GitLab server bugs stay out.
- A GitHub Actions attack is `kind: analogue`: the same attack class in GitLab CI, never detection of that CVE.
- Add a fixture `testdata/advisories/<id>.yml` with the configuration shape only: inert commands, `example.invalid` hosts, no working payload.
- Give a GHSA that only its repository publishes a `repo` key, because the weekly validity check (`cmd/advisorycheck`) asks that repository.
- Cite the id in `docs/rules/GLNNN.md`, under `## Known attacks`.

Say "glsec detects the configuration shape this attack used", never "protects against CVE-X". `TestAdvisories_*` in `cmd/glsec/advisories_test.go` checks the structure, the fixtures at the listed severity, and both directions of the link to the rule docs.

## Developer Certificate of Origin

Every commit must be signed off. A sign-off is a line at the end of the commit message:

```text
Signed-off-by: Your Name <you@example.com>
```

With it you certify the [Developer Certificate of Origin](https://developercertificate.org/): that you wrote the change or otherwise have the right to submit it under the project's license. `git commit -s` adds the line from your `user.name` and `user.email`; the name and email must match the commit's author.

A check on every pull request blocks commits without a sign-off. To fix them:

- the last commit: `git commit --amend -s --no-edit`, then force-push;
- several commits: `git rebase --signoff main`, then force-push;
- or, without rewriting history, add one empty commit that signs off the earlier ones, as the check's details page describes.

## License headers

Every source file starts with a copyright and license line, so the license stays with a file that is copied out of the repository on its own:

```go
// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0
```

Shell scripts, the `Dockerfile` and the `Makefile` use `#` instead of `//`; in a script the lines go right after the `#!` line. "The glsec Authors" are everyone who has contributed to glsec; the Git history records who wrote what. A CI check fails on any `.go` file, `Dockerfile`, `Makefile` or `bin/glsec` without the SPDX line.

All other files, such as Markdown, fixtures and images, get the same license from `REUSE.toml`, so the repository follows the [REUSE specification](https://reuse.software/). That rule assumes everything here was written for glsec: a file copied from another project keeps its own license and needs its own entry in `REUSE.toml`, with the license text in `LICENSES/`. `reuse lint` checks the whole repository.

## Code review

Every change to `main` goes through a pull request. Before it is merged, the reviewer checks the following. The reviewer is a maintainer ([GOVERNANCE.md](GOVERNANCE.md#roles)), who applies the same checks to their own pull requests.

- **Correctness.** The change does what the issue asks, and the tests cover it: a new rule has flagged, clean and edge-case tests and a fixture; a bug fix has a test that fails without the fix. CI is green, including the coverage floors.
- **False positives.** A new or changed rule has been run against real pipelines, and the pull request says how many findings it adds or removes (see [Avoiding false positives](#avoiding-false-positives)).
- **Security.** glsec reads untrusted pipeline files: input is never executed, paths stay inside the scanned repository, regular expressions are RE2, and error and log output does not print more of a file than a finding needs. [ARCHITECTURE.md](ARCHITECTURE.md) has the threat model; a change that touches one of its boundaries says so in the pull request.
- **Dependencies.** A new or updated dependency meets the [dependency rules](#dependencies).
- **Docs.** User-visible behaviour is documented in the same pull request: [Using glsec](docs/usage.md) or the other pages in `docs/`, `docs/rules/GLNNN.md`, and the rule table in the README.
- **Conventions.** Branch name, signed-off commits and a pull request description that says what changed, why, and how to test it.

The reviewer leaves comments on anything that needs to change; a pull request is merged only when none are open. Branch protection doesn't enforce this; the reviewer does.

## Sensitive paths

Some files, changed without review, would run on a user's or a maintainer's machine or reach a release: the hooks, `bin/`, skills and plugin that reach plugin users, the pre-commit and MegaLinter integrations, the release config and the keys that sign releases, the CI workflows and scripts, the lint and dependency config, and the agent-setup files (`CLAUDE.md`, `.claude/`, `.mcp.json`, `.envrc`, …). The `Sensitive paths` check guards them: when a pull request changes one, it fails until a maintainer reviews the change and sets the `sensitive-paths-reviewed` label.

A new push removes the label again, so it always reflects the reviewed code — unless the change to the sensitive paths is identical to the reviewed state, as after "Update branch" or a push that only touches other files, where the label stays. Only a maintainer can set the label, so a pull request that touches these paths needs a maintainer review round even when the rest of CI is green. The list and the comparison live in [`.github/scripts/sensitive-paths.sh`](.github/scripts/sensitive-paths.sh).

## Commit and PR conventions

- **Commit messages:** one short line (`feat: add GL090 rule`, `fix: GL002 false positive on quoted vars`), signed off with `-s` (see above). No other body, no `Co-Authored-By` trailers.
- **Branch names:** `<type>/issue-<N>-<slug>` — e.g. `feat/issue-13-gl090-rule`; for a change without an issue, `<type>/<slug>`.
- **PR descriptions:** write the context here — what the rule detects, why it matters, how to test it, any edge cases considered.
- One branch per issue; one PR per branch.
- **Allow edits by maintainers:** keep the box "Allow edits and access to secrets by maintainers" ticked when you open a pull request from a fork (it is on by default). `main` moves quickly, and with it a maintainer can rebase your branch, resolve a conflict or fix a small detail directly, instead of asking you for another round. Your commits keep your authorship and sign-off. GitHub only offers the option for forks in a personal account; if you work from a fork owned by an organization, say so in the pull request.
- **Tests:** new functionality and bug fixes come with tests in the same PR. A new rule needs its fixture and unit tests (see above); a bug fix needs a test that fails without the fix. The required checks must pass before merging: the build, the tests on Linux, macOS and Windows, lint, branch coverage, fixture validation, license headers, DCO, the sensitive paths gate and the security checks zizmor, cfgaudit, govulncheck, OSV-Scanner, dependency review, Trivy, hadolint and dockle. Fuzzing, CodeQL, pinact, the version-pin check and the extra test jobs (Windows on Arm, the `go.mod` floor) run on every change as well, but they are not required checks.

## Engage with the problem, not just the ticket

An issue is a hypothesis about a problem, not a specification to fill in. The most useful contributions test that hypothesis before writing code, and say what they found. We would rather merge a smaller change with a clear argument behind it than a larger one that only does what the title said. This matters more now that most contributions involve an AI tool, because [confidence in a tool tends to come at the cost of your own scrutiny](https://advait.org/files/lee_2025_ai_critical_thinking_survey.pdf).

Before and while you work on an issue:

- **Check the premise against the primary source.** glsec's value is precision. Confirm the pattern is really what GitLab Runner does, checked against the [CI/CD YAML reference](https://docs.gitlab.com/ci/yaml/), the variable constraints, the runner's behaviour, or the attack the rule is about, not just that the YAML is valid or the regexp matches. A rule that matches "as documented" but not "as it really behaves" is a bug, green tests and all. Link what you checked.
- **Bring the edge cases yourself.** State the realistic benign config that would trip your change, and show it stays clean. For a false-positive fix, list the cases that must stay reported, so the fix doesn't quietly drop real findings. Make the scope boundary explicit: what the change deliberately does not flag, and why.
- **Measure, don't assume.** Run a new or changed rule against real pipelines and put the finding delta in the pull request. Say how many it adds, how many it removes, and whether each is a true or a false positive. Green unit tests do not mean corpus-clean.
- **Propose the better approach, and show your working.** If you see a cleaner design, a helper that already exists, an adjacent gap the issue misses, or a scope that is too narrow or too broad, say so. Name the alternative you ruled out and why, and the main drawback of the approach you picked. Argue the tradeoff in the open rather than deciding it silently.
- **Disagreeing is welcome.** If the issue's framing, threat model or scope seems wrong or incomplete, comment on the issue before you build it. A comment that sharpens the problem is worth as much as the code that follows, and we won't read it as overstepping. Bring the evidence and we'll talk it through.

You don't need an open issue to contribute an idea. If you hit a pattern in a real pipeline that glsec should catch, or see a rule that could be sharper, open one and make the case: show the pipeline, say why it's a risk, and check first whether an existing rule already covers it (the *How to add a rule* section explains when a new `GLNNN` is worth it). A sharp proposal with a real example is worth more than a long list of maybes, and we would rather hear a good idea and decide against it than never hear it.

This applies to your AI tool as much as to you. A tool's output reads as plausible whether or not it is right, so [verify it against the source yourself](https://arxiv.org/abs/2211.03622) rather than trusting it because it looks correct. If you used one, it should have done this thinking with you: a pull request that restates the issue title with no sign that the premise was tested reads as unreviewed, whoever or whatever wrote it.

## Good first issues

Issues labelled `good first issue` are kept small on purpose, so that someone new to glsec can learn the codebase by working on one. They are not a backlog to clear.

- Take one at a time, and at most two in total. After that, pick an issue labelled `help wanted` and leave the rest for the next newcomer.
- Comment on the issue before you start, so others can see it is taken. If someone has already claimed it, pick another.
- Do the work yourself. An AI tool can help you understand the code, but a pull request that was generated end to end, with no sign that you read the code and tested the premise, misses the point of the label and will be closed.
- Pull requests for several good first issues opened at the same time by one person will be closed, except the first.

## AI-assisted contributions

You're welcome to use AI tools. What counts is the change itself and that you stand behind it:

- Say in the pull request that you used one and what it did. The template has a field for it.
- Read and understand every line before you open the pull request, and be ready to explain a change and answer review questions yourself.
- Check what the tool tells you about GitLab. Job names, keyword behaviour and template defaults are easy to get wrong; link the documentation or template you checked against.
- Run the checks described here locally where you can, and say which ones you couldn't run.
- Keep a pull request to one issue. Pull requests that look generated in bulk, with many unrelated changes or a description that doesn't match the code, will be closed.

The sign-off works the same way: with it you certify that you have the right to submit the change, however it was written.

## Fixture validation

Fixtures, the rule doc examples and the example `.glsec.yml` are validated in CI with:

```sh
pip install --require-hashes --no-deps -r .github/requirements/check-jsonschema.txt
mapfile -t fixtures < <(grep -L '^# schema: skip' testdata/fixtures/*.yml)
check-jsonschema --builtin-schema gitlab-ci "${fixtures[@]}"
python3 .github/scripts/doc-examples.py /tmp/doc-examples
check-jsonschema --builtin-schema gitlab-ci /tmp/doc-examples/*.yml
check-jsonschema --schemafile schema/glsec.schema.json docs/glsec.example.yml
```

Run this locally before pushing if you add or change a fixture, a rule doc or the config. The report golden files are validated in the same job; see [Report schemas](#report-schemas).

The GitLab lint runs with a token for a gitlab.com project (`GITLAB_LINT_TOKEN`, `GITLAB_LINT_PROJECT`) that may only validate CI configuration. With your own token and project:

```sh
python3 .github/scripts/doc-examples.py /tmp/doc-examples lint
GITLAB_LINT_TOKEN=... GITLAB_LINT_PROJECT=<id> \
  python3 .github/scripts/gitlab-ci-lint.py lint /tmp/gitlab-lint-cache \
  $(grep -L '^# lint: skip' testdata/fixtures/*.yml) /tmp/doc-examples/*.yml
```

Passing files are cached per GitLab major.minor version, so a second run only sends what changed.

Before a release, `ci-lint-diff.py` checks the parser against real pipelines (#895). It sends a set of `.gitlab-ci.yml` files to the same lint API and through glsec and counts the files GitLab accepts but glsec can't scan (exit 2); each of those is a parser bug:

```sh
go build -o /tmp/glsec ./cmd/glsec
GITLAB_LINT_TOKEN=... GITLAB_LINT_PROJECT=<id> \
  python3 .github/scripts/ci-lint-diff.py /tmp/glsec /tmp/ci-lint-diff pipelines/*.yml
```

It also compares the jobs: for files both accept, the jobs GitLab's lint API lists against `glsec inventory --format jobs` (#930). A job only glsec scans, or one only GitLab creates in a file without `include:`, puts the file in the group "both accept, jobs differ". `/tmp/ci-lint-diff/results.jsonl` lists the group, glsec's exit code and error, GitLab's errors and the job difference for every file. The GitLab answers are cached by content, so a rerun only sends new files.

## Regression corpus

`testdata/corpus/` holds short pipelines taken from past false-positive and false-negative issues, each with a `.golden` snapshot of its findings (`LINE RULE SEVERITY JOB`). `TestCorpus` fails when a finding appears or disappears. When you fix a false positive or a missed finding, add the case: a small `.yml` with a comment that names the issue and what should or shouldn't be reported, then

```sh
go test ./cmd/glsec -run TestCorpus -update
```

and review the snapshot diff before committing it. Cases for issues that are still open record today's behaviour and say so in their comment; the snapshot changes with the fix.

A directory in `testdata/corpus/` holds a whole pipeline: its `.gitlab-ci.yml` and the files that pulls in, with `<directory>.golden` next to it. Use one for anything that depends on more than one file: `include:`, templates from another file, child pipelines. Its snapshot adds the file and, for a finding moved to a job, the place it comes from (`.gitlab-ci.yml:0009 GL090 warn publish (from ci/tpl.yml:3)`). These scans run with `--strict`, so a file that can't be read fails the test unless GitLab may run without it.

A finding from the [precision review](RELEASING.md) that a fix changes goes into the corpus the same way: cut the pipeline down to what triggers it, replace project names, hosts and values with made-up ones, and name the issue in a comment. Don't copy a third-party file as it is.

## Metamorphic test

`TestMetamorphic` rewrites every pipeline in `testdata/fixtures` and `testdata/corpus` into forms that mean the same to GitLab (CRLF, flow style, other quoting, `script:` as a string or a list, jobs reversed, anchors expanded, keys moved into a template the job `extends:` or merges with `<<:`) and fails when the findings change; lines may move. A difference is either a rule that matches on spelling instead of meaning, or a rewrite that isn't equivalent for that rule. The second kind, and rule gaps that have an issue, go into `knownDifferences` as `transform/rule` with the reason. The test also fails on an entry that no longer matches, so remove it when you fix the rule.

`TestMetamorphicDefault` moves a keyword every job sets to the same value into `default:` (`hoist-into-default`) and copies a `default:` or top-level keyword that every job inherits into each job (`copy-out-of-default`), in files whose jobs don't use `extends:`, `inherit:` or `trigger:`. GitLab runs the same pipeline either way, but a line under `default:` may be reported once there instead of once per job, so the test compares which rules fire per severity, not the findings themselves. Known gaps go into `knownDefaultDifferences`. A rule that reads a job keyword with `parser.FindKey(job, …)` instead of `in.Key` or `in.WithDefaultScripts` fails it.

`TestMetamorphicWrappers` runs every single script line of the fixtures under `timeout 600`, `nice -n 10`, `sudo` and `sudo -Hu node` and fails when a rule loses a finding. Read the command with `commandWords`, which goes through wrappers, or use `unwrappedLine` when a rule finds the command position with a regular expression.

`TestSemanticLayouts` writes the same commands into a job as separate list items, joined with `;`, one per line in a block, and with a command continued over two lines, and checks that the shell rules report the same findings on the line where the command starts. A rule that matches whole lines instead of commands fails it. Add a case when a rule starts reading commands.

```sh
go test ./cmd/glsec -run TestMetamorphic
```

## Performance

`TestRulesScaleLinearly` runs every rule on a large generated pipeline and on one four times its size, and fails when a rule takes more than ten times as long, which means it grows faster than linearly. It skips itself under `-race`, which makes it take minutes; CI runs it once without. To compare a change locally:

```sh
go test ./cmd/glsec -run '^$' -bench . -count 10 > old.txt   # on main
go test ./cmd/glsec -run '^$' -bench . -count 10 > new.txt   # on your branch
benchstat old.txt new.txt
```

`BenchmarkParse`, `BenchmarkRules` and `BenchmarkRun` use a pipeline of 2,000 jobs with `extends:` and `!reference` chains, anchors, long script blocks and a very long line.

The collector stays relaxed until `run` starts, because the regexps compiled during package initialisation live until the process exits (`internal/gctune`). Measure startup with `GODEBUG=inittrace=1 glsec --version`, which prints the time and allocations of each package.

A `mustCompilePrefiltered` expression compiles on first use, only once its prefilter literal is in the input, and its literals come from `rules/prefilter_table.go`, generated at build time instead of parsed at start (#1329). After adding or changing one, run `go generate ./rules`; `TestPrefilterTableCurrent` fails with that hint when the table is stale, and `TestPrefilteredCompile` compiles every expression, so a typo still fails in CI. Package-level expressions in `rules/` use `mustCompilePrefiltered` rather than `regexp.MustCompile`, with or without a literal, so none of them compiles at start (#1334); `TestNoPackageLevelMustCompile` enforces it. An expression built at run time from input stays `regexp.MustCompile`.

The pipelines have limits of their own. Every job sets `timeout-minutes`, three to four times its usual duration, and a test fails when one is missing. A job that calls a reusable workflow can't set one; the jobs inside it do.

Every Monday `ci-durations.yml` runs `cmd/ciduration` over the successful runs of the last 7 days, from pull requests and pushes to `main`. It appends median, p90 and maximum per workflow and for the jobs of `CI` to `data/ci-durations.jsonl` on the `benchmarks` branch. A workflow with at least 5 runs and a p90 above 10 minutes opens or updates an issue. To see the current numbers:

```sh
GITHUB_TOKEN=$(gh auth token) go run ./cmd/ciduration
```

`go run` turns every failure into exit 1, so exit 1 can also be an API or token error; build the binary (`go build ./cmd/ciduration`) to tell them apart: 1 is over the budget, 2 an error. The budget is not a check on pull requests, because shared runners vary by 10 to 30%.

Read the maximum with care. GitHub's timestamps can be wrong: on 2026-11-01 at 08:00 UTC, jobs running at that moment reported an end 60 minutes late, so a job of a few seconds shows as an hour. The p90 and the budget aren't affected by a single run like that; to check one, compare the job's end with its step times.

## Accessibility

glsec aims to be usable with assistive technology; see [ACCESSIBILITY.md](ACCESSIBILITY.md). When you change how output is presented, keep the severity in the text (never color alone), keep `NO_COLOR` / `--no-color` and the non-terminal default working, and keep the structured formats (`json`, `sarif`, `codeclimate`, `junit`, `gitlab-sast`) complete. `internal/output` has guard tests for these. For a website change, run the site's accessibility check.
