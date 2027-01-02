// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"testing"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
)

func findings044(t *testing.T, yaml string) []finding.Finding {
	t.Helper()
	doc, err := parser.Parse([]byte(yaml), "test.yml")
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	return GL044.Check(doc.Root, "test.yml")
}

func TestGL044_MRTriggerWithSHACheckout(t *testing.T) {
	f := findings044(t, `
security-scan:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - git checkout $CI_MERGE_REQUEST_SOURCE_BRANCH_SHA
    - ./scan.sh
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(f))
	}
	if f[0].Severity != finding.Warn {
		t.Errorf("expected Warn severity")
	}
}

func TestGL044_OnlyMergeRequestsWithSHACheckout(t *testing.T) {
	f := findings044(t, `
scan:
  only:
    - merge_requests
  script:
    - git checkout $CI_MERGE_REQUEST_SOURCE_BRANCH_SHA
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding via only: syntax, got %d", len(f))
	}
}

func TestGL044_SHAInBeforeScript(t *testing.T) {
	f := findings044(t, `
scan:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  before_script:
    - git fetch origin $CI_MERGE_REQUEST_SOURCE_BRANCH_SHA
    - git checkout FETCH_HEAD
  script:
    - ./analyze.sh
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for SHA in before_script, got %d", len(f))
	}
}

func TestGL044_SHAInImage(t *testing.T) {
	f := findings044(t, `
scan:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  image: myregistry/myapp:$CI_MERGE_REQUEST_SOURCE_BRANCH_SHA
  script:
    - ./scan.sh
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for SHA in image, got %d", len(f))
	}
}

func TestGL044_NoMRTriggerNoFinding(t *testing.T) {
	f := findings044(t, `
scan:
  rules:
    - if: $CI_COMMIT_BRANCH == "main"
  script:
    - git checkout $CI_MERGE_REQUEST_SOURCE_BRANCH_SHA
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings without MR trigger, got %d", len(f))
	}
}

func TestGL044_MRTriggerNoSHANoFinding(t *testing.T) {
	f := findings044(t, `
test:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - npm test
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings without SHA reference, got %d", len(f))
	}
}

func TestGL044_MRTriggerBranchNameNotCheckedOutNoFinding(t *testing.T) {
	// The source branch name is referenced but not checked out, so nothing runs.
	f := findings044(t, `
test:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - echo "Branch is $CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings for branch name only (not checked out), got %d", len(f))
	}
}

func TestGL044_BranchNameCheckout(t *testing.T) {
	for _, line := range []string{
		`git checkout "$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"`,
		`git checkout origin/${CI_MERGE_REQUEST_SOURCE_BRANCH_NAME}`,
		`git switch --detach ${CI_MERGE_REQUEST_SOURCE_BRANCH_NAME}`,
		`git reset --hard "$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"`,
	} {
		f := findings044(t, `
test:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - `+line+`
    - make build
`)
		if len(f) != 1 {
			t.Errorf("%s: got %d findings, want 1", line, len(f))
		}
	}
}

func TestGL044_BranchNameFetchThenFetchHead(t *testing.T) {
	f := findings044(t, `
test:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  before_script:
    - git fetch --prune origin "$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"
    - git checkout --quiet -f FETCH_HEAD
  script:
    - go test ./...
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for NAME fetch + checkout FETCH_HEAD, got %d: %v", len(f), f)
	}
}

func TestGL044_TargetBranchNotFlagged(t *testing.T) {
	// The target branch is not attacker-controlled: fetching it repoints
	// FETCH_HEAD, and a checkout of the target must not be reported.
	f := findings044(t, `
test:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - git fetch origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - git checkout "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - git checkout FETCH_HEAD
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings for target-branch checkout, got %d: %v", len(f), f)
	}
}

func TestGL044_SameProjectGuardNoFinding(t *testing.T) {
	// Confined to same-project MRs (not forks), so the source is not
	// attacker-controlled — even though it checks out the source branch.
	for _, guard := range []string{
		`$CI_PIPELINE_SOURCE == "merge_request_event" && $CI_MERGE_REQUEST_SOURCE_PROJECT_PATH == $CI_MERGE_REQUEST_PROJECT_PATH`,
		`$CI_PIPELINE_SOURCE == "merge_request_event" && $CI_MERGE_REQUEST_SOURCE_PROJECT_ID == $CI_PROJECT_ID`,
	} {
		f := findings044(t, `
auto-format:
  rules:
    - if: '`+guard+`'
  script:
    - git checkout "$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"
    - make format
`)
		if len(f) != 0 {
			t.Errorf("guard %q: got %d findings, want 0", guard, len(f))
		}
	}
}

func TestGL044_SameProjectGuardOnNeverRuleStillFlagged(t *testing.T) {
	// A `when: never` rule carrying the guard excludes same-project MRs and
	// leaves forks reachable — the dangerous inverse — so it must still fire.
	f := findings044(t, `
test:
  rules:
    - if: '$CI_MERGE_REQUEST_SOURCE_PROJECT_PATH == $CI_MERGE_REQUEST_PROJECT_PATH'
      when: never
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
  script:
    - git checkout "$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"
    - make build
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding (never-rule guard does not make it safe), got %d: %v", len(f), f)
	}
}

func TestGL044_NoRulesNoFinding(t *testing.T) {
	f := findings044(t, `
build:
  script:
    - make build
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings for job with no rules, got %d", len(f))
	}
}

func TestGL044_JobNameInFinding(t *testing.T) {
	f := findings044(t, `
security-scan:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - git checkout $CI_MERGE_REQUEST_SOURCE_BRANCH_SHA
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(f))
	}
	if f[0].Job != "security-scan" {
		t.Errorf("expected job name 'security-scan', got %q", f[0].Job)
	}
}

func TestGL044_PowerShellEnvForm(t *testing.T) {
	f := findings044(t, `
test:
  tags: [windows]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - git fetch origin $env:CI_MERGE_REQUEST_SOURCE_BRANCH_SHA
    - git checkout $env:CI_MERGE_REQUEST_SOURCE_BRANCH_SHA
`)
	if len(f) != 1 || f[0].Line != 8 {
		t.Fatalf("expected 1 finding on the checkout for PowerShell $env:CI_MERGE_REQUEST_SOURCE_BRANCH_SHA, got %d: %v", len(f), f)
	}
}

func TestGL044_PowerShellBraceEnvForm(t *testing.T) {
	f := findings044(t, `
test:
  tags: [windows]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - git checkout ${env:CI_MERGE_REQUEST_SOURCE_BRANCH_SHA}
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for PowerShell ${env:CI_MERGE_REQUEST_SOURCE_BRANCH_SHA}, got %d: %v", len(f), f)
	}
}

func TestGL044_PowerShellMixedCaseEnvForm(t *testing.T) {
	f := findings044(t, `
test:
  tags: [windows]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - git checkout $Env:CI_MERGE_REQUEST_SOURCE_BRANCH_SHA
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for mixed case $Env:CI_MERGE_REQUEST_SOURCE_BRANCH_SHA, got %d: %v", len(f), f)
	}
}

func TestGL044_PosixLowercaseNoFinding(t *testing.T) {
	f := findings044(t, `
test:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - git checkout $ci_merge_request_source_branch_sha
`)
	if len(f) != 0 {
		t.Errorf("expected no findings for lowercase POSIX $ci_merge_request_source_branch_sha, got %d: %v", len(f), f)
	}
}

func TestGL044_CurlyBraceSyntax(t *testing.T) {
	f := findings044(t, `
scan:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - git checkout ${CI_MERGE_REQUEST_SOURCE_BRANCH_SHA}
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for ${VAR} syntax, got %d", len(f))
	}
}

// Reading history with the SHA checks out nothing (#980).
func TestGL044_HistoryOnly(t *testing.T) {
	for _, line := range []string{
		`git log "$CI_MERGE_REQUEST_DIFF_BASE_SHA..$CI_MERGE_REQUEST_SOURCE_BRANCH_SHA"`,
		`git rev-list --count $CI_MERGE_REQUEST_TARGET_BRANCH_SHA..$CI_MERGE_REQUEST_SOURCE_BRANCH_SHA`,
		`commitlint --from "$CI_MERGE_REQUEST_DIFF_BASE_SHA" --to "$CI_MERGE_REQUEST_SOURCE_BRANCH_SHA"`,
		`git diff --name-only $CI_MERGE_REQUEST_DIFF_BASE_SHA $CI_MERGE_REQUEST_SOURCE_BRANCH_SHA`,
		`git fetch origin $CI_MERGE_REQUEST_SOURCE_BRANCH_SHA`,
		`echo "testing ${CI_MERGE_REQUEST_SOURCE_BRANCH_SHA:-$CI_COMMIT_SHA}"`,
	} {
		f := findings044(t, "lint:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n  script:\n    - '"+line+"'\n")
		if len(f) != 0 {
			t.Errorf("%s: got %v, want no finding", line, f)
		}
	}
	for _, line := range []string{
		`git checkout "$CI_MERGE_REQUEST_SOURCE_BRANCH_SHA"`,
		`git -C src switch --detach $CI_MERGE_REQUEST_SOURCE_BRANCH_SHA`,
		`git reset --hard ${CI_MERGE_REQUEST_SOURCE_BRANCH_SHA}`,
		`git worktree add ../mr $CI_MERGE_REQUEST_SOURCE_BRANCH_SHA`,
	} {
		f := findings044(t, "lint:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n  script:\n    - '"+line+"'\n")
		if len(f) != 1 {
			t.Errorf("%s: got %v, want one finding", line, f)
		}
	}
}

// xargs runs the checkout with the words it reads as arguments; the checkout
// itself is what GL044 reports (#1693).
func TestGL044_XargsCheckout(t *testing.T) {
	for _, tc := range []struct {
		line string
		want int
	}{
		{`xargs git checkout FETCH_HEAD -- < /tmp/mr-files.txt`, 1},
		{`xargs -r git checkout FETCH_HEAD -- < /tmp/mr-files.txt`, 1},
		{`cat /tmp/mr-files.txt | xargs -n 1 git checkout FETCH_HEAD --`, 1},
		{`echo scripts | xargs git checkout "$CI_MERGE_REQUEST_SOURCE_BRANCH_SHA" --`, 1},
		{`git diff --name-only FETCH_HEAD | xargs -I{} git checkout FETCH_HEAD -- {}`, 1},
		{`xargs git checkout "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" -- < /tmp/mr-files.txt`, 0},
		{`xargs git log --oneline < /tmp/mr-files.txt`, 0},
	} {
		t.Run(tc.line, func(t *testing.T) {
			f := findings044(t, `
metadata:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - git fetch origin "$CI_MERGE_REQUEST_SOURCE_BRANCH_SHA"
    - `+tc.line+`
    - python3 scripts/metadata.py
`)
			if len(f) != tc.want {
				t.Fatalf("expected %d findings, got %d", tc.want, len(f))
			}
		})
	}
}

// A job that fetches its own HEAD checks out nothing from the merge request,
// even through xargs (#1693).
func TestGL044_XargsOwnHeadNotFlagged(t *testing.T) {
	f := findings044(t, `
test:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - git fetch "$PWD" HEAD && ( git diff --name-only FETCH_HEAD | xargs git checkout -f FETCH_HEAD ) && make
`)
	if len(f) != 0 {
		t.Fatalf("expected no finding, got %d", len(f))
	}
}

func TestGL044_XargsWithoutMRTriggerNotFlagged(t *testing.T) {
	f := findings044(t, `
build:
  script:
    - git fetch origin "$CI_MERGE_REQUEST_SOURCE_BRANCH_SHA"
    - xargs git checkout FETCH_HEAD -- < /tmp/mr-files.txt
`)
	if len(f) != 0 {
		t.Fatalf("expected no finding, got %d", len(f))
	}
}
