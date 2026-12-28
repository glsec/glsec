// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"slices"
	"strings"
	"testing"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
)

func findings026(t *testing.T, yaml string) []finding.Finding {
	t.Helper()
	doc, err := parser.Parse([]byte(yaml), "test.yml")
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	return GL026.Check(doc.Root, "test.yml")
}

const sha40 = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"

func TestGL026_CloneWithMutableBranch(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git clone --branch main https://github.com/org/tools.git
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(f))
	}
	if f[0].Severity != finding.Warn {
		t.Errorf("expected Warn, got %s", f[0].Severity)
	}
}

func TestGL026_CloneWithMutableTag(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git clone --depth 1 --branch v2.3 https://github.com/org/lib.git
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for mutable tag, got %d", len(f))
	}
}

func TestGL026_CloneBranchEqualsForm(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git clone --branch=main https://github.com/org/tools.git
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for --branch=main, got %d", len(f))
	}
	if f[0].Message == "" {
		t.Error("expected non-empty message")
	}
}

func TestGL026_CloneBranchEqualsWithSHA_NoFinding(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git clone --branch=`+sha40+` https://github.com/org/lib.git
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for --branch=<sha>, got %d", len(f))
	}
}

func TestGL026_CloneWithBranchFlagShortForm(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git clone -b develop https://github.com/org/lib.git
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for -b develop, got %d", len(f))
	}
}

func TestGL026_CloneBareNoSHACheckout(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git clone https://github.com/org/shared-scripts.git
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for bare clone without SHA checkout, got %d", len(f))
	}
}

func TestGL026_CloneBareWithSHACheckout_NoFinding(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git clone https://github.com/org/shared-scripts.git
    - git -C shared-scripts checkout `+sha40+`
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for bare clone paired with SHA checkout, got %d", len(f))
	}
}

func TestGL026_CloneWithSHABranch_NoFinding(t *testing.T) {
	// --branch accepts tag names but not SHAs in practice; if someone passes
	// a SHA-shaped string we treat it as safe.
	f := findings026(t, `
build:
  script:
    - git clone --branch `+sha40+` https://github.com/org/lib.git
`)
	if len(f) != 0 {
		t.Errorf("expected no finding when --branch value is a SHA, got %d", len(f))
	}
}

func TestGL026_CheckoutMutableBranch(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git clone https://github.com/org/lib.git
    - git checkout main
`)
	// The bare clone and the checkout of the mutable branch are both reported.
	if len(f) != 2 {
		t.Fatalf("expected 2 findings for a bare clone and checkout of mutable branch, got %d", len(f))
	}
}

// Checking out a branch of the project's own repository (no third-party clone
// earlier in the job) brings in no third-party code (#1098).
func TestGL026_CheckoutOwnRepository_NoFinding(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git checkout main
    - git checkout develop
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for checkout of the own repository, got %d", len(f))
	}
}

func TestGL026_CheckoutBeforeThirdPartyClone_NoFinding(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git checkout main
    - git clone --branch `+sha40+` https://github.com/org/lib.git
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for checkout that precedes the third-party clone, got %d", len(f))
	}
}

func TestGL026_CheckoutAfterThirdPartyClone(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git clone --branch `+sha40+` https://github.com/org/lib.git
    - git checkout main
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for checkout after third-party clone, got %d", len(f))
	}
}

func TestGL026_CheckoutSHA_NoFinding(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git checkout `+sha40+`
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for SHA-pinned checkout, got %d", len(f))
	}
}

func TestGL026_CheckoutCreateBranch_NoFinding(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git checkout -b new-feature
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for branch creation with -b, got %d", len(f))
	}
}

func TestGL026_GitCWithSHACheckout_NoFinding(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git clone https://github.com/org/tools.git
    - git -C tools checkout `+sha40+`
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for git -C checkout with SHA, got %d", len(f))
	}
}

func TestGL026_NoBranchFlagWithMutableBranchClone(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git clone --branch main https://github.com/org/tools.git
    - git clone https://github.com/org/other.git
    - git -C other checkout `+sha40+`
`)
	// Only the --branch main clone should be flagged; bare clone has SHA checkout.
	if len(f) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(f))
	}
}

func TestGL026_NoGitCommands_NoFinding(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - go build ./...
    - go test ./...
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for non-git script, got %d", len(f))
	}
}

func TestGL026_LineNumber(t *testing.T) {
	f := findings026(t, `
build:
  script:
    - git clone --branch main https://github.com/org/tools.git
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding")
	}
	if f[0].Line == 0 {
		t.Error("expected non-zero line number")
	}
}

// Checking out the project's own branch, or cloning the local repository,
// brings in no third-party code (#984).
func TestGL026_OwnRepository(t *testing.T) {
	for _, tc := range []struct {
		line string
		want int
	}{
		{`git fetch origin && git checkout $CI_DEFAULT_BRANCH`, 0},
		{`git checkout "${CI_COMMIT_REF_NAME}"`, 0},
		{`git checkout origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, 0},
		{`git clone -b 1.0 . copy`, 0},
		{`git clone --branch main "$CI_PROJECT_DIR" /tmp/copy`, 0},
		{`git clone --depth 1 --branch "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" "$CI_REPOSITORY_URL" /tmp/base`, 0},
		{`git clone "$CI_PROJECT_URL.git" copy`, 0},
		{`git clone ${CI_PROJECT_URL} copy`, 0},
		{`git clone "$CI_PROJECT_PATH".git -b "$CI_COMMIT_REF_NAME"`, 0},
		{`git clone https://gitlab.com/${CI_PROJECT_PATH} /tmp/proj`, 0},
		{`git clone "$CI_SERVER_URL/$CI_PROJECT_PATH.git" copy`, 0},
		{`git clone "git@$CI_SERVER_HOST:$CI_PROJECT_PATH.git" copy`, 0},
		{`git clone "https://gitlab-ci-token:${CI_JOB_TOKEN}@${CI_SERVER_HOST}/${CI_PROJECT_PATH}.git" copy`, 0},
		{`git clone "ssh://git@$CI_SERVER_SHELL_SSH_HOST:$CI_SERVER_SHELL_SSH_PORT/$CI_PROJECT_PATH.git" copy`, 0},
		{`git clone "https://$CI_SERVER_FQDN:8443/$CI_PROJECT_PATH" copy`, 0},
		{`git clone "https://$CI_SERVER_HOST/$CI_PROJECT_NAMESPACE/tools.git"`, 1},
		{`git clone "$CI_PROJECT_URL-wiki.git"`, 1},
		{`git clone "https://evil.example/$CI_PROJECT_PATH.git"`, 1},
		{`git -C vendor/lib checkout $CI_DEFAULT_BRANCH`, 0},
		{`git clone --branch main https://github.com/org/tools.git`, 1},
	} {
		doc, err := parser.Parse([]byte("job:\n  script:\n    - '"+tc.line+"'\n"), "test.yml")
		if err != nil {
			t.Fatal(err)
		}
		if got := len(GL026.Check(doc.Root, "test.yml")); got != tc.want {
			t.Errorf("%s: got %d findings, want %d", tc.line, got, tc.want)
		}
	}
	// A quoted ref is named once quoted in the message.
	doc, err := parser.Parse([]byte("job:\n  script:\n    - 'git clone --branch \"$BRANCH\" https://example.com/lib.git'\n"), "test.yml")
	if err != nil {
		t.Fatal(err)
	}
	if f := GL026.Check(doc.Root, "test.yml"); len(f) != 1 || !strings.Contains(f[0].Message, `ref "$BRANCH"`) {
		t.Errorf("got %v, want the ref quoted once", f)
	}
}

func TestLocalCloneSource_NoSource(t *testing.T) {
	if localCloneSource([]string{"git", "clone", "--depth", "1"}) {
		t.Error("a clone without a source isn't a local clone")
	}
}

// A clone pinned afterwards by fetching a commit SHA, or by switch/reset to
// one, is not reported; checking out FETCH_HEAD after such a fetch isn't
// either (#1048).
func TestGL026_PinnedAfterClone(t *testing.T) {
	const clone = "    - git clone --depth 1 https://example.com/org/lib.git lib\n"
	for _, tc := range []struct {
		name  string
		lines string
		want  int
	}{
		{"fetch sha, checkout FETCH_HEAD", clone + "    - git -C lib fetch --depth 1 origin " + sha40 + "\n    - git -C lib checkout FETCH_HEAD\n", 0},
		{"fetch sha, reset FETCH_HEAD", clone + "    - cd lib && git fetch origin " + sha40 + " && git reset --hard FETCH_HEAD\n", 0},
		{"fetch sha variable", clone + "    - git -C lib fetch origin $CI_COMMIT_SHA\n    - git -C lib checkout --force FETCH_HEAD\n", 0},
		{"checkout $SHA after bare clone", "    - git clone \"$REPO\"\n    - git -C \"$DRIVER\" checkout \"$SHA\"\n", 0},
		{"switch --detach sha", clone + "    - git -C lib switch --detach " + sha40 + "\n", 0},
		{"reset --hard sha", clone + "    - git -C lib reset --hard " + sha40 + "\n", 0},
		{"fetch branch, checkout FETCH_HEAD", clone + "    - git -C lib fetch origin main\n    - git -C lib checkout FETCH_HEAD\n", 2},
		{"FETCH_HEAD without a fetch", "    - git checkout FETCH_HEAD\n", 1},
		{"short sha", clone + "    - git -C lib reset --hard " + sha40[:12] + "\n", 1},
		{"sha in a comment word", clone + "    - echo pinned " + sha40 + "\n", 1},
	} {
		if got := len(findings026(t, "job:\n  script:\n"+tc.lines)); got != tc.want {
			t.Errorf("%s: got %d findings, want %d", tc.name, got, tc.want)
		}
	}
}

func TestPinsCommit(t *testing.T) {
	for _, tc := range []struct {
		words []string
		want  bool
	}{
		{[]string{"git", "fetch", "origin", sha40}, true},
		{[]string{"git", "-C", "lib", "switch", "--detach", sha40}, true},
		{[]string{"git", "log", sha40}, false},
		{[]string{"git", "fetch", "origin", sha40 + "0"}, false},
		{[]string{"git"}, false},
		{[]string{"curl", sha40}, false},
	} {
		if got := pinsCommit(tc.words); got != tc.want {
			t.Errorf("%v: got %v, want %v", tc.words, got, tc.want)
		}
	}
}

// A mirror or migration job copies the moving source to another remote on
// purpose, so its clone is not an unpinned build checkout (#1441).
func TestGL026_MirrorJobs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		script string
		want   int
	}{
		{"push --mirror after a bare clone", `
    - git clone --bare https://$SOURCE repo
    - cd repo && git push --mirror https://$TARGET`, 0},
		{"push --force to another URL", `
    - git clone https://${SOURCE} clone
    - cd clone && git push --force https://${TARGET}`, 0},
		{"push --all to a named remote on one line", `
    - git clone https://github.com/org/src.git && cd src && git remote add dest "$DEST" && git push --all dest`, 0},
		{"mutable --branch clone in a mirror job", `
    - git clone --branch main https://github.com/org/src.git
    - cd src && git push --force-with-lease "$TARGET_URL" main`, 0},
		{"push option value is not the remote", `
    - git clone https://github.com/org/src.git
    - cd src && git push -o ci.skip --force origin main`, 1},
		{"plain build checkout still flagged", `
    - git clone https://github.com/org/tools.git
    - make -C tools`, 1},
		{"plain push to another remote is not a mirror", `
    - git clone https://github.com/org/tools.git
    - cd tools && make && git push https://$TARGET HEAD:release`, 1},
		{"forced push back to origin is not a mirror", `
    - git clone https://github.com/org/tools.git
    - cd tools && make && git push --force origin HEAD:release`, 1},
		{"a mirror job still reports a later mutable checkout", `
    - git clone https://github.com/org/src.git
    - cd src && git checkout develop
    - git push --mirror https://$TARGET`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := findings026(t, "job:\n  script:"+tc.script+"\n")
			if len(f) != tc.want {
				t.Fatalf("got %d findings, want %d: %+v", len(f), tc.want, f)
			}
		})
	}
}

// A clone is a git clone command, not git and clone anywhere in the item
// (#1662).
func TestGL026_ClonePerCommand(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		lines        []int
	}{
		{"git and clone in comments", "|\n      # Write git config to the file so the helper\n      # expands the token at clone time\n      true", nil},
		{"git and clone on different lines", "|\n      echo \"updating the git\"\n      ./clone-all.sh", nil},
		{"git in text, clone script", `echo "git is fast" && ./clone.sh`, nil},
		{"bare clone", "git clone https://example.com/dep.git", []int{3}},
		{"clone with -C and -c", "git -C /tmp -c http.sslVerify=true clone https://example.com/dep.git", []int{3}},
		{"sudo clone", "sudo git clone https://example.com/dep.git", []int{3}},
		{"clone after &&", "cd /tmp && git clone https://example.com/dep.git", []int{3}},
		{"clone on a continued line", "|\n      git clone \\\n        https://example.com/dep.git", []int{4}},
		{"clone on the second line of a block", "|\n      cd /tmp\n      git clone https://example.com/dep.git", []int{5}},
		{"mutable -b ref", "git clone -b main https://example.com/dep.git", []int{3}},
		{"-b of another command doesn't count", "|\n      git clone https://example.com/dep.git\n      grep -b x file", []int{4}},
		{"clone in bash -c", `bash -c "git clone https://example.com/dep.git"`, []int{3}},
		{"own repository", "git clone $CI_REPOSITORY_URL copy", nil},
		{"copy of a repository in a mktemp directory", "|\n      tmpdir=$(mktemp --directory)\n      mkdir \"$tmpdir/repo\"\n      git clone \"$tmpdir/repo\" \"$tmpdir/src\"", nil},
		{"absolute local path", "git clone --depth 1 /cache/repos/dep.git dep", nil},
		{"file URL", "git clone file:///srv/mirror/dep.git", nil},
		{"variable directory not from mktemp", "git clone \"$MIRROR/dep.git\" dep", []int{3}},
		{"another variable than the mktemp one", "|\n      d=$(mktemp -d)\n      git clone \"$MIRROR/dep.git\" \"$d/dep\"", []int{5}},
		{"clone without a source", "git clone --depth 1", []int{3}},
		{"source after a --filter value", "git clone --filter tree:0 https://example.com/dep.git", []int{3}},
		{"clone in a PowerShell block", `if (-not (Test-Path "$VCPKG_ROOT")) { git clone --depth=1 https://github.com/microsoft/vcpkg.git $VCPKG_ROOT ; & "$VCPKG_ROOT\bootstrap-vcpkg.bat" }`, []int{3}},
		{"clone in echo text", `echo "$ git clone https://example.com/dep.git (simulated)"`, nil},
		{"clone after a retry wrapper", "retry git clone https://example.com/dep.git", []int{3}},
		{"clone in docker exec bash -c", `docker exec --tty c /bin/bash -c "cd / && git clone https://example.com/dep.git && make"`, []int{3}},
		{"clone over ssh", `ssh host "cd /tmp && git clone https://example.com/dep.git"`, []int{3}},
		{"clone printed by printf", `printf '%s\n' "git clone https://example.com/dep.git"`, nil},
		{"clone script named git-clone", "tests/_scripts/git-clone.sh sports", nil},
		{"assignment only", "CLONE_DIR=clone", nil},
		{"git config of a clone setting", "git config --global clone.defaultRemoteName upstream", nil},
		{"two bare clones in one item", "git clone https://example.com/a.git a || git clone https://example.com/b.git a", []int{3}},
		{"assignment of a clone command", `CMD="git clone https://example.com/dep.git"`, nil},
		{"second clone of a fallback", "git clone -b $REF https://example.com/a.git a || git clone https://example.com/b.git a", []int{3, 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := findings026(t, "job:\n  script:\n    - "+tc.script+"\n")
			var got []int
			for _, x := range f {
				got = append(got, x.Line)
			}
			if !slices.Equal(got, tc.lines) {
				t.Fatalf("lines %v, want %v: %+v", got, tc.lines, f)
			}
			if tc.name == "-b of another command doesn't count" && !strings.Contains(f[0].Message, "without --branch") {
				t.Errorf("message %q, want the bare-clone form", f[0].Message)
			}
		})
	}
}

// A --no-checkout clone checks out nothing; what the job checks out later
// decides (#1664).
func TestGL026_NoCheckoutClone(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		msgs         []string
	}{
		{"no-checkout then submodule update", "|\n      git clone --no-checkout --filter=blob:none https://example.com/bench.git bench\n      git submodule absorbgitdirs bench\n      git submodule update --init bench", nil},
		{"-n", "git clone -n https://example.com/bench.git bench", nil},
		{"no-checkout then a branch checkout", "|\n      git clone --no-checkout https://example.com/dep.git dep\n      git -C dep checkout main", []string{"git checkout uses a mutable ref"}},
		{"no-checkout with a mutable -b", "git clone -b main --no-checkout https://example.com/dep.git", []string{"git clone uses mutable ref \"main\""}},
		{"plain clone", "git clone https://example.com/dep.git", []string{"git clone without --branch"}},
		{"no-checkout then sparse checkout", "|\n      git clone --depth=1 https://example.com/lib --no-checkout ./src\n      cd ./src\n      git sparse-checkout set doc/images", []string{"git clone without --branch"}},
		{"no-checkout then checkout without a ref", "|\n      git clone -n https://example.com/dep.git dep\n      cd dep\n      git checkout", []string{"git clone without --branch"}},
		{"no-checkout, sparse checkout, then a SHA", "|\n      git clone --no-checkout https://example.com/dep.git dep\n      git -C dep sparse-checkout set src\n      git -C dep checkout 0123456789abcdef0123456789abcdef01234567", nil},
		{"no-checkout, sparse checkout, submodule update", "|\n      git clone --no-checkout --depth=1 $(git config submodule.bench.url) bench\n      git submodule absorbgitdirs bench\n      git -C bench sparse-checkout set --no-cone '/*'\n      git submodule update --force --depth 50 bench", nil},
		{"two no-checkout clones, then a sparse checkout", "|\n      git clone -n https://example.com/a.git a\n      git clone -n https://example.com/b.git b\n      git -C b sparse-checkout set src", []string{"git clone without --branch"}},
		{"git checkout -- path is not a HEAD checkout", "|\n      git clone --no-checkout https://example.com/dep.git dep\n      git -C dep checkout -- README.md", nil},
		{"no-checkout in its own item, sparse checkout later", "git clone --no-checkout https://example.com/dep.git dep\n    - git -C dep sparse-checkout init --cone", []string{"git clone without --branch"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := findings026(t, "job:\n  script:\n    - "+tc.script+"\n")
			if len(f) != len(tc.msgs) {
				t.Fatalf("got %d findings, want %d: %+v", len(f), len(tc.msgs), f)
			}
			for i, m := range tc.msgs {
				if !strings.HasPrefix(f[i].Message, m) {
					t.Errorf("finding %d = %q, want %q…", i, f[i].Message, m)
				}
			}
		})
	}
}

// A checkout of the commit the project records for a submodule path pins the
// clone (#1663).
func TestGL026_GitlinkSHA(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		want         int
	}{
		{"rev-parse HEAD:path", "git clone https://example.com/dep.git dep\n    - DEP_SHA=\"$(git rev-parse HEAD:dep)\"\n    - git -C dep checkout --quiet \"$DEP_SHA\"", 0},
		{"rev-parse CI_COMMIT_SHA:path, braces", "git clone https://example.com/dep.git dep\n    - DEP=$(git rev-parse --verify ${CI_COMMIT_SHA}:vendor/dep)\n    - cd dep && git checkout ${DEP}", 0},
		{"assignment in the same block", "|\n      git clone https://example.com/dep.git dep\n      DEP_SHA=$(git rev-parse HEAD:dep)\n      git -C dep checkout \"$DEP_SHA\"", 0},
		{"two submodule commits", "git clone https://example.com/a.git a\n    - git clone https://example.com/b.git b\n    - A=$(git rev-parse HEAD:a); B=$(git rev-parse HEAD:b)\n    - git -C a checkout \"$A\"\n    - git -C b checkout \"$B\"", 0},
		{"unknown variable", "git clone https://example.com/dep.git dep\n    - git -C dep checkout --quiet \"$DEP_REF\"", 2},
		{"rev-parse of a branch", "git clone https://example.com/dep.git dep\n    - DEP_SHA=$(git -C dep rev-parse origin/main)\n    - git -C dep checkout \"$DEP_SHA\"", 2},
		{"rev-parse HEAD in the clone", "git clone https://example.com/dep.git dep\n    - DEP_SHA=$(git -C dep rev-parse HEAD:sub)\n    - git -C dep checkout \"$DEP_SHA\"", 2},
		{"rev-parse HEAD without a path", "git clone https://example.com/dep.git dep\n    - DEP_SHA=$(git rev-parse HEAD)\n    - git -C dep checkout \"$DEP_SHA\"", 2},
		{"checkout of another variable", "git clone https://example.com/dep.git dep\n    - DEP_SHA=$(git rev-parse HEAD:dep)\n    - git -C dep checkout \"$OTHER\"", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := findings026(t, "job:\n  script:\n    - "+tc.script+"\n")
			if len(f) != tc.want {
				t.Fatalf("got %d findings, want %d: %+v", len(f), tc.want, f)
			}
		})
	}
}
