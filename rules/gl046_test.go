// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"testing"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
)

func findings046(t *testing.T, yaml string) []finding.Finding {
	t.Helper()
	doc, err := parser.Parse([]byte(yaml), "test.yml")
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	return GL046.Check(doc.Root, "test.yml")
}

// A cache key derived from a user-controlled variable is flagged only together
// with unprotect: true; without it protected and unprotected caches live in
// separate namespaces, so a branch name can't steer the key (#1105).
func TestGL046_RefKeyWithoutUnprotectSilent(t *testing.T) {
	for _, body := range []string{
		"key: $CI_COMMIT_REF_NAME\n    paths: [node_modules/]",
		"key: $CI_COMMIT_REF_SLUG\n    paths: [.cache/]",
		"key: \"$CI_COMMIT_BRANCH-node\"\n    paths: [node_modules/]",
		"key: $CI_MERGE_REQUEST_SOURCE_BRANCH_NAME\n    paths: [node_modules/]",
		"key:\n      files: [package-lock.json]\n      prefix: $CI_COMMIT_REF_NAME\n    paths: [node_modules/]",
	} {
		f := findings046(t, "build:\n  cache:\n    "+body+"\n  script: [make]\n")
		if len(f) != 0 {
			t.Errorf("%s: expected no finding without unprotect, got %d", body, len(f))
		}
	}
}

// Under unprotect: true, a protected-ref-only job that restores a steerable key
// is still flagged — an unprotected pipeline can pre-fill the shared slot it
// reads. (A non-protected-only job's unprotect: true is caught generically by
// TestGL046_Unprotect, regardless of the key.)
func TestGL046_RefKeyWithUnprotect(t *testing.T) {
	f := findings046(t, `
warm-cache:
  rules:
    - if: $CI_COMMIT_REF_PROTECTED == "true"
  cache:
    key: $CI_COMMIT_REF_SLUG
    unprotect: true
    paths: [.cache/]
  script: [make]
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for a steerable key under unprotect, got %d", len(f))
	}
	if f[0].Severity != finding.Warn {
		t.Errorf("expected Warn severity, got %s", f[0].Severity)
	}
}

func TestGL046_ChatAndReleaseCacheKeys(t *testing.T) {
	for _, v := range []string{"CHAT_INPUT", "CI_RELEASE_NAME"} {
		t.Run(v, func(t *testing.T) {
			yaml := "job:\n  rules:\n    - if: $CI_COMMIT_REF_PROTECTED == \"true\"\n  cache:\n    key: $" + v + "\n    unprotect: true\n    paths: [.cache/]\n  script: [make]\n"
			if f := findings046(t, yaml); len(f) != 1 || f[0].Severity != finding.Warn {
				t.Errorf("expected a warning for a shared user-controlled cache key, got %v", f)
			}
		})
	}
}

// The job runs only on protected refs, so only the key can make GL046 report it.
func TestGL046_FilesOnlyKeyNoFinding(t *testing.T) {
	f := findings046(t, `
build:
  rules:
    - if: $CI_COMMIT_REF_PROTECTED == "true"
  cache:
    key:
      files:
        - package-lock.json
    unprotect: true
    paths: [node_modules/]
  script: [npm ci]
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings for files-only key, got %d", len(f))
	}
}

// The job runs only on protected refs, so only the key can make GL046 report it.
func TestGL046_StaticKeyNoFinding(t *testing.T) {
	f := findings046(t, `
build:
  rules:
    - if: $CI_COMMIT_REF_PROTECTED == "true"
  cache:
    key: "node-modules-v1"
    unprotect: true
    paths: [node_modules/]
  script: [npm ci]
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings for static key, got %d", len(f))
	}
}

func TestGL046_DefaultBlockWithoutUnprotectSilent(t *testing.T) {
	f := findings046(t, `
default:
  cache:
    key: $CI_COMMIT_REF_NAME
    paths: [.cache/]

build:
  script: [make]
`)
	if len(f) != 0 {
		t.Fatalf("expected no finding for a default cache key without unprotect, got %d", len(f))
	}
}

func TestGL046_NoCacheNoFinding(t *testing.T) {
	f := findings046(t, `
build:
  script: [npm ci, npm run build]
`)
	if len(f) != 0 {
		t.Fatalf("expected no findings without cache block, got %d", len(f))
	}
}

func TestGL046_JobNameInFinding(t *testing.T) {
	f := findings046(t, `
my-build-job:
  cache:
    key: deps
    unprotect: true
    paths: [vendor/]
  script: [npm ci]
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding")
	}
	if f[0].Job != "my-build-job" {
		t.Errorf("expected job name 'my-build-job', got %q", f[0].Job)
	}
}

func TestGL046_Unprotect(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want []finding.Severity
	}{
		{"default policy writes", `
build:
  cache:
    key: deps
    unprotect: true
    paths: [vendor/]
  script: [make]
`, []finding.Severity{finding.Warn}},
		{"push policy", `
warm:
  cache:
    key: deps
    unprotect: true
    policy: push
    paths: [vendor/]
  script: [make]
`, []finding.Severity{finding.Warn}},
		{"variable policy", `
build:
  cache:
    key: deps
    unprotect: true
    policy: $CACHE_POLICY
    paths: [vendor/]
  script: [make]
`, []finding.Severity{finding.Warn}},
		{"pull policy only reads", `
test:
  cache:
    key: deps
    unprotect: true
    policy: pull
    paths: [vendor/]
  script: [make]
`, nil},
		{"unprotect false", `
build:
  cache:
    key: deps
    unprotect: false
    paths: [vendor/]
  script: [make]
`, nil},
		{"deploy job is error", `
deploy:
  environment: production
  cache:
    key: deps
    unprotect: true
    paths: [vendor/]
  script: [./deploy.sh]
`, []finding.Severity{finding.Error}},
		{"merge request job is error", `
build:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  cache:
    key: deps
    unprotect: true
    paths: [vendor/]
  script: [make]
`, []finding.Severity{finding.Error}},
		{"cache list flags only the writing entry", `
build:
  cache:
    - key: gems
      unprotect: true
      policy: pull
      paths: [vendor/]
    - key: node
      unprotect: true
      paths: [node_modules/]
  script: [make]
`, []finding.Severity{finding.Warn}},
		{"alias to an anchored cache", `
.deps-cache: &deps-cache
  key: deps
  unprotect: true
  paths: [vendor/]
build:
  cache:
    - *deps-cache
  script: [make]
`, []finding.Severity{finding.Warn}},
		{"merge key pulls in unprotect", `
.base-cache: &base-cache
  key: deps
  paths: [vendor/]
.unprotected: &unprotected
  <<: *base-cache
  unprotect: true
build:
  cache: *unprotected
  script: [make]
`, []finding.Severity{finding.Warn}},
		{"merge key pulls in policy pull", `
.pull-cache: &pull-cache
  key: deps
  policy: pull
  paths: [vendor/]
test:
  cache:
    <<: *pull-cache
    unprotect: true
  script: [make]
`, nil},
		{"default-branch-only writer", `
warm-cache:
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
      when: never
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  cache:
    key: deps
    unprotect: true
    paths: [vendor/]
  script: [make]
`, nil},
		{"protected-ref-only writer", `
warm-cache:
  rules:
    - if: $CI_COMMIT_REF_PROTECTED == "true"
  cache:
    key: deps
    unprotect: true
    paths: [vendor/]
  script: [make]
`, nil},
		{"literal master branch", `
warm-cache:
  rules:
    - if: $CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_BRANCH == "master"
  cache:
    key: deps
    unprotect: true
    paths: [vendor/]
  script: [make]
`, nil},
		{"only main", `
warm-cache:
  only: [main]
  cache:
    key: deps
    unprotect: true
    paths: [vendor/]
  script: [make]
`, nil},
		{"default branch or merge request still writes from MRs", `
build:
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH || $CI_PIPELINE_SOURCE == "merge_request_event"
  cache:
    key: deps
    unprotect: true
    paths: [vendor/]
  script: [make]
`, []finding.Severity{finding.Error}},
		{"non-default branches", `
build:
  rules:
    - if: $CI_COMMIT_BRANCH != $CI_DEFAULT_BRANCH
  cache:
    key: deps
    unprotect: true
    paths: [vendor/]
  script: [make]
`, []finding.Severity{finding.Warn}},
		{"anchor shared by several jobs is reported per job at the anchor", `
.deps-cache: &deps-cache
  key: deps
  unprotect: true
  paths: [vendor/]
build:
  cache: *deps-cache
  script: [make]
deploy:
  environment: production
  cache: *deps-cache
  script: [./deploy.sh]
`, []finding.Severity{finding.Warn, finding.Error}},
		{"hidden template job", `
.cache-push:
  cache:
    key: deps
    unprotect: true
    policy: push
    paths: [vendor/]
`, nil},
		{"default section", `
default:
  cache:
    key: deps
    unprotect: true
    paths: [vendor/]
build:
  script: [make]
`, []finding.Severity{finding.Warn}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := findings046(t, tc.yaml)
			if len(f) != len(tc.want) {
				t.Fatalf("got %d findings, want %d", len(f), len(tc.want))
			}
			for i, sev := range tc.want {
				if f[i].Severity != sev {
					t.Errorf("finding %d severity = %s, want %s", i, f[i].Severity, sev)
				}
			}
		})
	}
}

// A protected-only job's cache is kept apart from unprotected refs unless it
// sets unprotect: true (#1003).
func TestGL046_ProtectedOnlyKey(t *testing.T) {
	for _, tc := range []struct {
		cache string
		want  int
	}{
		{"    key: \"$CI_COMMIT_REF_NAME\"\n    paths: [.cache/]\n", 0},
		{"    key: \"$CI_COMMIT_REF_NAME\"\n    unprotect: true\n    paths: [.cache/]\n", 1},
	} {
		doc, err := parser.Parse([]byte("build:\n  rules:\n    - if: $CI_COMMIT_REF_PROTECTED == \"true\"\n  cache:\n"+tc.cache+"  script: [make]\n"), "test.yml")
		if err != nil {
			t.Fatal(err)
		}
		if got := len(GL046.Check(doc.Root, "test.yml")); got != tc.want {
			t.Errorf("%q: got %d findings, want %d", tc.cache, got, tc.want)
		}
	}
	// A job that runs on any ref with a steerable key but no unprotect: true is
	// no longer reported — the caches stay in separate namespaces (#1105).
	doc, err := parser.Parse([]byte("build:\n  cache:\n    key: \"$CI_COMMIT_REF_NAME\"\n    paths: [.cache/]\n  script: [make]\n"), "test.yml")
	if err != nil {
		t.Fatal(err)
	}
	if got := len(GL046.Check(doc.Root, "test.yml")); got != 0 {
		t.Errorf("unrestricted job without unprotect: got %d findings, want 0", got)
	}
}

// A cache under default: or the top level is checked per job that inherits
// it, with that job's severity, and reported where it is written (#1649).
func TestGL046_InheritedCache(t *testing.T) {
	const defCache = `default:
  cache:
    key: deps
    paths: [node_modules/]
    unprotect: true
`
	cases := []struct {
		name string
		yaml string
		want []finding.Severity
		jobs []string
	}{
		{"deploy job inherits", defCache + `deploy:
  script: [npm ci, npm run deploy]
`, []finding.Severity{finding.Error}, []string{"deploy"}},
		{"each job its own severity", defCache + `build:
  script: [make]
review:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script: [make]
`, []finding.Severity{finding.Warn, finding.Error}, []string{"build", "review"}},
		{"protected-only jobs only", defCache + `build:
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script: [make]
`, nil, nil},
		{"protected-only job still gets the key check", `default:
  cache:
    key: $CI_COMMIT_REF_SLUG
    paths: [vendor/]
    unprotect: true
build:
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script: [make]
`, []finding.Severity{finding.Warn}, []string{"build"}},
		// No job here takes the default cache, so it falls back to one
		// warn without a job: an included job may still inherit it.
		{"own cache replaces the default", defCache + `build:
  cache:
    key: deps
    paths: [vendor/]
  script: [make]
`, []finding.Severity{finding.Warn}, []string{""}},
		{"cache from extends replaces the default", defCache + `.c:
  cache:
    key: deps
    paths: [vendor/]
deploy:
  extends: .c
  script: [./deploy.sh]
`, []finding.Severity{finding.Warn}, []string{""}},
		{"inherit default false falls back to one warn", defCache + `deploy:
  inherit:
    default: false
  script: [./deploy.sh]
`, []finding.Severity{finding.Warn}, []string{""}},
		{"inherit list without cache", defCache + `deploy:
  inherit:
    default: [image]
  script: [./deploy.sh]
`, []finding.Severity{finding.Warn}, []string{""}},
		{"trigger job takes no cache", defCache + `child:
  trigger:
    include: child.yml
`, []finding.Severity{finding.Warn}, []string{""}},
		{"no jobs", defCache, []finding.Severity{finding.Warn}, []string{""}},
		{"top-level cache", `cache:
  key: deps
  paths: [node_modules/]
  unprotect: true
deploy:
  environment: production
  script: [./deploy.sh]
`, []finding.Severity{finding.Error}, []string{"deploy"}},
		{"pull policy only reads", `default:
  cache:
    key: deps
    paths: [vendor/]
    unprotect: true
    policy: pull
deploy:
  script: [./deploy.sh]
`, nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := findings046(t, tc.yaml)
			if len(f) != len(tc.want) {
				t.Fatalf("got %d findings, want %d: %+v", len(f), len(tc.want), f)
			}
			for i, sev := range tc.want {
				if f[i].Severity != sev || f[i].Job != tc.jobs[i] {
					t.Errorf("finding %d = %s/%q, want %s/%q", i, f[i].Severity, f[i].Job, sev, tc.jobs[i])
				}
				if f[i].Line < 2 || f[i].Line > 5 {
					t.Errorf("finding %d at line %d, want the default: cache", i, f[i].Line)
				}
			}
		})
	}
}
