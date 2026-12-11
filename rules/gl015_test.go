// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
)

func findings015(t *testing.T, yaml string) []finding.Finding {
	t.Helper()
	doc, err := parser.Parse([]byte(yaml), "test.yml")
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	return GL015.Check(doc.Root, "test.yml")
}

func TestGL015_DockerBuildRefSlug(t *testing.T) {
	f := findings015(t, `
build:
  script:
    - docker build -t $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG .
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(f))
	}
	if f[0].Severity != finding.Warn {
		t.Errorf("expected Warn severity, got %s", f[0].Severity)
	}
}

func TestGL015_DockerPushRefName(t *testing.T) {
	f := findings015(t, `
build:
  script:
    - docker push $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_NAME
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for docker push with ref name, got %d", len(f))
	}
}

func TestGL015_DockerBuildBranch(t *testing.T) {
	f := findings015(t, `
build:
  script:
    - docker build -t registry.example.com/app:$CI_COMMIT_BRANCH .
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for CI_COMMIT_BRANCH, got %d", len(f))
	}
}

func TestGL015_PodmanBuild(t *testing.T) {
	f := findings015(t, `
build:
  script:
    - podman build -t $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG .
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for podman build, got %d", len(f))
	}
}

func TestGL015_BraceForm(t *testing.T) {
	f := findings015(t, `
build:
  script:
    - docker push $CI_REGISTRY_IMAGE:${CI_COMMIT_REF_SLUG}
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for brace form, got %d", len(f))
	}
}

func TestGL015_SafeSHA_NoFinding(t *testing.T) {
	f := findings015(t, `
build:
  script:
    - docker build -t $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA .
    - docker push $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for SHA tag, got %d", len(f))
	}
}

func TestGL015_SafeShortSHA_NoFinding(t *testing.T) {
	f := findings015(t, `
build:
  script:
    - docker build -t $CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA .
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for short SHA tag, got %d", len(f))
	}
}

func TestGL015_BuildArgOnly_NoFinding(t *testing.T) {
	// Using user-controlled var as a build arg, not as a tag — not flagged
	f := findings015(t, `
build:
  script:
    - docker build --build-arg BRANCH=$CI_COMMIT_REF_NAME .
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for build arg usage, got %d", len(f))
	}
}

func TestGL015_NonDockerCommand_NoFinding(t *testing.T) {
	f := findings015(t, `
build:
  script:
    - echo "Branch is $CI_COMMIT_REF_SLUG"
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for non-docker command, got %d", len(f))
	}
}

func TestGL015_LineNumber(t *testing.T) {
	f := findings015(t, `
build:
  script:
    - docker push $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding")
	}
	if f[0].Line == 0 {
		t.Error("expected non-zero line number")
	}
}

// The message names the whole variable when the tag uses a parameter
// expansion (#977).
func TestGL015_ParameterExpansionName(t *testing.T) {
	for line, want := range map[string]string{
		`docker build -t ${CI_REGISTRY_IMAGE}:${CI_COMMIT_REF_NAME//\//-} .`: "$CI_COMMIT_REF_NAME ",
		`docker build -t img:${CI_MERGE_REQUEST_SOURCE_BRANCH_NAME-dev} .`:   "$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME ",
		`docker build -t img:${CI_COMMIT_REF_SLUG:-dev} .`:                   "$CI_COMMIT_REF_SLUG ",
		`docker build -t img:$CI_COMMIT_BRANCH .`:                            "$CI_COMMIT_BRANCH ",
	} {
		doc, err := parser.Parse([]byte("job:\n  script:\n    - '"+line+"'\n"), "test.yml")
		if err != nil {
			t.Fatal(err)
		}
		f := GL015.Check(doc.Root, "test.yml")
		if len(f) != 1 || !strings.Contains(f[0].Message, want) {
			t.Errorf("%s: got %v, want a message naming %q", line, f, want)
		}
	}
}

// A job gated to the default or a protected branch pins the ref variable, so a
// ref-slug image tag is not attacker-steerable there; gating to tags: is not a
// mitigation (#1103).
func TestGL015_ProtectedRefGating(t *testing.T) {
	for _, tc := range []struct {
		name, gate string
		want       int
	}{
		{"only master", "  only: [master]\n", 0},
		{"only main", "  only: [main]\n", 0},
		{"rules default branch", "  rules:\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n", 0},
		{"rules ref protected", "  rules:\n    - if: $CI_COMMIT_REF_PROTECTED == \"true\"\n", 0},
		{"only tags still fires", "  only: [tags]\n", 1},
		{"ungated still fires", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "build:\n" + tc.gate + "  script:\n    - docker build -t $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG .\n"
			doc, err := parser.Parse([]byte(src), "test.yml")
			if err != nil {
				t.Fatal(err)
			}
			if got := len(GL015.Check(doc.Root, "test.yml")); got != tc.want {
				t.Errorf("got %d findings, want %d", got, tc.want)
			}
		})
	}
}

// A hidden template is as pinned as the jobs extending it; a per-run value in
// the reference makes a tag no other pipeline writes; a branch named
// literally pins the ref variable (#1526).
func TestGL015_Issue1526(t *testing.T) {
	push := "  script:\n    - docker build -t $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG .\n    - docker push $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG\n"
	for _, tc := range []struct {
		name, yaml string
		want       int
	}{
		{"template, extender on main", ".build:\n" + push + "main:build:\n  extends: .build\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"main\"\n", 0},
		{"template, extenders on named branches", ".build:\n" + push + "dev:build:\n  extends: .build\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"development\"\nmain:build:\n  extends: .build\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"main\"\n", 0},
		{"template, only refs", ".build:\n" + push + "b:\n  extends: .build\n  only:\n    refs: [develop]\n", 0},
		{"template through a template", ".base:\n" + push + ".mid:\n  extends: .base\nb:\n  extends: .mid\n  only: [develop]\n", 0},
		{"template, one extender unpinned", ".build:\n" + push + "a:\n  extends: .build\n  only: [main]\nb:\n  extends: .build\n", 2},
		{"template, no extenders", ".build:\n" + push, 2},
		{"template, extender on tags", ".build:\n" + push + "b:\n  extends: .build\n  only: [tags]\n", 2},
		{"only named branches", "b:\n  only: [test, develop]\n" + push, 0},
		{"only branch pattern", "b:\n  only: [/^release-.*$/]\n" + push, 2},
		{"only branches keyword", "b:\n  only: [branches]\n" + push, 2},
		{"rules ref name literal", "b:\n  rules:\n    - if: $CI_COMMIT_REF_NAME == \"develop\"\n" + push, 2},
		{"rules branch literal or any", "b:\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"develop\" || $CI_PIPELINE_SOURCE == \"web\"\n" + push, 2},
		{"rules branch inequality", "b:\n  rules:\n    - if: $CI_COMMIT_BRANCH != \"develop\"\n" + push, 2},
		{"rules fallback entry", "b:\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"develop\"\n    - when: manual\n" + push, 2},
		{"per-run suffix", "b:\n  script:\n    - docker push $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG-$CI_COMMIT_SHORT_SHA\n", 0},
		{"per-run iid suffix", "b:\n  script:\n    - docker push \"$CI_REGISTRY_IMAGE:${CI_COMMIT_REF_SLUG}-${CI_PIPELINE_IID}\"\n", 0},
		{"per-run through variables", "variables:\n  TAG: $CI_COMMIT_REF_SLUG-$CI_COMMIT_SHA\nb:\n  script:\n    - docker push $CI_REGISTRY_IMAGE:$TAG\n", 0},
		{"fixed suffix", "b:\n  script:\n    - docker push $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG-test\n", 1},
		{"second tag without per-run value", "b:\n  script:\n    - docker build -t app:$CI_COMMIT_REF_SLUG-$CI_COMMIT_SHA -t app:$CI_COMMIT_REF_SLUG .\n", 1},
		{"SHA-like name is not per-run", "b:\n  script:\n    - docker push app:$CI_COMMIT_REF_SLUG-$CI_COMMIT_SHA_OVERRIDE\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := checkRule(t, GL015, tc.yaml); len(got) != tc.want {
				t.Fatalf("expected %d findings, got %+v", tc.want, got)
			}
		})
	}
}

func TestGL015_ImageManagementForm(t *testing.T) {
	for _, cmd := range []string{
		"docker image build -t $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG .",
		"docker image tag app $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG",
		"podman image push $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_NAME",
	} {
		if f := findings015(t, "b:\n  script:\n    - "+cmd+"\n"); len(f) != 1 {
			t.Errorf("%s: want 1 finding, got %d", cmd, len(f))
		}
	}
	if f := findings015(t, "b:\n  script:\n    - docker image tag $CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG app:local\n"); len(f) != 0 {
		t.Errorf("tag source only: want no finding, got %d", len(f))
	}
}

func TestGL015_CraneWrites(t *testing.T) {
	for _, tc := range []struct {
		name, cmd string
		want      int
	}{
		{"push", `crane push image.tar "$CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG"`, 1},
		{"push with a valued option after the ref", `crane push image.tar "$CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG" --image-refs refs.txt`, 1},
		{"copy", `crane copy "$CI_REGISTRY_IMAGE:build" "$CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG"`, 1},
		{"cp", `crane cp "$CI_REGISTRY_IMAGE:build" "$CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG"`, 1},
		{"tag", `crane tag "$CI_REGISTRY_IMAGE:build" "$CI_COMMIT_REF_SLUG"`, 1},
		{"mutate", `crane mutate "$BASE" --label x=y -t "$CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG"`, 1},
		{"append", `crane append -b "$BASE" -f layer.tar --tag "$CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG"`, 1},
		{"copy with a commit tag", `crane copy "$CI_REGISTRY_IMAGE:build" "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA"`, 0},
		{"copy reads the user-controlled source only", `crane copy "$CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG" "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA"`, 0},
		{"tag with a commit tag", `crane tag "$CI_REGISTRY_IMAGE:build" "$CI_COMMIT_SHA"`, 0},
		{"mutate without -t writes nothing", `crane mutate "$CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG" --label x=y`, 0},
		{"pull writes nothing", `crane pull "$CI_REGISTRY_IMAGE:$CI_COMMIT_REF_SLUG" image.tar`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := findings015(t, "publish:\n  stage: deploy\n  script:\n    - "+tc.cmd+"\n")
			if len(f) != tc.want {
				t.Fatalf("want %d findings, got %d: %v", tc.want, len(f), f)
			}
		})
	}
}
