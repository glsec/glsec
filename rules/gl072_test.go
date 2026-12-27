// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
)

func findings072rule(t *testing.T, yaml string) []finding.Finding {
	t.Helper()
	doc, err := parser.Parse([]byte(yaml), "test.yml")
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	return GL072.Check(doc.Root, "test.yml")
}

func TestGL072_MutableRef(t *testing.T) {
	f := findings072rule(t, `
build_job:
  needs:
    - project: ns/group/project
      job: build-1
      ref: main
      artifacts: true
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for mutable ref, got %d", len(f))
	}
	if f[0].Severity != finding.Warn {
		t.Errorf("expected Warn, got %s", f[0].Severity)
	}
	if strings.Contains(f[0].Message, "variable ref") || !strings.Contains(f[0].Message, "dotenv") {
		t.Errorf("expected branch message naming the dotenv import, got %q", f[0].Message)
	}
}

func TestGL072_VariableRef(t *testing.T) {
	f := findings072rule(t, `
build_job:
  needs:
    - project: ns/group/project
      job: build-1
      ref: $ARTIFACTS_DOWNLOAD_REF
      artifacts: true
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for variable ref, got %d", len(f))
	}
	if !strings.Contains(f[0].Message, "variable") {
		t.Errorf("expected variable-specific message, got %q", f[0].Message)
	}
}

func TestGL072_VariableRefBraced(t *testing.T) {
	f := findings072rule(t, `
build_job:
  needs:
    - project: ns/group/project
      job: build-1
      ref: ${DOWNLOAD_REF}
      artifacts: true
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for ${VAR} ref, got %d", len(f))
	}
	if !strings.Contains(f[0].Message, "variable") {
		t.Errorf("expected variable-specific message, got %q", f[0].Message)
	}
}

// needs:project looks the ref up by branch or tag name, so a SHA matches no
// commit, only a branch pushed under that name (#1638).
func TestGL072_ShaRef(t *testing.T) {
	f := findings072rule(t, `
build_job:
  needs:
    - project: ns/group/project
      job: build-1
      ref: 3fa92b1c4d5e6f7081920a1b2c3d4e5f60718293
      artifacts: true
`)
	if len(f) != 1 || !strings.Contains(f[0].Message, "commit SHA") {
		t.Errorf("expected 1 SHA finding, got %v", f)
	}
}

func TestGL072_TagRef_NoFinding(t *testing.T) {
	f := findings072rule(t, `
build_job:
  needs:
    - project: ns/group/project
      job: build-1
      ref: v1.2.3
      artifacts: true
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for tag ref, got %d", len(f))
	}
}

func TestGL072_PlainNeeds_NoFinding(t *testing.T) {
	f := findings072rule(t, `
build_job:
  needs:
    - other_job
    - job: another_job
`)
	if len(f) != 0 {
		t.Errorf("plain same-pipeline needs — expected no finding, got %d", len(f))
	}
}

func TestGL072_NeedsPipeline_NoFinding(t *testing.T) {
	f := findings072rule(t, `
build_job:
  needs:
    - pipeline: other/project
      job: build-1
`)
	if len(f) != 0 {
		t.Errorf("needs:pipeline is out of scope — expected no finding, got %d", len(f))
	}
}

func TestGL072_ArtifactsFalse_NoFinding(t *testing.T) {
	f := findings072rule(t, `
build_job:
  needs:
    - project: ns/group/project
      job: build-1
      ref: main
      artifacts: false
`)
	if len(f) != 0 {
		t.Errorf("artifacts: false downloads nothing — expected no finding, got %d", len(f))
	}
}

func TestGL072_ArtifactsAbsentDefaultsTrue(t *testing.T) {
	// For needs:project, artifacts defaults to true, so an absent key still downloads.
	f := findings072rule(t, `
build_job:
  needs:
    - project: ns/group/project
      job: build-1
      ref: main
`)
	if len(f) != 1 {
		t.Fatalf("absent artifacts defaults to true — expected 1 finding, got %d", len(f))
	}
}

func TestGL072_MultipleNeeds(t *testing.T) {
	f := findings072rule(t, `
build_job:
  needs:
    - other_job
    - project: ns/a
      job: build
      ref: develop
      artifacts: true
    - project: ns/b
      job: build
      ref: 3fa92b1c4d5e6f7081920a1b2c3d4e5f60718293
      artifacts: true
    - project: ns/c
      job: build
      ref: $REF
      artifacts: true
`)
	if len(f) != 3 {
		t.Fatalf("expected 3 findings (develop, SHA, $REF), got %d", len(f))
	}
}

func TestGL072_NoNeeds_NoFinding(t *testing.T) {
	f := findings072rule(t, `
build_job:
  script:
    - make build
`)
	if len(f) != 0 {
		t.Errorf("no needs — expected no finding, got %d", len(f))
	}
}

func TestGL072_JobNameSet(t *testing.T) {
	f := findings072rule(t, `
my_build:
  needs:
    - project: ns/group/project
      job: build-1
      ref: main
      artifacts: true
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(f))
	}
	if f[0].Job != "my_build" {
		t.Errorf("expected Job=my_build, got %q", f[0].Job)
	}
}

func TestGL072_NeedsRefKinds(t *testing.T) {
	for _, tc := range []struct {
		name, project, job, ref string
		want                    int
	}{
		{"any branch name", "ns/p", "build", "feature/new-api", 1},
		{"release branch", "ns/p", "build", "release-2.x", 1},
		{"short sha", "ns/p", "build", "3fa92b1c", 1},
		{"version tag", "ns/p", "build", "v1.2.3", 0},
		{"tag without v", "ns/p", "build", "2.4.0-rc.1", 0},
		{"variable project", "$UPSTREAM_PROJECT", "build", "v1.2.3", 1},
		{"variable job", "ns/p", "$BUILD_JOB", "v1.2.3", 1},
		{"predefined job variable", "ns/p", "${CI_JOB_NAME}", "v1.2.3", 0},
		{"predefined project variable", "$CI_PROJECT_NAMESPACE/tools", "build", "v1.2.3", 0},
		{"spec input ref", "ns/p", "build", "$[[ inputs.ref ]]", 0},
		{"variable project and branch reported at ref", "$UPSTREAM_PROJECT", "build", "develop", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := findings072rule(t, `
consume:
  needs:
    - project: `+tc.project+`
      job: `+tc.job+`
      ref: `+tc.ref+`
  script: [make]
`)
			if len(f) != tc.want {
				t.Errorf("want %d findings, got %v", tc.want, f)
			}
		})
	}
}

func TestGL072_ArtifactAPIFetch(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		want       int
		sev        finding.Severity
	}{
		{"api branch", `curl --fail -H "JOB-TOKEN: $CI_JOB_TOKEN" -o tools.zip "$CI_API_V4_URL/projects/1234/jobs/artifacts/main/download?job=build"`, 1, finding.Warn},
		{"api raw", `wget -O tool "$CI_API_V4_URL/projects/1234/jobs/artifacts/develop/raw/bin/tool?job=build"`, 1, finding.Warn},
		{"web route", `curl -L -o a.zip "https://gitlab.com/ns/tools/-/jobs/artifacts/master/download?job=build"`, 1, finding.Warn},
		{"powershell", `Invoke-WebRequest -Uri "https://gitlab.com/ns/tools/-/jobs/artifacts/main/download?job=build" -OutFile a.zip`, 1, finding.Warn},
		{"encoded ref", `curl -o a.zip "$CI_API_V4_URL/projects/ns%2Ftools/jobs/artifacts/feature%2Fx/download?job=build"`, 1, finding.Warn},
		{"variable ref", `curl -o a.zip "$CI_API_V4_URL/projects/$UPSTREAM_ID/jobs/artifacts/$UPSTREAM_BRANCH/download?job=build"`, 1, finding.Warn},
		{"sha ref", `curl -o a.zip "$CI_API_V4_URL/projects/1234/jobs/artifacts/3fa92b1c4d5e6f7081920a1b2c3d4e5f60718293/download?job=build"`, 1, finding.Warn},
		{"same project other ref", `curl -o h.zip "$CI_API_V4_URL/projects/$CI_PROJECT_ID/jobs/artifacts/main/download?job=history"`, 1, finding.Info},
		{"same project web other ref", `curl -o h.zip "$CI_PROJECT_URL/-/jobs/artifacts/$CI_DEFAULT_BRANCH/download?job=history"`, 1, finding.Info},
		{"tag", `curl -o a.zip "$CI_API_V4_URL/projects/1234/jobs/artifacts/v1.2.3/download?job=build"`, 0, ""},
		{"same project own tag", `curl -o a.zip "${CI_API_V4_URL}/projects/${CI_PROJECT_ID}/jobs/artifacts/${CI_COMMIT_TAG}/download?job=build"`, 0, ""},
		{"same project own ref", `wget "$CI_PROJECT_URL/-/jobs/artifacts/$CI_COMMIT_REF_NAME/raw/out.bin?job=build"`, 0, ""},
		{"release link", `release-cli create --assets-link "{\"name\":\"bin\",\"url\":\"https://gitlab.com/ns/tools/-/jobs/artifacts/main/download?job=build\"}"`, 0, ""},
		{"release api link", `curl --request POST --data "url=https://gitlab.com/ns/tools/-/jobs/artifacts/main/download?job=build" "$CI_API_V4_URL/projects/$CI_PROJECT_ID/releases/v1/assets/links"`, 0, ""},
		{"echo only", `echo "https://gitlab.com/ns/tools/-/jobs/artifacts/main/download?job=build"`, 0, ""},
		{"job by id", `curl -o a.zip "$CI_API_V4_URL/projects/1234/jobs/42/artifacts"`, 0, ""},
		{"comment", `# curl https://gitlab.com/ns/tools/-/jobs/artifacts/main/download?job=build`, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := findings072rule(t, "deploy:\n  script:\n    - '"+strings.ReplaceAll(tc.line, "'", "''")+"'\n")
			if len(f) != tc.want {
				t.Fatalf("want %d findings, got %v", tc.want, f)
			}
			if tc.want == 1 && (f[0].Severity != tc.sev || f[0].Line != 3) {
				t.Errorf("want %s at line 3, got %s at line %d", tc.sev, f[0].Severity, f[0].Line)
			}
		})
	}
}

func TestGL072_ArtifactAPIFetchInBlock(t *testing.T) {
	f := findings072rule(t, `
default:
  before_script:
    - |
      set -e
      curl -fsSL -o tools.zip \
        "$CI_API_V4_URL/projects/1234/jobs/artifacts/main/download?job=build"
a:
  script: [make]
b:
  script: [make test]
`)
	if len(f) != 1 || f[0].Line != 6 {
		t.Fatalf("want one finding at line 6, got %v", f)
	}
}
