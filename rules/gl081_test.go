// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
)

func findings081(t *testing.T, yaml string) []finding.Finding {
	t.Helper()
	doc, err := parser.Parse([]byte(yaml), "test.yml")
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	return GL081.Check(doc.Root, "test.yml")
}

func TestGL081_NoGuard(t *testing.T) {
	f := findings081(t, `
terraform-plan:
  stage: test
  id_tokens:
    VAULT_ID_TOKEN:
      aud: https://vault.example.com
  script:
    - terraform plan
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(f))
	}
	if f[0].Severity != finding.Warn {
		t.Errorf("expected Warn severity, got %s", f[0].Severity)
	}
}

func TestGL081_AdmitsMergeRequest(t *testing.T) {
	f := findings081(t, `
aws-integration-test:
  stage: test
  id_tokens:
    AWS_ID_TOKEN:
      aud: https://sts.amazonaws.com
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
  script:
    - aws sts assume-role-with-web-identity --web-identity-token "$AWS_ID_TOKEN"
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for an MR-admitting guard, got %d", len(f))
	}
}

func TestGL081_IneffectiveRules(t *testing.T) {
	f := findings081(t, `
oidc-job:
  stage: test
  id_tokens:
    ID_TOKEN:
      aud: https://sts.amazonaws.com
  rules:
    - when: on_success
  script:
    - ./run.sh
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for rules with no if:, got %d", len(f))
	}
}

func TestGL081_RestrictedToDefaultBranch_NoFinding(t *testing.T) {
	f := findings081(t, `
deploy:
  stage: deploy
  id_tokens:
    AWS_ID_TOKEN:
      aud: https://sts.amazonaws.com
  rules:
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
  script:
    - ./deploy.sh
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for a job restricted to the default branch, got %d", len(f))
	}
}

func TestGL081_RestrictedToTag_NoFinding(t *testing.T) {
	f := findings081(t, `
release:
  stage: deploy
  id_tokens:
    AWS_ID_TOKEN:
      aud: https://sts.amazonaws.com
  rules:
    - if: '$CI_COMMIT_TAG'
  script:
    - ./release.sh
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for a tag-only guard, got %d", len(f))
	}
}

func TestGL081_RefProtected_NoFinding(t *testing.T) {
	f := findings081(t, `
deploy:
  stage: deploy
  id_tokens:
    AWS_ID_TOKEN:
      aud: https://sts.amazonaws.com
  rules:
    - if: '$CI_COMMIT_REF_PROTECTED == "true"'
  script:
    - ./deploy.sh
`)
	if len(f) != 0 {
		t.Errorf("expected no finding when guarded on CI_COMMIT_REF_PROTECTED, got %d", len(f))
	}
}

func TestGL081_ExplicitBranchEquality_NoFinding(t *testing.T) {
	f := findings081(t, `
deploy:
  stage: deploy
  id_tokens:
    AWS_ID_TOKEN:
      aud: https://sts.amazonaws.com
  rules:
    - if: '$CI_COMMIT_BRANCH == "main"'
  script:
    - ./deploy.sh
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for explicit branch equality, got %d", len(f))
	}
}

func TestGL081_MRExcludedThenDefaultBranch_NoFinding(t *testing.T) {
	f := findings081(t, `
deploy:
  stage: deploy
  id_tokens:
    AWS_ID_TOKEN:
      aud: https://sts.amazonaws.com
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
      when: never
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
  script:
    - ./deploy.sh
`)
	if len(f) != 0 {
		t.Errorf("expected no finding when MRs are excluded with when: never, got %d", len(f))
	}
}

func TestGL081_NoIDTokens_NoFinding(t *testing.T) {
	f := findings081(t, `
deploy:
  stage: deploy
  script:
    - ./deploy.sh
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for a job without id_tokens:, got %d", len(f))
	}
}

func TestGL081_WorkflowRestrictsToProtected_Suppresses(t *testing.T) {
	f := findings081(t, `
workflow:
  rules:
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'

oidc-job:
  stage: test
  id_tokens:
    ID_TOKEN:
      aud: https://sts.amazonaws.com
  script:
    - ./run.sh
`)
	if len(f) != 0 {
		t.Errorf("expected no finding when workflow:rules restrict to protected refs, got %d", len(f))
	}
}

func TestGL081_WorkflowAdmitsMR_DoesNotSuppress(t *testing.T) {
	f := findings081(t, `
workflow:
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'

oidc-job:
  stage: test
  id_tokens:
    ID_TOKEN:
      aud: https://sts.amazonaws.com
  script:
    - ./run.sh
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding — an MR-admitting workflow must not suppress, got %d", len(f))
	}
}

func TestGL081_OnlyMergeRequests(t *testing.T) {
	f := findings081(t, `
oidc-job:
  stage: test
  id_tokens:
    ID_TOKEN:
      aud: https://sts.amazonaws.com
  only:
    - merge_requests
  script:
    - ./run.sh
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for legacy only: merge_requests, got %d", len(f))
	}
}

func TestGL081_ExtendsSkipped(t *testing.T) {
	f := findings081(t, `
oidc-job:
  extends: .base
  stage: test
  id_tokens:
    ID_TOKEN:
      aud: https://sts.amazonaws.com
  script:
    - ./run.sh
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for a job using extends: (guard may be inherited), got %d", len(f))
	}
}

func TestGL081_HiddenJobSkipped(t *testing.T) {
	f := findings081(t, `
.oidc-template:
  id_tokens:
    ID_TOKEN:
      aud: https://sts.amazonaws.com
  script:
    - ./run.sh
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for a hidden (.-prefixed) template job, got %d", len(f))
	}
}

func TestGL081_MultipleJobs(t *testing.T) {
	f := findings081(t, `
aws-test:
  stage: test
  id_tokens:
    AWS_ID_TOKEN:
      aud: https://sts.amazonaws.com
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
  script:
    - ./test.sh

vault-plan:
  stage: test
  id_tokens:
    VAULT_ID_TOKEN:
      aud: https://vault.example.com
  script:
    - ./plan.sh

deploy-prod:
  stage: deploy
  id_tokens:
    AWS_ID_TOKEN:
      aud: https://sts.amazonaws.com
  rules:
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
  script:
    - ./deploy.sh
`)
	if len(f) != 2 {
		t.Fatalf("expected 2 findings (aws-test + vault-plan), got %d", len(f))
	}
}

// identity: google_cloud gets Google Cloud credentials without id_tokens:
// (#933).
func TestGL081_Identity(t *testing.T) {
	for _, tc := range []struct {
		name, yaml, want string
	}{
		{"no guard", `
deploy:
  identity: google_cloud
  script: [gcloud compute instances list]
`, "with no guard"},
		{"guard admits MRs", `
deploy:
  identity: google_cloud
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script: [gcloud compute instances list]
`, "admits merge_request_event"},
		{"from a template in this file", `
.gcp:
  identity: google_cloud
deploy:
  extends: .gcp
  script: [gcloud compute instances list]
`, "with no guard"},
		{"protected ref", `
deploy:
  identity: google_cloud
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script: [gcloud compute instances list]
`, ""},
		{"template from another file", `
deploy:
  extends: .from-include
  identity: google_cloud
  script: [gcloud compute instances list]
`, ""},
		{"in default: only", `
default:
  identity: google_cloud
deploy:
  script: [gcloud compute instances list]
`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := findings081(t, tc.yaml)
			if tc.want == "" {
				if len(f) != 0 {
					t.Fatalf("expected no finding, got %v", f)
				}
				return
			}
			if len(f) != 1 {
				t.Fatalf("expected 1 finding, got %v", f)
			}
			if !strings.Contains(f[0].Message, "identity:") || !strings.Contains(f[0].Message, tc.want) {
				t.Errorf("message %q should name identity: and say %q", f[0].Message, tc.want)
			}
		})
	}
}

func TestGL081_IDTokensAndIdentityReportOnce(t *testing.T) {
	f := findings081(t, `
deploy:
  identity: google_cloud
  id_tokens:
    ID_TOKEN:
      aud: https://sts.amazonaws.com
  script: [./run.sh]
`)
	if len(f) != 1 || !strings.Contains(f[0].Message, "id_tokens:") {
		t.Errorf("expected one id_tokens: finding, got %v", f)
	}
}

func TestGL081_RefNameGate(t *testing.T) {
	f := findings081(t, `
workflow:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH
deploy:
  id_tokens:
    AWS_ID_TOKEN:
      aud: https://sts.amazonaws.com
  rules:
    - if: $CI_COMMIT_REF_NAME == $CI_DEFAULT_BRANCH
  script:
    - ./deploy.sh
`)
	if len(f) != 1 || f[0].Severity != finding.Info || !strings.Contains(f[0].Message, "fork merge request") {
		t.Fatalf("expected one info finding about fork merge requests, got %v", f)
	}
	f = findings081(t, `
deploy:
  id_tokens:
    AWS_ID_TOKEN:
      aud: https://sts.amazonaws.com
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    - ./deploy.sh
`)
	if len(f) != 0 {
		t.Fatalf("expected no finding for $CI_COMMIT_BRANCH, got %v", f)
	}
}

func TestGL081_DefaultIDTokens(t *testing.T) {
	f := findings081(t, `
default:
  id_tokens:
    GITLAB_OIDC_TOKEN:
      aud: https://gitlab.com
build:
  script: [make]
test:
  script: [make test]
`)
	if len(f) != 2 {
		t.Fatalf("expected one finding per job inheriting from default:, got %d: %v", len(f), f)
	}
	for _, finding := range f {
		if !strings.Contains(finding.Message, "id_tokens: in default:") {
			t.Errorf("message %q should say the token comes from default:", finding.Message)
		}
	}
}

func TestGL081_DefaultIDTokensClean(t *testing.T) {
	for _, tc := range []struct{ name, yaml string }{
		{"inherit default false", `
default:
  id_tokens:
    TOKEN:
      aud: https://sts.amazonaws.com
build:
  inherit:
    default: false
  script: [make]
`},
		{"inherit list without id_tokens", `
default:
  id_tokens:
    TOKEN:
      aud: https://sts.amazonaws.com
build:
  inherit:
    default: [image]
  script: [make]
`},
		{"guarded job", `
default:
  id_tokens:
    TOKEN:
      aud: https://sts.amazonaws.com
deploy:
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script: [./deploy.sh]
`},
		{"trigger job does not inherit default id_tokens", `
default:
  id_tokens:
    MY_TOKEN:
      aud: "https://sts.amazonaws.com"
child:
  trigger:
    include: child.yml
`},
		{"trigger through extends does not inherit default id_tokens", `
default:
  id_tokens:
    MY_TOKEN:
      aud: "https://sts.amazonaws.com"
.trigger_template:
  trigger:
    include: child.yml
child:
  extends: .trigger_template
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if f := findings081(t, tc.yaml); len(f) != 0 {
				t.Errorf("expected no finding, got %v", f)
			}
		})
	}
}
