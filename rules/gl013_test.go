// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
)

func findings013(t *testing.T, yaml string) []finding.Finding {
	t.Helper()
	doc, err := parser.Parse([]byte(yaml), "test.yml")
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	return GL013.Check(doc.Root, "test.yml")
}

func TestGL013_ProdNoRules(t *testing.T) {
	f := findings013(t, `
deploy-prod:
  environment: production
  script: [./deploy.sh]
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(f))
	}
	if f[0].Severity != finding.Warn {
		t.Errorf("expected Warn severity, got %s", f[0].Severity)
	}
}

func TestGL013_ProductionNameBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		want int
	}{
		{"production", 1}, {"prod", 1}, {"prod-eu", 1}, {"production/web", 1},
		{"live", 1}, {"staging", 1}, {"k8s-staging", 1}, {"staging_2", 1},
		{"prod1", 1}, {"staging2", 1}, {"live01", 1}, {"eu-prod2", 1}, {"k8s", 0},
		{"preprod", 1}, {"pre-prod", 1}, {"pre-production", 1},
		{"non-prod", 0}, {"nonprod", 0}, {"non-production", 0}, {"non_production", 0},
		{"products-review", 0}, {"reproduction", 0}, {"delivery-preview", 0}, {"olive", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := findings013(t, "deploy:\n  environment: "+tc.name+"\n  script: [./deploy.sh]\n")
			if len(f) != tc.want {
				t.Errorf("got %d findings, want %d: %v", len(f), tc.want, f)
			}
		})
	}
}

func TestGL013_MROnlyNameBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		want int
	}{
		{"production", 1}, {"production/web", 1}, {"olive", 0},
		{"non-prod", 0}, {"preprod", 0}, {"pre-prod", 0}, {"staging", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yaml := "deploy:\n  environment: " + tc.name + "\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n  script: [./deploy.sh]\n"
			if f := findings013(t, yaml); len(f) != tc.want {
				t.Errorf("got %d findings, want %d: %v", len(f), tc.want, f)
			}
		})
	}
}

func TestGL013_ProdWithRules_NoFinding(t *testing.T) {
	f := findings013(t, `
deploy-prod:
  environment: production
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script: [./deploy.sh]
`)
	if len(f) != 0 {
		t.Errorf("expected no finding when rules: is present, got %d", len(f))
	}
}

func TestGL013_ProdWithOnly_NoFinding(t *testing.T) {
	f := findings013(t, `
deploy-prod:
  environment: production
  only:
    - main
  script: [./deploy.sh]
`)
	if len(f) != 0 {
		t.Errorf("expected no finding when only: is present, got %d", len(f))
	}
}

func TestGL013_EnvNameProdSubstring(t *testing.T) {
	f := findings013(t, `
deploy:
  environment: prod-eu-west
  script: [./deploy.sh]
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for 'prod-eu-west', got %d", len(f))
	}
}

func TestGL013_EnvNameLive(t *testing.T) {
	f := findings013(t, `
deploy:
  environment: live
  script: [./deploy.sh]
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for 'live', got %d", len(f))
	}
}

func TestGL013_EnvNameStaging(t *testing.T) {
	f := findings013(t, `
deploy:
  environment: staging
  script: [./deploy.sh]
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for 'staging', got %d", len(f))
	}
}

func TestGL013_EnvNameDev_NoFinding(t *testing.T) {
	f := findings013(t, `
deploy-dev:
  environment: development
  script: [./deploy.sh]
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for dev environment, got %d", len(f))
	}
}

func TestGL013_MappingFormEnv(t *testing.T) {
	f := findings013(t, `
deploy-prod:
  environment:
    name: production
    url: https://example.com
  script: [./deploy.sh]
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for mapping environment form, got %d", len(f))
	}
}

func TestGL013_MappingFormWithRules_NoFinding(t *testing.T) {
	f := findings013(t, `
deploy-prod:
  environment:
    name: production
    url: https://example.com
  rules:
    - if: $CI_COMMIT_BRANCH == "main"
  script: [./deploy.sh]
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for mapping env with rules:, got %d", len(f))
	}
}

func TestGL013_DeploymentTierProduction(t *testing.T) {
	f := findings013(t, `
deploy:
  environment:
    name: my-app
    deployment_tier: production
  script: [./deploy.sh]
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for deployment_tier: production with non-prod name, got %d", len(f))
	}
	if !strings.Contains(f[0].Message, "deployment_tier: production") {
		t.Errorf("expected tier in message, got %q", f[0].Message)
	}
}

func TestGL013_DeploymentTierStaging(t *testing.T) {
	f := findings013(t, `
deploy:
  environment:
    name: eu-west
    deployment_tier: staging
  script: [./deploy.sh]
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for deployment_tier: staging, got %d", len(f))
	}
}

func TestGL013_DeploymentTierWithRules_NoFinding(t *testing.T) {
	f := findings013(t, `
deploy:
  environment:
    name: my-app
    deployment_tier: production
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script: [./deploy.sh]
`)
	if len(f) != 0 {
		t.Errorf("expected no finding when rules: present, got %d", len(f))
	}
}

func TestGL013_DeploymentTierDevelopment_NoFinding(t *testing.T) {
	f := findings013(t, `
deploy:
  environment:
    name: my-app
    deployment_tier: development
  script: [./deploy.sh]
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for deployment_tier: development with non-prod name, got %d", len(f))
	}
}

func TestGL013_DeploymentTierNoName(t *testing.T) {
	f := findings013(t, `
deploy:
  environment:
    deployment_tier: production
  script: [./deploy.sh]
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for tier-only environment, got %d", len(f))
	}
}

func TestGL013_NoEnvironment_NoFinding(t *testing.T) {
	f := findings013(t, `
build:
  script: [make]
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for job without environment:, got %d", len(f))
	}
}

func TestGL013_CaseInsensitive(t *testing.T) {
	f := findings013(t, `
deploy:
  environment: PRODUCTION
  script: [./deploy.sh]
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for uppercase PRODUCTION, got %d", len(f))
	}
}

func TestGL013_LineNumber(t *testing.T) {
	f := findings013(t, `
deploy-prod:
  environment: production
  script: [./deploy.sh]
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding")
	}
	if f[0].Line == 0 {
		t.Error("expected non-zero line number")
	}
}

func TestGL013_Pages(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want int
	}{
		{"job named pages", `
pages:
  script: [mkdocs build -d public]
  artifacts:
    paths: [public]
`, 1},
		{"pages: true on another job", `
docs:
  pages: true
  script: [mkdocs build -d public]
`, 1},
		{"pages: mapping without prefix", `
docs:
  pages:
    expire_in: 1 week
  script: [mkdocs build -d public]
`, 1},
		{"pages: neither a scalar nor a mapping", `
docs:
  pages: [public]
  script: [mkdocs build -d public]
`, 0},
		{"pages job with non-prod environment", `
pages:
  environment: docs
  script: [mkdocs build -d public]
`, 1},
		{"guarded by rules", `
pages:
  script: [mkdocs build -d public]
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
`, 0},
		{"guarded by only", `
pages:
  script: [mkdocs build -d public]
  only: [main]
`, 0},
		{"parallel deployment with path_prefix", `
pages:
  pages:
    path_prefix: "$CI_COMMIT_REF_SLUG"
  script: [mkdocs build -d public]
`, 0},
		{"pages: false", `
pages:
  pages: false
  script: [mkdocs build -d public]
`, 0},
		{"hidden template", `
.pages:
  pages: true
  script: [mkdocs build -d public]
`, 0},
		{"extends a base that may carry the guard", `
pages:
  extends: .docs
  script: [mkdocs build -d public]
`, 0},
		{"other job without pages", `
docs:
  script: [mkdocs build -d public]
`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := findings013(t, tc.yaml)
			if len(f) != tc.want {
				t.Fatalf("expected %d findings, got %d: %v", tc.want, len(f), f)
			}
			if tc.want == 1 && !strings.Contains(f[0].Message, "GitLab Pages") {
				t.Errorf("unexpected message: %s", f[0].Message)
			}
		})
	}
}

func TestGL013_WorkflowRestrictsToProtected(t *testing.T) {
	jobs := `
pages:
  script: [mkdocs build -d public]
deploy:
  environment: production
  script: [./deploy.sh]
`
	quiet := []string{
		"workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n",
		"workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n    - if: $CI_COMMIT_TAG\n",
		"workflow:\n  rules:\n    - if: $CI_COMMIT_REF_PROTECTED == \"true\"\n",
		"workflow:\n  rules:\n    - if: $CI_COMMIT_REF_PROTECTED != \"true\"\n      when: never\n    - if: $CI_COMMIT_BRANCH\n",
		"workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH != $CI_DEFAULT_BRANCH && $CI_COMMIT_TAG == null\n      when: never\n    - when: always\n",
	}
	for _, wf := range quiet {
		if f := findings013(t, wf+jobs); len(f) != 0 {
			t.Errorf("expected no findings with %q, got %d", wf, len(f))
		}
	}
	loud := []string{
		"workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n",
		"workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH\n",
		"workflow:\n  rules:\n    - when: always\n",
		"workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"schedule\"\n      when: never\n    - if: $CI_COMMIT_BRANCH\n",
		"workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH\n    - if: $CI_COMMIT_REF_PROTECTED != \"true\"\n      when: never\n",
	}
	for _, wf := range loud {
		if f := findings013(t, wf+jobs); len(f) != 2 {
			t.Errorf("expected 2 findings with %q, got %d", wf, len(f))
		}
	}
}

func TestGL013_Inheritance(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want int
	}{
		{"guard from extends", `
.main-only:
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
deploy:
  extends: .main-only
  environment: production
  script: [./deploy.sh]
`, 0},
		{"guard two levels up", `
.guard:
  only: [main]
.deploy:
  extends: .guard
deploy:
  extends: [.deploy]
  environment: production
  script: [./deploy.sh]
`, 0},
		{"environment from extends, no guard", `
.prod:
  environment: production
deploy:
  extends: .prod
  script: [./deploy.sh]
`, 1},
		{"hidden template is not reported", `
.prod:
  environment: production
  script: [./deploy.sh]
`, 0},
		{"base in another file", `
deploy:
  extends: .from-included-file
  environment: production
  script: [./deploy.sh]
`, 0},
		{"pages: true from extends", `
.pages:
  pages: true
docs:
  extends: .pages
  script: [mkdocs build -d public]
`, 1},
		{"path_prefix from extends", `
.review:
  pages:
    path_prefix: review
pages:
  extends: .review
  script: [mkdocs build -d public]
`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if f := findings013(t, tc.yaml); len(f) != tc.want {
				t.Fatalf("expected %d findings, got %d: %v", tc.want, len(f), f)
			}
		})
	}
}

func TestGL013_InheritedEnvironmentReportsTheJob(t *testing.T) {
	f := findings013(t, `
.prod:
  environment: production
deploy:
  extends: .prod
  script: [./deploy.sh]
`)
	if len(f) != 1 || f[0].Line != 4 {
		t.Fatalf("expected one finding on the job's line 4, got %v", f)
	}
}

// A production deploy that runs only in merge request pipelines deploys the
// MR's unmerged source commit; its rules are no branch restriction (#1135).
func TestGL013_MergeRequestOnlyProdDeploy(t *testing.T) {
	for _, tc := range []struct {
		name, rules string
		env         string
		want        int
	}{
		{"target branch main", "rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\" && $CI_MERGE_REQUEST_TARGET_BRANCH_NAME == \"main\"", "production", 1},
		{"merge_request_event alone", "rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"", "production", 1},
		{"single quotes, reversed", "rules:\n    - if: \"'merge_request_event' == $CI_PIPELINE_SOURCE\"", "production", 1},
		{"target protected", "rules:\n    - if: $CI_MERGE_REQUEST_TARGET_BRANCH_PROTECTED == \"true\"", "production", 1},
		{"labels gate", "rules:\n    - if: $CI_MERGE_REQUEST_LABELS =~ /deploy/", "production", 1},
		{"target default branch", "rules:\n    - if: $CI_MERGE_REQUEST_TARGET_BRANCH_NAME == $CI_DEFAULT_BRANCH", "production", 1},
		{"MR iid presence, manual", "rules:\n    - if: $CI_MERGE_REQUEST_IID\n      when: manual", "production", 1},
		{"two MR rules", "rules:\n    - if: $CI_MERGE_REQUEST_LABELS =~ /hotfix/\n    - if: ($CI_PIPELINE_SOURCE == \"merge_request_event\" && $CI_MERGE_REQUEST_APPROVED == \"true\")", "production", 1},
		{"never rule, then MR rule", "rules:\n    - if: $CI_MERGE_REQUEST_DRAFT == \"true\"\n      when: never\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"", "production", 1},
		{"only merge_requests", "only:\n    - merge_requests", "production", 1},
		{"only refs merge_requests", "only:\n    refs: [merge_requests]\n    variables: [$DEPLOY]", "production", 1},
		{"deployment tier", "rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"", "{name: eu-west, deployment_tier: production}", 1},
		{"live", "rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"", "live", 1},
		{"staging", "rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"", "staging", 0},
		{"staging per MR", "only:\n    - merge_requests", "staging/$CI_COMMIT_REF_SLUG", 0},
		{"staging tier", "rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"", "{name: prod-preview, deployment_tier: staging}", 0},
		{"review app", "rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"", "review/$CI_COMMIT_REF_SLUG", 0},
		{"stop action", "rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"", "{name: production, action: stop}", 0},
		{"prepare action", "rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"", "{name: production, action: prepare}", 0},
		{"default branch", "rules:\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH", "production", 0},
		{"never MR rule, then branch rule", "rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: never\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH", "production", 0},
		// A protected source branch of the project itself (#1543): only who may
		// push to it reaches the job. The protection test alone is decided by
		// a fork's settings in a fork MR, and an approval or a merge train
		// doesn't protect the MR ref, so those stay reported.
		{"source protected", "rules:\n    - if: $CI_MERGE_REQUEST_SOURCE_BRANCH_PROTECTED == \"true\"", "production", 1},
		{"MR event and protected source", "rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\" && $CI_MERGE_REQUEST_SOURCE_BRANCH_PROTECTED == 'true'", "production", 1},
		{"protected source in the project", "rules:\n    - if: $CI_MERGE_REQUEST_SOURCE_BRANCH_PROTECTED == \"true\" && $CI_MERGE_REQUEST_SOURCE_PROJECT_ID == $CI_PROJECT_ID", "production", 0},
		{"protected source, project path reversed", "rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\" && $CI_PROJECT_PATH == $CI_MERGE_REQUEST_SOURCE_PROJECT_PATH && $CI_MERGE_REQUEST_SOURCE_BRANCH_PROTECTED == \"true\"", "production", 0},
		{"protected source, ID against path", "rules:\n    - if: $CI_MERGE_REQUEST_SOURCE_BRANCH_PROTECTED == \"true\" && $CI_MERGE_REQUEST_SOURCE_PROJECT_ID == $CI_PROJECT_PATH", "production", 1},
		{"same project only", "rules:\n    - if: $CI_MERGE_REQUEST_SOURCE_PROJECT_ID == $CI_PROJECT_ID", "production", 1},
		{"source not protected", "rules:\n    - if: $CI_MERGE_REQUEST_SOURCE_BRANCH_PROTECTED == \"false\"", "production", 1},
		{"approved", "rules:\n    - if: $CI_MERGE_REQUEST_APPROVED == \"true\"", "production", 1},
		{"merge train", "rules:\n    - if: $CI_MERGE_REQUEST_EVENT_TYPE == \"merge_train\"", "production", 1},
		{"MR and branch", "rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\" && $CI_COMMIT_BRANCH == \"main\"", "production", 0},
		{"tag pipeline", "rules:\n    - if: $CI_COMMIT_TAG", "production", 0},
		{"only branches", "only:\n    - main", "production", 0},
		{"only MR and main", "only:\n    - merge_requests\n    - main", "production", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			y := "deploy_prod:\n  " + tc.rules + "\n  environment: " + tc.env + "\n  script: [./deploy.sh]\n"
			f := findings013(t, y)
			if len(f) != tc.want {
				t.Fatalf("got %d findings, want %d: %+v\n%s", len(f), tc.want, f, y)
			}
			if tc.want == 1 && !strings.Contains(f[0].Message, "only in merge request pipelines") {
				t.Errorf("message: %s", f[0].Message)
			}
		})
	}
}

// A rules: entry that lets any branch run a production deploy is no branch
// restriction: GitLab runs the job by the first entry that matches (#1486).
func TestGL013_UnrestrictedRuleEntry(t *testing.T) {
	for _, tc := range []struct {
		name, rules, env string
		want             int
		why              string
	}{
		{"changes only", "- changes: [deploy/**/*]", "production", 1, "with changes: and no if:"},
		{"exists only", "- exists: [deploy.yml]", "production", 1, "with exists: and no if:"},
		{"when manual alone", "- when: manual", "production", 1, "when: manual has no if:"},
		{"manual fallback after main", "- if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n    - when: manual", "production", 1, "when: manual has no if:"},
		{"branch presence", "- if: $CI_COMMIT_BRANCH\n      changes: [deploy/**/*]", "production", 1, "only checks that a branch is set"},
		{"ref name presence", "- if: '$CI_COMMIT_REF_NAME != null'", "production", 1, "only checks that a branch is set"},
		{"MR rule, then branch rule", "- if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: manual\n    - if: $CI_COMMIT_BRANCH == \"main\"", "production", 1, "admits merge request pipelines"},
		{"MR or default branch", "- if: $CI_PIPELINE_SOURCE == \"merge_request_event\" || $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH", "production", 1, "admits merge request pipelines"},
		{"branch rule, then MR rule", "- if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: manual", "production", 1, "admits merge request pipelines"},
		{"tier production", "- when: manual", "{name: eu, deployment_tier: production}", 1, "when: manual"},
		{"unrelated never first", "- if: $CI_COMMIT_MESSAGE =~ /skip-deploy/\n      when: never\n    - when: manual", "production", 1, "when: manual"},
		// Conditions true on any branch (#1539); the MR-only check stays silent on
		// them, since push pipelines run them too.
		{"not MR", "- if: $CI_PIPELINE_SOURCE != \"merge_request_event\"", "production", 1, "still admits push pipelines from"},
		{"MR variable is null", "- if: $CI_MERGE_REQUEST_IID == null", "production", 1, "where CI_MERGE_REQUEST_IID is unset"},
		{"labels not matched", "- if: $CI_MERGE_REQUEST_LABELS !~ /skip/", "production", 1, "where CI_MERGE_REQUEST_LABELS is unset"},
		{"not schedule", "- if: $CI_PIPELINE_SOURCE != \"schedule\"", "production", 1, "push and merge request pipelines"},
		{"source regex without push", "- if: $CI_PIPELINE_SOURCE !~ /^(schedule|web)$/", "production", 1, "push and merge request pipelines"},
		{"commit message", "- if: $CI_COMMIT_MESSAGE =~ /deploy/", "production", 1, "which whoever pushes writes"},
		{"commit title and branch set", "- if: $CI_COMMIT_BRANCH && $CI_COMMIT_TITLE =~ /^release/", "production", 1, "CI_COMMIT_TITLE"},
		{"open alternative", "- if: $CI_PIPELINE_SOURCE == \"schedule\" || $CI_COMMIT_MESSAGE =~ /deploy/", "production", 1, "CI_COMMIT_MESSAGE"},
		{"protected source in the project or labels", "- if: ($CI_MERGE_REQUEST_SOURCE_BRANCH_PROTECTED == \"true\" && $CI_MERGE_REQUEST_SOURCE_PROJECT_ID == $CI_PROJECT_ID) || $CI_MERGE_REQUEST_LABELS =~ /deploy/", "production", 1, "merge request pipeline from any branch"},
		// Still restricted.
		{"not push", "- if: $CI_PIPELINE_SOURCE != \"push\" && $CI_PIPELINE_SOURCE != \"merge_request_event\"", "production", 0, ""},
		{"commit message and main", "- if: $CI_COMMIT_MESSAGE =~ /deploy/ && $CI_COMMIT_BRANCH == \"main\"", "production", 0, ""},
		{"MR or protected source in the project", "- if: $CI_PIPELINE_SOURCE == \"merge_request_event\" && $CI_MERGE_REQUEST_SOURCE_BRANCH_PROTECTED == \"true\" && $CI_MERGE_REQUEST_SOURCE_PROJECT_ID == $CI_PROJECT_ID", "production", 0, ""},
		{"source regex excludes MR and push", "- if: $CI_PIPELINE_SOURCE !~ /^(push|merge_request_event)$/", "production", 0, ""},
		{"not schedule and own variable", "- if: $CI_PIPELINE_SOURCE != \"schedule\" && $DEPLOY == \"true\"", "production", 0, ""},
		{"MR target, tag", "- if: $CI_MERGE_REQUEST_TARGET_BRANCH_NAME == \"main\" && $CI_COMMIT_TAG", "production", 0, ""},
		// Still silent.
		{"all restrict", "- if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n    - if: $CI_COMMIT_TAG", "production", 0, ""},
		{"restricting if with changes", "- if: $CI_COMMIT_BRANCH == \"main\"\n      changes: [deploy/**/*]", "production", 0, ""},
		{"protected excluded first", "- if: $CI_COMMIT_REF_PROTECTED != \"true\"\n      when: never\n    - changes: [deploy/**/*]", "production", 0, ""},
		{"not default branch excluded", "- if: $CI_COMMIT_BRANCH != $CI_DEFAULT_BRANCH\n      when: never\n    - when: manual", "production", 0, ""},
		{"no tag excluded", "- if: $CI_COMMIT_TAG == null\n      when: never\n    - when: on_success", "production", 0, ""},
		{"tag pattern excluded", "- if: '$CI_COMMIT_TAG !~ /^v[0-9]+/'\n      when: never\n    - when: on_success", "production", 0, ""},
		{"branch pattern excluded", "- if: $CI_COMMIT_BRANCH !~ /^release-/\n      when: never\n    - when: manual", "production", 0, ""},
		{"exclusion in an or", "- if: $CI_PIPELINE_SOURCE == \"schedule\" || $CI_COMMIT_BRANCH != \"main\"\n      when: never\n    - when: manual", "production", 0, ""},
		{"never fallback", "- if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n    - when: never", "production", 0, ""},
		{"schedule source", "- if: $CI_PIPELINE_SOURCE == \"schedule\"", "production", 0, ""},
		{"web source", "- if: $CI_PIPELINE_SOURCE == \"web\"\n      when: manual", "production", 0, ""},
		{"own variable", "- if: $PIPELINE_TYPE == \"release\"", "production", 0, ""},
		{"staging", "- when: manual", "staging", 0, ""},
		{"review app", "- changes: [deploy/**/*]", "review/$CI_COMMIT_REF_SLUG", 0, ""},
		{"stop action", "- when: manual", "{name: production, action: stop}", 0, ""},
		{"resolved reference, then fallback", "- !reference [.rules, deploy]\n    - when: manual", "production", 1, "when: manual"},
		{"unresolved reference first", "- !reference [.elsewhere, rules]\n    - when: manual", "production", 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			y := ".rules:\n  deploy: [{if: $CI_COMMIT_TAG}]\ndeploy_prod:\n  rules:\n    " + tc.rules + "\n  environment: " + tc.env + "\n  script: [./deploy.sh]\n"
			f := findings013(t, y)
			if len(f) != tc.want {
				t.Fatalf("got %d findings, want %d: %+v\n%s", len(f), tc.want, f, y)
			}
			if tc.want == 1 && (!strings.Contains(f[0].Message, tc.why) || !strings.Contains(f[0].Message, "any branch can run this deployment")) {
				t.Errorf("message %q doesn't say %q", f[0].Message, tc.why)
			}
		})
	}
}

// MR-admitting entries only count when the workflow lets merge request
// pipelines run; a workflow that confines the pipeline to protected refs
// still suppresses the file.
func TestGL013_UnrestrictedRuleEntryWorkflow(t *testing.T) {
	job := `deploy:
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
      when: manual
  environment: production
  script: [./deploy.sh]
`
	if f := findings013(t, "workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH\n"+job); len(f) != 0 {
		t.Errorf("branch-only workflow: got %v, want none", f)
	}
	if f := findings013(t, "workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n    - if: $CI_COMMIT_BRANCH\n"+job); len(f) != 1 {
		t.Errorf("MR workflow: got %v, want one finding", f)
	}
	if f := findings013(t, "workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n"+strings.Replace(job, "    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: manual\n", "    - when: manual\n", 1)); len(f) != 0 {
		t.Errorf("protected workflow: got %v, want none", f)
	}
}

// The issue's two examples (#1486), and the rules inherited from a template.
func TestGL013_UnrestrictedRuleEntryIssueExamples(t *testing.T) {
	wf := "workflow:\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == \"merge_request_event\"'\n    - if: '$CI_COMMIT_BRANCH'\n"
	deploy := "deploy:\n  tags: [secure]\n  resource_group: prod\n  environment: production\n  script: [kubectl apply -f k8s/]\n  rules:\n"
	for name, rules := range map[string]string{
		"changes only":    "    - changes: [deploy/**/*]\n",
		"branch presence": "    - if: $CI_COMMIT_BRANCH\n      changes: [deploy/**/*]\n",
	} {
		if f := findings013(t, wf+deploy+rules); len(f) != 1 || f[0].Line != 11 {
			t.Errorf("%s: got %v, want one finding at the rules entry (line 11)", name, f)
		}
	}
	f := findings013(t, `.deploy:
  rules:
    - when: manual
deploy:
  extends: .deploy
  environment: production
  script: [./deploy.sh]
`)
	if len(f) != 1 || f[0].Job != "deploy" || f[0].Line != 3 {
		t.Errorf("inherited rules: got %v, want one finding in job deploy at line 3", f)
	}
}

// A ref-name comparison is open to a fork merge request whose branch has the
// same name, when MR pipelines can run (#1584).
func TestGL013_RefNameGate(t *testing.T) {
	const mrWorkflow = "workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n    - if: $CI_COMMIT_BRANCH\n"
	const branchWorkflow = "workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH\n    - if: $CI_COMMIT_TAG\n"
	for _, tc := range []struct {
		workflow, rules string
		want            bool
	}{
		{mrWorkflow, `- if: $CI_COMMIT_REF_NAME == "main"`, true},
		{mrWorkflow, `- if: '$CI_COMMIT_REF_NAME == $CI_DEFAULT_BRANCH'`, true},
		{mrWorkflow, `- if: $CI_DEFAULT_BRANCH == $CI_COMMIT_REF_NAME`, true},
		{mrWorkflow, `- if: $CI_COMMIT_REF_SLUG == "main"`, true},
		{mrWorkflow, `- if: '"main" == $CI_COMMIT_REF_NAME'`, true},
		{mrWorkflow, `- if: $CI_COMMIT_REF_NAME == "main" && $CI_PIPELINE_SOURCE != "schedule"`, true},
		{mrWorkflow, `- if: $CI_COMMIT_REF_NAME == "staging" || $CI_COMMIT_REF_NAME == "main"`, true},
		{"", `- if: $CI_COMMIT_REF_NAME == "main"`, true},

		{mrWorkflow, `- if: $CI_COMMIT_BRANCH == "main"`, false},
		{mrWorkflow, `- if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH`, false},
		{mrWorkflow, `- if: $CI_COMMIT_REF_NAME == "main" && $CI_COMMIT_REF_PROTECTED == "true"`, false},
		{mrWorkflow, `- if: $CI_COMMIT_REF_NAME == "main" && $CI_PIPELINE_SOURCE != "merge_request_event"`, false},
		{mrWorkflow, `- if: $CI_COMMIT_REF_NAME == "main" && $CI_PIPELINE_SOURCE == "push"`, false},
		{mrWorkflow, `- if: $CI_COMMIT_REF_NAME == "main" && $CI_COMMIT_BRANCH`, false},
		{mrWorkflow, `- if: $CI_COMMIT_REF_NAME == "main" && $CI_COMMIT_TAG`, false},
		{mrWorkflow, `- if: $CI_COMMIT_REF_NAME == "main" && $DEPLOY_ENABLED == "true"`, false},
		{mrWorkflow, "- if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: never\n    - if: $CI_COMMIT_REF_NAME == \"main\"", false},
		{branchWorkflow, `- if: $CI_COMMIT_REF_NAME == "main"`, false},
	} {
		t.Run(tc.workflow+tc.rules, func(t *testing.T) {
			f := findings013(t, tc.workflow+"deploy:\n  stage: deploy\n  environment: production\n  script: [./deploy.sh]\n  rules:\n    "+tc.rules+"\n")
			if !tc.want {
				if len(f) != 0 {
					t.Fatalf("expected no finding, got %v", f)
				}
				return
			}
			if len(f) != 1 || f[0].Severity != finding.Info || !strings.Contains(f[0].Message, "fork merge request") {
				t.Fatalf("expected one info finding about fork merge requests, got %v", f)
			}
		})
	}
}
