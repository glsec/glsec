// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

// A job that extends a hidden job from a GitLab CI/CD template glsec has a
// copy of is judged with what it inherits (#1580). The template itself is
// context only: its own jobs are GitLab's and are not reported.
func TestIncludeTemplate_HiddenJobInherited(t *testing.T) {
	const publish = "publish:\n  extends: .artifact_central_login\n  image: node:22.11.0\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n  script: [npm publish]\n"
	for name, include := range map[string]string{
		"list":           "include:\n  - template: Artifact-Central/Login.gitlab-ci.yml\n",
		"single mapping": "include:\n  template: Artifact-Central/Login.gitlab-ci.yml\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, _ := scanIncludes(t, map[string]string{".gitlab-ci.yml": include + publish})
			for _, rule := range []string{"GL080", "GL081"} {
				if !hasFinding(got, ".gitlab-ci.yml "+rule) {
					t.Errorf("%s not reported for a merge-request-only job with the template's id_tokens: %v", rule, got)
				}
			}
			for _, g := range got {
				if len(g) > 9 && g[:9] == "template:" {
					t.Errorf("finding reported in the template itself: %v", got)
				}
			}
		})
	}
}

// Without include: the hidden job is unknown, so the job stays skipped, and a
// template glsec has no copy of stays unread.
func TestIncludeTemplate_UnknownStaysUnread(t *testing.T) {
	for name, include := range map[string]string{
		"no include":       "",
		"unknown template": "include:\n  - template: Example/Unknown.gitlab-ci.yml\n",
		"path traversal":   "include:\n  - template: ../../../go.mod\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, _ := scanIncludes(t, map[string]string{".gitlab-ci.yml": include + "publish:\n  extends: .artifact_central_login\n  image: node:22.11.0\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n  script: [npm publish]\n"})
			if hasFinding(got, ".gitlab-ci.yml GL081") {
				t.Errorf("GL081 reported without the template's id_tokens: %v", got)
			}
		})
	}
}

// A template's rules: reach a job of the same name that the pipeline
// overrides, as GitLab merges them: Terraform-Module's deploy job runs on
// tags only, through Terraform/Module-Base, which it includes itself.
func TestIncludeTemplate_OverriddenJobKeepsTemplateRules(t *testing.T) {
	got, _ := scanIncludes(t, map[string]string{
		".gitlab-ci.yml": "include:\n  - template: Terraform-Module.gitlab-ci.yml\ndeploy:\n  script:\n    - 'curl --header \"JOB-TOKEN: ${CI_JOB_TOKEN}\" --upload-file m.tgz \"${CI_API_V4_URL}/projects/${CI_PROJECT_ID}/packages/terraform/modules/m/local/1.0.0/file\"'\n",
	})
	if hasFinding(got, ".gitlab-ci.yml GL080") {
		t.Errorf("GL080 reported although the template's deploy job runs on tags only: %v", got)
	}
}

// A template included twice, from the root and from a local include, joins
// the pipeline once and still reaches the job.
func TestIncludeTemplate_IncludedTwice(t *testing.T) {
	const tpl = "include:\n  - template: Artifact-Central/Login.gitlab-ci.yml\n"
	got, _ := scanIncludes(t, map[string]string{
		".gitlab-ci.yml": tpl + "  - local: ci/more.yml\npublish:\n  extends: .artifact_central_login\n  image: node:22.11.0\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n  script: [npm publish]\n",
		"ci/more.yml":    tpl + "build:\n  image: alpine:3.20.3\n  script: [make]\n",
	})
	if !hasFinding(got, ".gitlab-ci.yml GL081") {
		t.Errorf("GL081 not reported: %v", got)
	}
}

// Configuration that comes entirely from a template is GitLab's: a job that
// only overrides the template job's rules: isn't reported for the template's
// artifacts:, while its own artifacts: still are (#1580).
func TestIncludeTemplate_TemplateConfigNotReported(t *testing.T) {
	const tpl = "include:\n  - template: Jobs/Deploy.gitlab-ci.yml\nproduction:\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"main\"\n"
	got, _ := scanIncludes(t, map[string]string{".gitlab-ci.yml": tpl})
	if hasFinding(got, ".gitlab-ci.yml GL005") {
		t.Errorf("GL005 reported for the template's artifacts: %v", got)
	}
	got, _ = scanIncludes(t, map[string]string{".gitlab-ci.yml": tpl + "  artifacts:\n    paths: [out/]\n"})
	if !hasFinding(got, ".gitlab-ci.yml GL005") {
		t.Errorf("GL005 not reported for the job's own artifacts: %v", got)
	}
}
