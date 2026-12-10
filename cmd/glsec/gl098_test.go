// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func gl098Files(t *testing.T, files map[string]string) []string {
	t.Helper()
	_, stdout, _ := runCLI(t, files, "--format", "json", "--only", "GL098")
	var out struct {
		Findings []jsonFinding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, stdout)
	}
	var got []string
	for _, f := range out.Findings {
		got = append(got, filepath.ToSlash(f.File))
	}
	sort.Strings(got)
	return got
}

// A rule that tests for merge_request_event is dead only in a child pipeline
// a merge request pipeline can start (#1586).
func TestGL098_ParentContext(t *testing.T) {
	const mrJob = "sast:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n"
	const mrWorkflow = "workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n"
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"child of an MR pipeline, and its include", map[string]string{
			".gitlab-ci.yml": mrWorkflow + "t:\n  trigger:\n    include: ci/child.yml\n",
			"ci/child.yml":   "include:\n  - local: ci/part.yml\n" + mrJob,
			"ci/part.yml":    strings.Replace(mrJob, "sast", "lint", 1),
		}, []string{"ci/child.yml", "ci/part.yml"}},
		{"grandchild", map[string]string{
			".gitlab-ci.yml": mrWorkflow + "t:\n  trigger:\n    include: ci/child.yml\n",
			"ci/child.yml":   "g:\n  trigger:\n    include: ci/grand.yml\n",
			"ci/grand.yml":   mrJob,
		}, []string{"ci/grand.yml"}},
		{"file the root pipeline also includes", map[string]string{
			".gitlab-ci.yml": mrWorkflow + "include:\n  - local: ci/part.yml\nt:\n  trigger:\n    include: ci/child.yml\n",
			"ci/child.yml":   "include:\n  - local: ci/part.yml\n",
			"ci/part.yml":    mrJob,
		}, nil},
		{"trigger never runs in an MR pipeline", map[string]string{
			".gitlab-ci.yml": "t:\n  trigger:\n    include: ci/child.yml\n  rules:\n    - changes: [ci/**/*]\n",
			"ci/child.yml":   mrJob,
		}, nil},
		{"workflow keeps MR pipelines out", map[string]string{
			".gitlab-ci.yml": "workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: never\n    - when: always\nt:\n  trigger:\n    include: ci/child.yml\n",
			"ci/child.yml":   mrJob,
		}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := gl098Files(t, c.files); strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}
