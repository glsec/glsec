// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
)

func gl098Findings(t *testing.T, src string, mrParent bool) []finding.Finding {
	t.Helper()
	doc, err := parser.Parse([]byte(src), "child.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc.Child, doc.MergeRequestParent = true, mrParent
	return GL098.CheckDocument(doc, "child.yml")
}

func TestGL098(t *testing.T) {
	cases := []struct {
		name, src string
		want      []finding.Severity
	}{
		{"job gate", "sast:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n", []finding.Severity{finding.Info}},
		{"single quotes, reversed", "sast:\n  script: [x]\n  rules:\n    - if: '\"merge_request_event\" == $CI_PIPELINE_SOURCE'\n", []finding.Severity{finding.Info}},
		{"regex", "sast:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE =~ /^merge_request/\n", []finding.Severity{finding.Info}},
		{"other source too", "sast:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"push\" || $CI_PIPELINE_SOURCE == \"merge_request_event\"\n", []finding.Severity{finding.Info}},
		{"and another operand", "sast:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\" && $RUN_SAST\n", []finding.Severity{finding.Info}},
		{"hidden template", ".mr:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n", []finding.Severity{finding.Info}},
		{"workflow", "workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n    - if: $CI_COMMIT_TAG\nb:\n  script: [x]\n", []finding.Severity{finding.Info}},
		{"never then open", "deploy:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: never\n    - if: $CI_COMMIT_REF_NAME == $CI_DEFAULT_BRANCH\n", []finding.Severity{finding.Warn}},
		{"never then default", "deploy:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: never\n    - when: on_success\n", []finding.Severity{finding.Warn}},

		{"never last", "a:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: never\n", nil},
		{"never before nevers only", "a:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: never\n    - when: never\n", nil},
		{"parent_pipeline first", "a:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"parent_pipeline\"\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n", nil},
		{"entry without if first", "a:\n  script: [x]\n  rules:\n    - when: always\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n", nil},
		{"or merge request variable", "a:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\" || $CI_MERGE_REQUEST_IID\n", nil},
		{"or parent_pipeline", "a:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\" || $CI_PIPELINE_SOURCE == \"parent_pipeline\"\n", nil},
		{"regex matching parent_pipeline", "a:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE =~ /merge_request_event|parent_pipeline/\n", nil},
		{"negation", "a:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE != \"merge_request_event\"\n", nil},
		{"other source only", "a:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"schedule\"\n", nil},
		{"merge request variable", "a:\n  script: [x]\n  rules:\n    - if: $CI_MERGE_REQUEST_IID\n", nil},
		{"reference", "a:\n  script: [x]\n  rules:\n    - !reference [.mr, rules]\n", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := gl098Findings(t, c.src, true)
			var sev []finding.Severity
			for _, f := range got {
				sev = append(sev, f.Severity)
			}
			if len(sev) != len(c.want) || len(sev) > 0 && sev[0] != c.want[0] {
				t.Fatalf("got %v, want %v: %v", sev, c.want, got)
			}
			for _, f := range got {
				if !strings.Contains(f.Message, "$CI_MERGE_REQUEST_IID") {
					t.Errorf("message lacks the fix: %s", f.Message)
				}
			}
		})
	}
}

func TestGL098_NeedsMergeRequestParent(t *testing.T) {
	src := "sast:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n"
	if got := gl098Findings(t, src, false); len(got) != 0 {
		t.Fatalf("child no merge request pipeline starts: %v", got)
	}
	doc, err := parser.Parse([]byte(src), "f.yml")
	if err != nil {
		t.Fatal(err)
	}
	if got := Check(GL098, doc, "f.yml"); len(got) != 0 {
		t.Fatalf("file scanned on its own: %v", got)
	}
}

func TestTriggerCanRunInMR(t *testing.T) {
	const trig = "  trigger:\n    include: child.yml\n"
	cases := []struct {
		name, src string
		want      bool
	}{
		{"workflow admits MR, no rules", "workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n    - if: $CI_COMMIT_BRANCH\nt:\n" + trig, true},
		{"job rule admits MR", "t:\n" + trig + "  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n", true},
		{"merge request variable", "t:\n" + trig + "  rules:\n    - if: $CI_MERGE_REQUEST_IID\n", true},
		{"only merge_requests", "t:\n" + trig + "  only: [merge_requests]\n", true},
		{"no rule, another job asks for MR pipelines", "t:\n" + trig + "  rules:\n    - when: always\nmr:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n", true},
		{"ref-name rule, another job asks", "t:\n" + trig + "  rules:\n    - if: $CI_COMMIT_REF_NAME == \"main\"\nmr:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n", true},

		{"no workflow, no rules", "t:\n" + trig, false},
		{"no workflow, changes only", "t:\n" + trig + "  rules:\n    - changes: [a/**/*]\n", false},
		{"only changes", "t:\n" + trig + "  only:\n    changes: [a/**/*]\n", false},
		{"branch rule", "t:\n" + trig + "  rules:\n    - if: $CI_COMMIT_BRANCH == \"main\"\nmr:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n", false},
		{"other source", "t:\n" + trig + "  rules:\n    - if: $CI_PIPELINE_SOURCE == \"web\"\nmr:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n", false},
		{"MR excluded first", "t:\n" + trig + "  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: never\n    - when: always\n", false},
		{"workflow excludes MR first", "workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: never\n    - if: $CI_COMMIT_REF_NAME == $CI_DEFAULT_BRANCH\nt:\n" + trig, false},
		{"workflow without MR", "workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH\n    - if: $CI_COMMIT_TAG\nt:\n" + trig + "  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc, err := parser.Parse([]byte(c.src), ".gitlab-ci.yml")
			if err != nil {
				t.Fatal(err)
			}
			job := parser.FindKey(parser.Unwrap(doc.Root), "t")
			if got := TriggerCanRunInMR(doc.Root, doc.Root, job); got != c.want {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}
