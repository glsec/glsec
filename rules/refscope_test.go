// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"

	"github.com/glsec/glsec/internal/parser"
	"gopkg.in/yaml.v3"
)

func TestNewRefScope(t *testing.T) {
	for name, tc := range map[string]struct {
		workflow                   string
		protectedOnly, mrPipelines bool
	}{
		"no workflow":       {"", false, true},
		"default branch":    {"workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n", true, false},
		"branches only":     {"workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH\n", false, false},
		"branch and MR":     {"workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n    - if: $CI_COMMIT_BRANCH\n", false, true},
		"unconditional":     {"workflow:\n  rules:\n    - when: always\n", false, true},
		"protected and MR":  {"workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n    - if: $CI_COMMIT_TAG\n", false, true},
		"tags, never first": {"workflow:\n  rules:\n    - if: $CI_COMMIT_MESSAGE =~ /wip/\n      when: never\n    - if: $CI_COMMIT_TAG\n", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			doc, err := parser.Parse([]byte(tc.workflow+"job:\n  script: [true]\n"), "test.yml")
			if err != nil {
				t.Fatal(err)
			}
			s := newRefScope(parser.Unwrap(doc.Root))
			if s.protectedOnly != tc.protectedOnly || s.mrPipelines != tc.mrPipelines {
				t.Errorf("got %+v, want protectedOnly=%v mrPipelines=%v", s, tc.protectedOnly, tc.mrPipelines)
			}
		})
	}
}

func TestIncludeRulesProtectedOnly(t *testing.T) {
	for rules, want := range map[string]bool{
		"- if: $CI_COMMIT_TAG\n":                                              true,
		"- if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n":                     true,
		"- if: $CI_COMMIT_TAG =~ /^v/\n- if: $CI_COMMIT_BRANCH == \"main\"\n": true,
		"- if: $CI_COMMIT_TAG\n- when: always\n":                              false,
		"- exists: [Dockerfile]\n":                                            false,
		"- if: $CI_COMMIT_BRANCH\n":                                           false,
		"- if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n":              false,
		"- if: $SKIP == \"1\"\n  when: never\n- if: $CI_COMMIT_TAG\n":         true,
	} {
		doc := parseDoc(t, "rules:\n"+indent(rules))
		if got := IncludeRulesProtectedOnly(parser.FindKey(parser.Unwrap(doc), "rules")); got != want {
			t.Errorf("rules\n%s: got %v, want %v", rules, got, want)
		}
	}
}

func indent(s string) string {
	return "  " + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n  ") + "\n"
}

// include: rules read as a job's own rules: (#1531).
func TestIncludeRulesRestricted(t *testing.T) {
	for _, tc := range []struct {
		rules       string
		child, want bool
	}{
		{"- if: $CI_PIPELINE_SOURCE == \"schedule\" && $KIND == \"daily\"\n", false, true},
		{"- if: $CI_PIPELINE_SOURCE == \"web\"\n", false, true},
		{"- if: $DEPLOY_DOCS == \"true\"\n", false, true},
		{"- if: $CI_COMMIT_TAG\n", false, true},
		{"- if: $CI_PIPELINE_SOURCE == \"schedule\"\n- when: always\n", false, false},
		{"- exists: [Dockerfile]\n", false, false},
		{"- changes: [docs/**]\n", false, false},
		{"- if: $CI_COMMIT_BRANCH\n", false, false},
		{"- if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n", false, false},
		{"- if: $CI_PIPELINE_SOURCE == \"parent_pipeline\"\n", false, true},
		{"- if: $CI_PIPELINE_SOURCE == \"parent_pipeline\"\n", true, false},
		{"- if: $SKIP\n  when: never\n", false, false},
		{"- if: $SKIP\n  when: never\n- if: $CI_PIPELINE_SOURCE == \"schedule\"\n", false, true},
		{"- !reference [.rules, schedule]\n", false, false},
		{"- if: $CI_PIPELINE_SOURCE != \"schedule\"\n", false, false},
		{"- if: $CI_COMMIT_MESSAGE =~ /(infra|all)/\n", false, false},
		{"- if: $CI_MERGE_REQUEST_TARGET_BRANCH_NAME == \"development\"\n", false, false},
		{"- if: $CI_COMMIT_BRANCH == \"development\"\n- if: $CI_MERGE_REQUEST_TARGET_BRANCH_NAME == \"development\"\n", false, false},
		{"- if: $CI_PIPELINE_SOURCE == \"push\"\n", false, false},
		{"- if: $CI_PIPELINE_SOURCE == \"push\" && $CI_COMMIT_BRANCH == \"main\"\n- if: $FORCE_BUILD == \"true\"\n", false, true},
		{"- if: $CI_PIPELINE_SOURCE == \"schedule\" || $CI_COMMIT_BRANCH\n", false, false},
		{"- if: ($CI_PIPELINE_SOURCE == \"web\")\n", false, true},
		{"- if: $DEPLOY != \"false\"\n", false, false},
		{"- if: $KIND =~ /daily/\n", false, true},
	} {
		doc := parseDoc(t, "rules:\n"+indent(tc.rules))
		if got := IncludeRulesRestricted(parser.FindKey(parser.Unwrap(doc), "rules"), tc.child); got != tc.want {
			t.Errorf("rules (child %v)\n%s: got %v, want %v", tc.child, tc.rules, got, tc.want)
		}
	}
	if IncludeRulesRestricted(nil, false) {
		t.Error("no rules: restricts nothing")
	}
}

func TestOpenOnAnyBranch(t *testing.T) {
	for _, tc := range []struct {
		expr string
		mr   bool
		open bool
	}{
		{`$CI_PIPELINE_SOURCE != "schedule"`, false, true},
		{`$CI_PIPELINE_SOURCE != "push"`, false, false},
		{`$CI_PIPELINE_SOURCE != "push"`, true, true},
		{`$CI_PIPELINE_SOURCE !~ /push|merge_request_event/`, true, false},
		{`$CI_PIPELINE_SOURCE !~ /^PUSH$/i`, false, false},
		{`$CI_PIPELINE_SOURCE !~ /(/`, false, false},
		{`$CI_PIPELINE_SOURCE == "push"`, false, false},
		{`$CI_COMMIT_MESSAGE =~ /\[deploy\]/`, false, true},
		{`$CI_COMMIT_AUTHOR == "Jane <j@example.com>"`, false, true},
		{`$CI_COMMIT_DESCRIPTION`, false, true},
		{`$CI_MERGE_REQUEST_TARGET_BRANCH_NAME == "main"`, false, false},
		{`$CI_MERGE_REQUEST_TARGET_BRANCH_NAME == "main"`, true, true},
		{`$CI_MERGE_REQUEST_IID != null`, false, false},
		{`$CI_MERGE_REQUEST_IID == null`, false, true},
		{`$CI_MERGE_REQUEST_IID == ""`, false, true},
		{`$CI_MERGE_REQUEST_SOURCE_BRANCH_PROTECTED == "true"`, true, false},
		{`$CI_MERGE_REQUEST_SOURCE_BRANCH_PROTECTED != "true"`, true, false},
		{`$CI_MERGE_REQUEST_APPROVED == "true"`, true, false},
		{`$CI_MERGE_REQUEST_EVENT_TYPE == "merge_train"`, true, false},
		{`($CI_COMMIT_MESSAGE =~ /x/) && $CI_COMMIT_BRANCH`, false, true},
		{`$CI_COMMIT_MESSAGE =~ /x/ && $CI_COMMIT_REF_PROTECTED == "true"`, false, false},
		{`$CI_COMMIT_MESSAGE =~ /x/ && ($A || $B)`, false, false},
		{`$DEPLOY == "true" || $CI_PIPELINE_SOURCE != "schedule"`, false, true},
		{`$CI_COMMIT_BRANCH`, false, true},
		{`$CI_COMMIT_MESSAGE =~ /x/ || ($CI_COMMIT_BRANCH`, false, false},
	} {
		if got := openOnAnyBranch(tc.expr, tc.mr) != ""; got != tc.open {
			t.Errorf("openOnAnyBranch(%q, mr=%v) = %v, want %v", tc.expr, tc.mr, got, tc.open)
		}
	}
}

func TestIfAdmitsMR(t *testing.T) {
	for expr, want := range map[string]bool{
		`$CI_PIPELINE_SOURCE == "merge_request_event"`:                                                 true,
		`"merge_request_event" == $CI_PIPELINE_SOURCE`:                                                 true,
		`$CI_PIPELINE_SOURCE =~ /^(push|merge_request_event)$/`:                                        true,
		`$CI_PIPELINE_SOURCE =~ /merge_request/`:                                                       true,
		`$CI_PIPELINE_SOURCE == "merge_request_event" && $CI_MERGE_REQUEST_IID`:                        true,
		`$CI_PIPELINE_SOURCE == "merge_request_event" || $CI_COMMIT_BRANCH == "main"`:                  true,
		`$CI_PIPELINE_SOURCE == "merge_request_event" || $CI_PIPELINE_SOURCE != "push"`:                true,
		`$CI_COMMIT_TAG && ($CI_PIPELINE_SOURCE == "merge_request_event" || $X)`:                       true,
		`$CI_PIPELINE_SOURCE != "merge_request_event"`:                                                 false,
		`$CI_PIPELINE_SOURCE !~ /^(push|merge_request_event)$/`:                                        false,
		`$CI_PIPELINE_SOURCE !~ /merge_request_event/`:                                                 false,
		`$CI_PIPELINE_SOURCE !~ /^schedule$/ && $CI_PIPELINE_SOURCE == "merge_request_event"`:          true,
		`$CI_PIPELINE_SOURCE == "merge_request_event" && $CI_PIPELINE_SOURCE != "merge_request_event"`: false,
		`$CI_PIPELINE_SOURCE == "push" && $CI_PIPELINE_SOURCE == "merge_request_event"`:                false,
		`$CI_PIPELINE_SOURCE == "push"`:                                                                false,
		`$CI_COMMIT_BRANCH`:                                                                            false,
		`$CI_PIPELINE_SOURCE == "merge_request_event" || ($CI_COMMIT_BRANCH`:                           true,
		`$CI_PIPELINE_SOURCE != "merge_request_event" || ($CI_COMMIT_BRANCH`:                           false,
	} {
		if got := ifAdmitsMR(expr); got != want {
			t.Errorf("ifAdmitsMR(%q) = %v, want %v", expr, got, want)
		}
	}
}

func TestRunsOnProtectedRefsOnlyAcross(t *testing.T) {
	parse := func(src string) *yaml.Node {
		var n yaml.Node
		if err := yaml.Unmarshal([]byte(src), &n); err != nil {
			t.Fatal(err)
		}
		return &n
	}
	templates := parse(".is_main:\n  if: $CI_COMMIT_BRANCH == \"main\"\n.any:\n  if: $CI_COMMIT_BRANCH\n.main_rules:\n  - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n  - when: never\n.one_rule:\n  if: $CI_COMMIT_TAG\n")
	for _, tc := range []struct {
		name, job string
		want      bool
	}{
		{"if from another file", "rules:\n  - if: !reference [.is_main, if]\n  - when: never\n", true},
		{"open if from another file", "rules:\n  - if: !reference [.any, if]\n", false},
		{"whole rules entry list", "rules:\n  - !reference [.main_rules]\n", true},
		{"whole rules entry mapping", "rules:\n  - !reference [.one_rule]\n", true},
		{"unresolved entry", "rules:\n  - !reference [.missing]\n", false},
		{"unresolved if", "rules:\n  - if: !reference [.missing, if]\n", false},
		{"no reference", "rules:\n  - if: $CI_COMMIT_BRANCH == \"main\"\n", false},
		{"no rules", "script: [x]\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := parse("start:\n" + indent(tc.job) + "  trigger: {include: c.yml}\n")
			job := parser.FindKey(parser.Unwrap(doc), "start")
			if got := RunsOnProtectedRefsOnlyAcross(doc, job, []*yaml.Node{doc, templates}); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWorkflowRefNameGate(t *testing.T) {
	const mrJob = "test:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n"
	for name, tc := range map[string]struct {
		src           string
		protectedOnly bool
	}{
		"ref name, MR job":           {"workflow:\n  rules:\n    - if: $CI_COMMIT_REF_NAME == \"main\"\n" + mrJob, false},
		"default branch, MR job":     {"workflow:\n  rules:\n    - if: $CI_COMMIT_REF_NAME == $CI_DEFAULT_BRANCH\n" + mrJob, false},
		"ref slug, only MRs":         {"workflow:\n  rules:\n    - if: $CI_COMMIT_REF_SLUG == \"main\"\ntest:\n  script: [x]\n  only: [merge_requests]\n", false},
		"ref name, MR template":      {"include:\n  - template: Workflows/MergeRequest-Pipelines.gitlab-ci.yml\nworkflow:\n  rules:\n    - if: $CI_COMMIT_REF_NAME == \"main\"\n", false},
		"ref name, no MR job":        {"workflow:\n  rules:\n    - if: $CI_COMMIT_REF_NAME == \"main\"\nb:\n  script: [x]\n", true},
		"commit branch, MR job":      {"workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"main\"\n" + mrJob, true},
		"ref name and protected":     {"workflow:\n  rules:\n    - if: $CI_COMMIT_REF_NAME == \"main\" && $CI_COMMIT_REF_PROTECTED == \"true\"\n" + mrJob, true},
		"ref name and push":          {"workflow:\n  rules:\n    - if: $CI_COMMIT_REF_NAME == \"main\" && $CI_PIPELINE_SOURCE == \"push\"\n" + mrJob, true},
		"tag":                        {"workflow:\n  rules:\n    - if: $CI_COMMIT_TAG\n" + mrJob, true},
		"MR job, workflow drops MRs": {"workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: never\n    - if: $CI_COMMIT_REF_NAME == \"main\"\n" + mrJob, true},
		"MR never first":             {"workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: never\n    - if: $CI_COMMIT_REF_NAME == \"main\"\n" + mrJob, true},
	} {
		t.Run(name, func(t *testing.T) {
			var doc yaml.Node
			if err := yaml.Unmarshal([]byte(tc.src), &doc); err != nil {
				t.Fatal(err)
			}
			if got := workflowRestrictsToProtected(parser.Unwrap(&doc)); got != tc.protectedOnly {
				t.Errorf("protectedOnly = %v, want %v", got, tc.protectedOnly)
			}
		})
	}
}

// A ref-name workflow with a merge request job no longer silences the deploy
// rules for the whole file (#1607).
func TestWorkflowRefNameGate_Rules(t *testing.T) {
	src := "workflow:\n  rules:\n    - if: $CI_COMMIT_REF_NAME == \"main\"\n" +
		"test:\n  script: [x]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n" +
		"publish:\n  script: [npm publish]\n  rules:\n    - when: always\n"
	if n := len(findings080(t, src)); n != 1 {
		t.Errorf("GL080: got %d findings, want 1", n)
	}
	quiet := strings.Replace(src, "$CI_COMMIT_REF_NAME", "$CI_COMMIT_BRANCH", 1)
	if n := len(findings080(t, quiet)); n != 0 {
		t.Errorf("GL080 with $CI_COMMIT_BRANCH workflow: got %d findings, want 0", n)
	}
}
