// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"

	"github.com/glsec/glsec/internal/parser"
	"github.com/glsec/glsec/internal/rule"
)

func gl099Count(t *testing.T, r rule.Rule, src string) int {
	t.Helper()
	doc, err := parser.Parse([]byte(src), "test.yml")
	if err != nil {
		t.Fatal(err)
	}
	return len(Check(r, doc, "test.yml"))
}

func TestGL099(t *testing.T) {
	cases := []struct {
		name, src string
		want      int
	}{
		{"job single-quoted if", "build:\n  script: [make]\n  rules:\n    - 'if: $CI_COMMIT_BRANCH'\n", 1},
		{"job double-quoted if", "build:\n  script: [make]\n  rules:\n    - \"if: $CI_COMMIT_BRANCH\"\n", 1},
		{"workflow", "workflow:\n  rules:\n    - 'if: $CI_PIPELINE_SOURCE == \"merge_request_event\"'\nb:\n  script: [x]\n", 1},
		{"quoted when", "build:\n  script: [make]\n  rules:\n    - if: $CI_COMMIT_TAG\n    - 'when: never'\n", 1},
		{"plain word", "build:\n  script: [make]\n  rules:\n    - always\n", 1},
		{"empty entry", "build:\n  script: [make]\n  rules:\n    -\n    - if: $CI_COMMIT_TAG\n", 1},
		{"boolean", "build:\n  script: [make]\n  rules:\n    - true\n", 1},
		{"inside nested list", "build:\n  script: [make]\n  rules:\n    - - if: $CI_COMMIT_TAG\n      - 'when: never'\n", 1},
		{"hidden template", ".base:\n  rules:\n    - 'if: $CI_COMMIT_BRANCH'\n", 1},
		{"include rules", "include:\n  - local: a.yml\n    rules:\n      - 'if: $CI_COMMIT_BRANCH'\nb:\n  script: [x]\n", 1},
		{"trigger include rules", "child:\n  trigger:\n    include:\n      - local: c.yml\n        rules:\n          - 'exists: [c.yml]'\n", 1},
		{"alias to a string", "x: &r 'if: $CI_COMMIT_TAG'\nbuild:\n  script: [make]\n  rules:\n    - *r\n", 1},
		{"input inside a quoted rule", "build:\n  script: [make]\n  rules:\n    - 'if: $[[ inputs.condition ]]'\n", 1},
		{"each entry", "build:\n  script: [make]\n  rules:\n    - 'if: $A'\n    - 'if: $B'\n", 2},

		{"mappings", "build:\n  script: [make]\n  rules:\n    - if: $CI_COMMIT_BRANCH\n    - when: never\n", 0},
		{"quoted if value", "build:\n  script: [make]\n  rules:\n    - if: '$CI_COMMIT_BRANCH == \"main\"'\n", 0},
		{"reference resolved", ".r:\n  rules:\n    - if: $CI_COMMIT_TAG\nbuild:\n  script: [make]\n  rules:\n    - !reference [.r, rules]\n    - when: never\n", 0},
		{"reference unresolved", "build:\n  script: [make]\n  rules:\n    - !reference [.elsewhere, rules]\n", 0},
		{"whole rules reference", "build:\n  script: [make]\n  rules: !reference [.elsewhere, rules]\n", 0},
		{"nested list of mappings", "build:\n  script: [make]\n  rules:\n    - - if: $CI_COMMIT_TAG\n      - when: never\n", 0},
		{"alias to a mapping", "x: &r {if: $CI_COMMIT_TAG}\nbuild:\n  script: [make]\n  rules:\n    - *r\n", 0},
		{"whole input", "build:\n  script: [make]\n  rules:\n    - $[[ inputs.extra-rules ]]\n    - \"$[[ inputs.more | expand_vars ]]\"\n", 0},
		{"rules in variables", "variables:\n  rules: 'if: x'\nbuild:\n  script: [make]\n", 0},
		{"script line", "build:\n  script:\n    - 'if: x'\n", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := gl099Count(t, GL099, c.src); got != c.want {
				t.Errorf("got %d findings, want %d", got, c.want)
			}
		})
	}
}

func TestGL099_Message(t *testing.T) {
	doc, err := parser.Parse([]byte("build:\n  script: [make]\n  rules:\n    - 'if: $CI_COMMIT_BRANCH'\n    - always\n"), "test.yml")
	if err != nil {
		t.Fatal(err)
	}
	fs := Check(GL099, doc, "test.yml")
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2", len(fs))
	}
	if !strings.Contains(fs[0].Message, "remove the quotes") || fs[0].Line != 4 || fs[0].Job != "build" {
		t.Errorf("quoted rule: %+v", fs[0])
	}
	if strings.Contains(fs[1].Message, "remove the quotes") || !strings.Contains(fs[1].Message, "is a string") {
		t.Errorf("plain word: %+v", fs[1])
	}
}

// The guard rules don't read a rejected rules: list as a missing guard.
func TestGL099_GuardRulesQuiet(t *testing.T) {
	cases := []struct {
		name   string
		r      rule.Rule
		broken string
		fixed  string
	}{
		{"GL053", GL053,
			"workflow:\n  rules:\n    - 'if: $CI_PIPELINE_SOURCE == \"push\"'\nb:\n  script: [x]\n",
			"workflow:\n  rules:\n    - when: always\nb:\n  script: [x]\n"},
		{"GL080", GL080,
			"deploy:\n  script: [./deploy.sh \"$DEPLOY_TOKEN\"]\n  environment: production\n  rules:\n    - 'if: $CI_COMMIT_BRANCH == \"main\"'\n",
			"deploy:\n  script: [./deploy.sh \"$DEPLOY_TOKEN\"]\n  environment: production\n  rules:\n    - when: always\n"},
		{"GL013", GL013,
			"deploy:\n  script: [./deploy.sh]\n  environment: production\n  rules:\n    - 'if: $CI_COMMIT_BRANCH == \"main\"'\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n",
			"deploy:\n  script: [./deploy.sh]\n  environment: production\n  rules:\n    - when: always\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n"},
		{"GL081", GL081,
			"deploy:\n  script: [./deploy.sh]\n  id_tokens:\n    T:\n      aud: https://vault.example.com\n  rules:\n    - 'if: $CI_COMMIT_BRANCH == \"main\"'\n",
			"deploy:\n  script: [./deploy.sh]\n  id_tokens:\n    T:\n      aud: https://vault.example.com\n  rules:\n    - when: always\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if gl099Count(t, c.r, c.fixed) == 0 {
				t.Fatalf("%s does not fire on the well-formed control", c.name)
			}
			if n := gl099Count(t, c.r, c.broken); n != 0 {
				t.Errorf("%s: got %d findings on rejected rules, want 0", c.name, n)
			}
		})
	}
}
