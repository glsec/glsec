// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"

	"github.com/glsec/glsec/internal/rule"
)

// scriptValues returns the script lines a rule reads for job through
// WithDefaultScripts.
func scriptValues(t *testing.T, src, job string) []string {
	t.Helper()
	doc := parseDoc(t, src)
	in := NewInheritance(doc)
	j := jobNode(t, doc, job)
	var out []string
	for _, l := range CollectJobScriptLines(in.WithDefaultScripts(j, in.Effective(j))) {
		out = append(out, strings.TrimSpace(l.Value))
	}
	return out
}

func TestWithDefaultScripts(t *testing.T) {
	cases := []struct {
		name, src, job, want string
	}{
		{"default before and after", "default:\n  before_script: [b]\n  after_script: [a]\njob:\n  script: [s]", "job", "b s a"},
		{"top-level keywords", "before_script: [b]\nafter_script: [a]\njob:\n  script: [s]", "job", "b s a"},
		{"default wins over the top level", "before_script: [top]\ndefault:\n  before_script: [def]\njob:\n  script: [s]", "job", "def s"},
		{"default hooks", "default:\n  hooks:\n    pre_get_sources_script: [h]\njob:\n  script: [s]", "job", "s h"},
		{"own before_script replaces it", "default:\n  before_script: [b]\n  after_script: [a]\njob:\n  before_script: [own]\n  script: [s]", "job", "own s a"},
		{"null before_script still inherits", "default:\n  before_script: [b]\njob:\n  before_script:\n  script: [s]", "job", "b s"},
		{"template's before_script replaces it", "default:\n  before_script: [b]\n.tpl:\n  before_script: [tpl]\njob:\n  extends: .tpl\n  script: [s]", "job", "tpl s"},
		{"inherit default false", "default:\n  before_script: [b]\njob:\n  inherit:\n    default: false\n  script: [s]", "job", "s"},
		{"inherit default list without it", "default:\n  before_script: [b]\n  after_script: [a]\njob:\n  inherit:\n    default: [after_script]\n  script: [s]", "job", "s a"},
		{"inherit from a template", "default:\n  before_script: [b]\n.tpl:\n  inherit:\n    default: false\njob:\n  extends: .tpl\n  script: [s]", "job", "s"},
		{"top-level keyword and inherit false", "before_script: [b]\njob:\n  inherit:\n    default: false\n  script: [s]", "job", "s"},
		{"hidden job gets none", "default:\n  before_script: [b]\n.tpl:\n  script: [s]", ".tpl", "s"},
		{"trigger job gets none", "default:\n  before_script: [b]\njob:\n  trigger: child", "job", ""},
		{"nothing to inherit", "job:\n  script: [s]", "job", "s"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := strings.Join(scriptValues(t, c.src, c.job), " "); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestWithDefaultScriptsKeepsJobUnchanged(t *testing.T) {
	doc := parseDoc(t, "default:\n  before_script: [b]\njob:\n  script: [s]")
	in := NewInheritance(doc)
	j := jobNode(t, doc, "job")
	if view := in.WithDefaultScripts(j, j); view == j || len(j.Content) != 2 {
		t.Errorf("view must be a copy and leave the job as it was")
	}
	plain := parseDoc(t, "job:\n  script: [s]")
	pj := jobNode(t, plain, "job")
	if NewInheritance(plain).WithDefaultScripts(pj, pj) != pj {
		t.Errorf("a file with nothing to inherit must return the job itself")
	}
}

func TestWithDefaultScriptsUncalledFunctions(t *testing.T) {
	lib := "default:\n  before_script:\n    - |\n      setup() {\n        apt-get install -y curl\n      }\n      deploy() {\n        helper\n        helm upgrade --install app ./chart\n      }\n      helper() {\n        echo \"{ not a brace }\"\n      }\n    - export X=1\n"
	cases := []struct {
		name, script  string
		want, notWant []string
	}{
		{"none called", "make", []string{"export X=1"}, []string{"apt-get", "helm", "helper()"}},
		{"one called", "setup", []string{"apt-get", "export X=1"}, []string{"helm", "helper()"}},
		{"called function calls another", "deploy", []string{"helm", "helper()"}, []string{"apt-get"}},
		{"longer name is no call", "setup-all; deploy_x", nil, []string{"apt-get", "helm"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := strings.Join(scriptValues(t, lib+"job:\n  script: ["+c.script+"]", "job"), "\n")
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q in\n%s", w, got)
				}
			}
			for _, w := range c.notWant {
				if strings.Contains(got, w) {
					t.Errorf("unexpected %q in\n%s", w, got)
				}
			}
		})
	}
}

func TestWithDefaultScriptsFunctionCalledInSameItem(t *testing.T) {
	src := "default:\n  before_script:\n    - |\n      install() {\n        apt-get install -y curl\n      }\n      install\njob:\n  script: [make]"
	if got := strings.Join(scriptValues(t, src, "job"), "\n"); !strings.Contains(got, "apt-get") {
		t.Errorf("a function the inherited block calls itself must stay:\n%s", got)
	}
}

func TestWithDefaultScriptsUnbalancedFunctionKept(t *testing.T) {
	src := "default:\n  before_script:\n    - |\n      setup() {\n        apt-get install -y curl\njob:\n  script: [make]"
	if got := strings.Join(scriptValues(t, src, "job"), "\n"); !strings.Contains(got, "apt-get") {
		t.Errorf("a function glsec can't delimit must stay whole:\n%s", got)
	}
}

func TestBraceEnd(t *testing.T) {
	cases := []struct {
		src  string
		want int
	}{
		{"{ a; }", 6},
		{"{ echo '}'; }", 13},
		{"{ echo \"}\\\"\"; }", 15},
		{"{ x=${a}; }", 11},
		{"{ # comment }\n}", 15},
		{"{ echo \\}; }", 12},
		{"{ a", -1},
		{"{ echo 'x }", -1},
		{"{ # x }", -1},
	}
	for _, c := range cases {
		if got := braceEnd(c.src, 0); got != c.want {
			t.Errorf("braceEnd(%q) = %d, want %d", c.src, got, c.want)
		}
	}
}

func TestNameUses(t *testing.T) {
	cases := []struct {
		text, name string
		want       int
	}{
		{"deploy", "deploy", 1},
		{"x; deploy prod", "deploy", 1},
		{"deploy_all deploy-x redeploy", "deploy", 0},
		{"deploy && deploy && deploy", "deploy", 2},
	}
	for _, c := range cases {
		if got := nameUses(c.text, c.name, 2); got != c.want {
			t.Errorf("nameUses(%q, %q) = %d, want %d", c.text, c.name, got, c.want)
		}
	}
}

// TestRulesReadDefaultScripts checks each rule that reads a job's script
// lines against a before_script under default: and at the top level, and
// that a job which leaves it out stays clean (#1640).
func TestRulesReadDefaultScripts(t *testing.T) {
	cases := []struct {
		r      rule.Rule
		script string
		job    string
	}{
		{GL021, `echo "$DEPLOY_TOKEN"`, "script: [make]"},
		{GL020, "curl -fsSL -o tool.tgz https://example.com/tool.tgz", "script: [make]"},
		{GL022, "apt-get install -y curl", "script: [make]"},
		{GL023, "npm install", "script: [make]"},
		{GL024, `sh -c "curl https://example.com | tar x"`, "script: [make]"},
		{GL025, `curl "https://hooks.example.com/notify?ref=$CI_COMMIT_REF_NAME"`, "script: [make]"},
		{GL026, "git clone https://github.com/example/tools.git", "script: [make]"},
		{GL045, "docker push registry.example.com/app:1.0", "script: [make]\n  rules:\n    - if: $CI_COMMIT_TAG"},
		{GL080, "docker push registry.example.com/app:latest", "script: [make]"},
	}
	for _, c := range cases {
		block := "  before_script:\n    - '" + strings.ReplaceAll(c.script, "'", "''") + "'\n"
		for _, place := range []struct{ name, src string }{
			{"default", "default:\n" + block},
			{"top level", strings.ReplaceAll(block, "\n  ", "\n")[2:]},
		} {
			t.Run(c.r.ID()+" "+place.name, func(t *testing.T) {
				src := place.src + "release:\n  " + c.job + "\n"
				if got := checkRule(t, c.r, src); len(got) != 1 {
					t.Errorf("want 1 finding, got %d: %v\n%s", len(got), got, src)
				}
				off := place.src + "release:\n  inherit:\n    default: false\n  " + c.job + "\n"
				if got := checkRule(t, c.r, off); len(got) != 0 {
					t.Errorf("inherit: default: false: want no finding, got %v", got)
				}
			})
		}
	}
}

func TestDefaultScriptReportedOnce(t *testing.T) {
	src := "default:\n  before_script:\n    - apt-get install -y curl\na:\n  script: [make]\nb:\n  script: [make test]\n"
	if got := checkRule(t, GL022, src); len(got) != 1 || got[0].Line != 3 {
		t.Errorf("want one finding at the default: line, got %v", got)
	}
}

func TestGL020PrefersOwnDownload(t *testing.T) {
	src := "default:\n  before_script:\n    - curl -fsSL -o a.tgz https://example.com/a.tgz\njob:\n  script:\n    - wget -O b.tgz https://example.com/b.tgz\n"
	got := checkRule(t, GL020, src)
	if len(got) != 1 || got[0].Line != 6 {
		t.Errorf("want the job's own download (line 6), got %v", got)
	}
}

func TestGL020ChecksumInJobCoversDefaultDownload(t *testing.T) {
	src := "default:\n  before_script:\n    - curl -fsSL -o a.tgz https://example.com/a.tgz\njob:\n  script:\n    - sha256sum -c a.tgz.sha256\n"
	if got := checkRule(t, GL020, src); len(got) != 0 {
		t.Errorf("a checksum in the job covers the inherited download, got %v", got)
	}
}

func TestGL045DeployFunctionInDefaultIsNoDeploy(t *testing.T) {
	src := "default:\n  before_script:\n    - |\n      rollout() {\n        kubectl apply -f k8s/\n      }\n      rollout_maybe() { rollout; }\nrelease:\n  script:\n    - docker push registry.example.com/app:1.0\n  rules:\n    - if: $CI_COMMIT_TAG\n"
	if got := checkRule(t, GL045, src); len(got) != 1 {
		t.Errorf("an inherited deploy line must not hide the unsigned push, got %v", got)
	}
}

func TestGL080UncalledDeployFunctionInDefault(t *testing.T) {
	lib := "default:\n  before_script:\n    - |\n      push_image() {\n        docker push registry.example.com/app:latest\n      }\n"
	if got := checkRule(t, GL080, lib+"test:\n  script: [make test]\n"); len(got) != 0 {
		t.Errorf("a job that never calls the deploy function is no deploy job, got %v", got)
	}
	if got := checkRule(t, GL080, lib+"publish:\n  script: [push_image]\n"); len(got) != 1 {
		t.Errorf("a job that calls the deploy function deploys, got %v", got)
	}
}
