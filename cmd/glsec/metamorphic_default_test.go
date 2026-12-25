// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/glsec/glsec/internal/parser"
)

// defaultKeys are the keywords default: can hold, in the order a rewrite
// writes them.
// https://docs.gitlab.com/ci/yaml/#default
var defaultKeys = []string{
	"after_script", "artifacts", "before_script", "cache", "hooks", "id_tokens",
	"image", "interruptible", "retry", "services", "tags", "timeout",
}

// globalKeys are the deprecated top-level forms of default: keywords.
var globalKeys = []string{"image", "services", "before_script", "after_script", "cache"}

// TestMetamorphicDefault moves a keyword every job sets identically into
// default:, and back out of default: into every job (#1641). GitLab runs the
// same pipeline either way. A line that moves into default: may be reported
// once at the default: line instead of once per job, and a message may name
// default: as the source, so the comparison is per rule and severity: a rule
// that fires on one side must fire on the other.
func TestMetamorphicDefault(t *testing.T) {
	var paths []string
	for _, dir := range []string{"fixtures", "corpus"} {
		found, err := filepath.Glob(filepath.Join("..", "..", "testdata", dir, "*.yml"))
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, found...)
	}
	used := map[string]bool{}
	applied := map[string]int{}
	for _, tr := range []struct {
		name  string
		apply func(string) (string, error)
	}{
		{"hoist-into-default", rewrite(hoistIntoDefault)},
		{"copy-out-of-default", rewrite(copyOutOfDefault)},
	} {
		t.Run(tr.name, func(t *testing.T) {
			for _, path := range paths {
				name := filepath.Base(filepath.Dir(path)) + "/" + filepath.Base(path)
				t.Run(name, func(t *testing.T) {
					src, err := os.ReadFile(path) //nolint:gosec // G304: the repository's own test pipelines
					if err != nil {
						t.Fatal(err)
					}
					out, err := tr.apply(string(src))
					if errors.Is(err, errNotApplicable) {
						t.Skip("transformation doesn't apply")
					}
					if err != nil {
						t.Fatal(err)
					}
					applied[tr.name]++
					orig, errOut, _, ok := metamorphicFindings(t, string(src))
					if !ok {
						t.Fatalf("glsec can't scan the original:\n%s", errOut)
					}
					got, errOut, _, ok := metamorphicFindings(t, out)
					if !ok {
						t.Fatalf("glsec can't scan the rewritten pipeline:\n%s\n%s", errOut, out)
					}
					var unexpected []string
					for _, d := range firingDiff(orig, got) {
						key := tr.name + "/" + d.Rule
						if reason, ok := knownDefaultDifferences[key]; ok {
							used[key] = true
							t.Logf("known difference (%s): %s", reason, d)
							continue
						}
						unexpected = append(unexpected, d.String())
					}
					if len(unexpected) > 0 {
						t.Errorf("rules fire differently:\n%s\nrewritten pipeline:\n%s", strings.Join(unexpected, "\n"), out)
					}
				})
			}
		})
	}
	for _, name := range []string{"hoist-into-default", "copy-out-of-default"} {
		if applied[name] == 0 {
			t.Errorf("%s applied to no pipeline in testdata", name)
		}
	}
	for key, reason := range knownDefaultDifferences {
		if !used[key] {
			t.Errorf("knownDefaultDifferences entry %s (%s) no longer differs anywhere: remove it", key, reason)
		}
	}
}

// knownDefaultDifferences lists "transform/rule" pairs that fire differently
// for a known reason, with the issue that fixes it.
var knownDefaultDifferences = map[string]string{
	"hoist-into-default/GL009": "id_tokens: under default: is not read yet (#1637)",
	"hoist-into-default/GL081": "id_tokens: under default: is not read yet (#1637)",
}

// firingDiff returns, per rule and severity, the ones that fire in only one
// of the two lists: removed ones in orig only, added ones in got only. Job
// and message are left out.
func firingDiff(orig, got []metamorphicFinding) []findingDiff {
	fires := func(fs []metamorphicFinding) map[metamorphicFinding]bool {
		out := map[metamorphicFinding]bool{}
		for _, f := range fs {
			out[metamorphicFinding{Rule: f.Rule, Severity: f.Severity}] = true
		}
		return out
	}
	a, b := fires(orig), fires(got)
	var out []findingDiff
	for f := range a {
		if !b[f] {
			out = append(out, findingDiff{f, false})
		}
	}
	for f := range b {
		if !a[f] {
			out = append(out, findingDiff{f, true})
		}
	}
	slices.SortFunc(out, func(x, y findingDiff) int { return strings.Compare(x.String(), y.String()) })
	return out
}

// defaultRewritable reports whether moving keys between default: and the
// jobs keeps the pipeline the same, and returns its visible jobs: no job may
// extend another, choose what it inherits, trigger a pipeline (a trigger
// job takes no default: keywords) or lack a script:, no mapping may repeat
// a key, and there must be a job.
func defaultRewritable(root *yaml.Node) ([]*yaml.Node, bool) {
	if root.Kind != yaml.MappingNode {
		return nil, false
	}
	var jobs []*yaml.Node
	ok := true
	parser.EachJob(root, func(name, job *yaml.Node) {
		if strings.HasPrefix(name.Value, ".") || name.Value == "spec" {
			return
		}
		for _, key := range []string{"extends", "inherit", "trigger", "run"} {
			if parser.FindKey(job, key) != nil {
				ok = false
			}
		}
		// A job without script: can be a partial override that GitLab merges
		// into an included job, which default: reaches too.
		if parser.FindKey(job, "script") == nil {
			ok = false
		}
		jobs = append(jobs, job)
	})
	// A duplicate key is reported as such, and a rewrite would drop one.
	for _, m := range append([]*yaml.Node{root}, jobs...) {
		seen := map[string]bool{}
		for i := 0; i+1 < len(m.Content); i += 2 {
			if seen[m.Content[i].Value] {
				ok = false
			}
			seen[m.Content[i].Value] = true
		}
	}
	return jobs, ok && len(jobs) > 0
}

// hoistIntoDefault moves each default: keyword that every visible job sets
// to the same value into default:. It needs a file without default: and
// without the deprecated top-level keywords.
func hoistIntoDefault(root *yaml.Node) bool {
	expandAnchors(root)
	jobs, ok := defaultRewritable(root)
	if !ok || parser.FindKey(root, "default") != nil {
		return false
	}
	for _, key := range globalKeys {
		if parser.FindKey(root, key) != nil {
			return false
		}
	}
	def := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, key := range defaultKeys {
		first := parser.FindKey(jobs[0], key)
		if first == nil {
			continue
		}
		same := true
		for _, job := range jobs[1:] {
			if v := parser.FindKey(job, key); v == nil || !sameYAML(first, v) {
				same = false
				break
			}
		}
		if !same {
			continue
		}
		def.Content = append(def.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, deepCopy(first))
		for _, job := range jobs {
			removeKey(job, key)
		}
	}
	if len(def.Content) == 0 {
		return false
	}
	root.Content = append([]*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "default"}, def}, root.Content...)
	return true
}

// copyOutOfDefault copies each default: keyword, and each deprecated
// top-level one, that no visible job sets itself into every visible job, and
// removes it from default: and the top level.
func copyOutOfDefault(root *yaml.Node) bool {
	expandAnchors(root)
	jobs, ok := defaultRewritable(root)
	if !ok {
		return false
	}
	// A keyword some job sets itself stays: there default: is a value no job
	// may use, which rules still check where it is written.
	inherited := func(key string) bool {
		for _, job := range jobs {
			if parser.FindKey(job, key) != nil {
				return false
			}
		}
		return true
	}
	var keys, values []*yaml.Node
	if def := parser.FindKey(root, "default"); def != nil && def.Kind == yaml.MappingNode {
		for _, key := range defaultKeys {
			if v := parser.FindKey(def, key); v != nil && inherited(key) {
				keys, values = append(keys, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}), append(values, v)
				removeKey(def, key)
			}
		}
		if len(def.Content) == 0 {
			removeKey(root, "default")
		}
	}
	for _, key := range globalKeys {
		v := parser.FindKey(root, key)
		if v == nil || !inherited(key) {
			continue
		}
		removeKey(root, key)
		if slices.ContainsFunc(keys, func(k *yaml.Node) bool { return k.Value == key }) {
			continue // default: wins over the top-level keyword
		}
		keys, values = append(keys, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}), append(values, v)
	}
	if len(keys) == 0 {
		return false
	}
	for _, job := range jobs {
		for i, k := range keys {
			if parser.FindKey(job, k.Value) == nil {
				job.Content = append(job.Content, deepCopy(k), deepCopy(values[i]))
			}
		}
	}
	return true
}

// sameYAML compares two nodes by kind, tag, value and children; style,
// position and comments don't count.
func sameYAML(a, b *yaml.Node) bool {
	if a.Kind != b.Kind || a.ShortTag() != b.ShortTag() || a.Value != b.Value || len(a.Content) != len(b.Content) {
		return false
	}
	for i := range a.Content {
		if !sameYAML(a.Content[i], b.Content[i]) {
			return false
		}
	}
	return true
}

func removeKey(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}
