// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
	"gopkg.in/yaml.v3"
)

type gl099 struct{}

var GL099 = &gl099{}

func (r *gl099) ID() string { return "GL099" }

var quotedRuleRe = mustCompilePrefiltered(`^\s*(if|when|changes|exists|variables|allow_failure|needs|start_in|interruptible)\s*:`)

// Check reports rules: entries that are not a mapping, such as a quoted
// 'if: …'. GitLab rejects the whole pipeline for them (#1589).
func (r *gl099) Check(doc *yaml.Node, file string) []finding.Finding {
	mapping := parser.Unwrap(doc)
	if mapping.Kind != yaml.MappingNode {
		return nil
	}
	var out []finding.Finding
	seen := map[*yaml.Node]bool{}
	report := func(rules *yaml.Node, where, job string) {
		for _, entry := range malformedRuleEntries(rules) {
			if seen[entry] {
				continue
			}
			seen[entry] = true
			out = append(out, finding.Finding{
				RuleID:   "GL099",
				Severity: finding.Error,
				Job:      job,
				Message:  gl099Message(entry, where),
				File:     file,
				Line:     entry.Line,
				Col:      entry.Column,
			})
		}
	}
	if wf := parser.FindKey(mapping, "workflow"); wf != nil {
		report(parser.FindKey(wf, "rules"), "workflow:rules", "")
	}
	parser.EachJob(mapping, func(name, job *yaml.Node) {
		report(parser.FindKey(job, "rules"), "rules", name.Value)
	})
	eachIncludeItem(doc, func(item *yaml.Node, job string) {
		if item.Kind == yaml.MappingNode {
			report(parser.FindKey(item, "rules"), "include:rules", job)
		}
	})
	return out
}

var scalarKind = map[string]string{"!!str": "string", "!!int": "number", "!!float": "number", "!!bool": "boolean"}

func gl099Message(entry *yaml.Node, where string) string {
	if entry.Kind == yaml.AliasNode && entry.Alias != nil {
		entry = entry.Alias
	}
	rejects := "GitLab rejects the pipeline (\"rule config should be a hash\")"
	if where == "include:rules" {
		rejects = "GitLab rejects the pipeline"
	}
	switch {
	case entry.Kind != yaml.ScalarNode:
		return fmt.Sprintf("%s entry is not a mapping: %s", where, rejects)
	case entry.Tag == "!!null":
		return fmt.Sprintf("%s entry is empty: %s — remove the bare \"-\" or give it if:, changes:, exists: or when:", where, rejects)
	case entry.Tag == "!!str" && quotedRuleRe.MatchString(entry.Value):
		return fmt.Sprintf("%s entry %q is a string, not a mapping: %s — remove the quotes around it", where, preview(entry.Value), rejects)
	case scalarKind[entry.Tag] == "":
		return fmt.Sprintf("%s entry %q is not a mapping: %s — each entry needs keys such as if:, changes:, exists: or when:", where, preview(entry.Value), rejects)
	default:
		return fmt.Sprintf("%s entry %q is a %s, not a mapping: %s — each entry needs keys such as if:, changes:, exists: or when:", where, preview(entry.Value), scalarKind[entry.Tag], rejects)
	}
}

func preview(s string) string {
	r := []rune(s)
	if len(r) > maxKeyPreview {
		return string(r[:maxKeyPreview]) + "…"
	}
	return s
}
