// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"strings"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
	"gopkg.in/yaml.v3"
)

type gl098 struct{}

var GL098 = &gl098{}

func (r *gl098) ID() string { return "GL098" }

// Check reads a file on its own, without the parent pipeline that would make
// it a child one, so it reports nothing.
func (r *gl098) Check(*yaml.Node, string) []finding.Finding { return nil }

// CheckDocument reports rules:if conditions that test $CI_PIPELINE_SOURCE for
// merge_request_event in a child pipeline a merge request pipeline can start
// (#1586). There the pipeline source is always parent_pipeline, so the
// condition is never true.
func (r *gl098) CheckDocument(doc *parser.Document, file string) []finding.Finding {
	if !doc.MergeRequestParent {
		return nil
	}
	mapping := parser.Unwrap(doc.Root)
	if mapping.Kind != yaml.MappingNode {
		return nil
	}
	var out []finding.Finding
	if wf := parser.FindKey(mapping, "workflow"); wf != nil {
		out = append(out, gl098Rules(parser.FindKey(wf, "rules"), file, "")...)
	}
	parser.EachJob(mapping, func(name, job *yaml.Node) {
		out = append(out, gl098Rules(parser.FindKey(job, "rules"), file, name.Value)...)
	})
	return out
}

func gl098Rules(rules *yaml.Node, file, job string) []finding.Finding {
	if rules == nil || rules.Kind != yaml.SequenceNode || parser.IsReference(rules) {
		return nil
	}
	var out []finding.Finding
	for i, item := range rules.Content {
		if item.Kind != yaml.MappingNode || parser.IsReference(item) {
			return out
		}
		never := ruleExcludes(item)
		ifNode := parser.FindKey(item, "if")
		if ifNode == nil || ifNode.Kind != yaml.ScalarNode {
			if ifNode == nil && !never && unconditionalEntry(item) {
				return out
			}
			continue
		}
		expr := trimOuterParens(strings.TrimSpace(ifNode.Value))
		if !never && parentPipelineOnlyRe.MatchString(expr) && unconditionalEntry(item) {
			return out
		}
		if !testsMRSource(expr) || !neverTrueInChild(expr) {
			continue
		}
		if never && !laterEntryAdmits(rules.Content[i+1:]) {
			continue
		}
		out = append(out, gl098Finding(ifNode, file, job, never))
	}
	return out
}

func gl098Finding(ifNode *yaml.Node, file, job string, never bool) finding.Finding {
	subject, runs := fmt.Sprintf("job %q", job), "the job"
	if job == "" {
		subject, runs = "workflow:rules", "the child pipeline"
	}
	f := finding.Finding{
		RuleID: "GL098",
		Job:    job,
		File:   file,
		Line:   ifNode.Line,
		Col:    ifNode.Column,
	}
	if never {
		f.Severity = finding.Warn
		f.Message = fmt.Sprintf("%s: if: %s with when: never excludes nothing in this child pipeline, whose pipeline source is always parent_pipeline: %s runs for a merge request, which this rule meant to keep it out of; test $CI_MERGE_REQUEST_IID instead", subject, ifNode.Value, runs)
		return f
	}
	f.Severity = finding.Info
	f.Message = fmt.Sprintf("%s: if: %s is never true in this child pipeline, whose pipeline source is always parent_pipeline: this rule never lets %s run for a merge request; test $CI_MERGE_REQUEST_IID instead", subject, ifNode.Value, runs)
	return f
}

// unconditionalEntry reports a rules entry that matches whatever its if:
// says about the ref: no changes: or exists: narrows it.
func unconditionalEntry(item *yaml.Node) bool {
	return parser.FindKey(item, "changes") == nil && parser.FindKey(item, "exists") == nil
}

// laterEntryAdmits reports whether a rules entry after a when: never one can
// let the job run, so the exclusion has something to keep out.
func laterEntryAdmits(items []*yaml.Node) bool {
	for _, item := range items {
		if item.Kind != yaml.MappingNode || !ruleExcludes(item) {
			return true
		}
	}
	return false
}

// testsMRSource reports whether an expression has an operand that selects
// merge_request_event as the pipeline source.
func testsMRSource(expr string) bool {
	for _, alt := range splitTopLevel(trimOuterParens(expr), "||") {
		for _, op := range splitTopLevel(trimOuterParens(alt), "&&") {
			op = trimOuterParens(strings.TrimSpace(op))
			if len(splitTopLevel(op, "||")) > 1 {
				if testsMRSource(op) {
					return true
				}
				continue
			}
			if m := ciVarTestRe.FindStringSubmatch(op); m != nil && m[1] == "CI_PIPELINE_SOURCE" && (m[2] == "==" || m[2] == "=~") && sourceMatches(m[2], m[3], "merge_request_event") {
				return true
			}
			if mrSourceRe.MatchString(op) {
				return true
			}
		}
	}
	return false
}

// neverTrueInChild reports whether an expression is false wherever the
// pipeline source is parent_pipeline: each || alternative requires, in one of
// its && operands, a pipeline source other than parent_pipeline. An
// expression glsec can't split counts as able to be true.
func neverTrueInChild(expr string) bool {
	alts := splitTopLevel(trimOuterParens(expr), "||")
	if alts == nil {
		return false
	}
	for _, alt := range alts {
		dead := false
		for _, op := range splitTopLevel(trimOuterParens(alt), "&&") {
			op = trimOuterParens(strings.TrimSpace(op))
			if len(splitTopLevel(op, "||")) > 1 {
				dead = dead || neverTrueInChild(op)
				continue
			}
			if m := ciVarTestRe.FindStringSubmatch(op); m != nil && m[1] == "CI_PIPELINE_SOURCE" && (m[2] == "==" || m[2] == "=~") && !sourceMatches(m[2], m[3], "parent_pipeline") {
				dead = true
			} else if mrSourceRe.MatchString(op) && !strings.Contains(op, "=~") {
				dead = true
			}
		}
		if !dead {
			return false
		}
	}
	return true
}
