// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

// Whether a job can run on an unprotected ref or in a merge request pipeline,
// read from its rules: and the file's workflow:rules (#1493). GitLab evaluates
// rules: in order and uses the first entry that matches; a final when: entry
// matches on every ref.

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/glsec/glsec/internal/parser"
	"gopkg.in/yaml.v3"
)

// refScope is what a file's workflow:rules let through.
type refScope struct {
	// protectedOnly: the workflow admits protected refs only, so no job in
	// the file runs on an unprotected branch or in a merge request pipeline.
	protectedOnly bool
	// mrPipelines: merge request pipelines can run.
	mrPipelines bool
	// childOpen: the file is a child pipeline that a trigger job starts on
	// any ref, so if: $CI_PIPELINE_SOURCE == "parent_pipeline" restricts
	// nothing (#1502).
	childOpen bool
}

// docContext is what a pipeline file's place in the pipeline adds to its
// own configuration (#1502).
type docContext struct {
	// protected: every trigger job or include: entry that brings the file in
	// runs on protected refs only.
	protected bool
	// child: the file is a child pipeline, or a file one includes.
	child bool
	// restricted: every include: entry that pulls the file in has rules:
	// that don't let it run on an arbitrary branch (#1531).
	restricted bool
}

func contextOf(doc *parser.Document) docContext {
	c := docContext{protected: doc.ProtectedByParent, child: doc.Child, restricted: doc.RestrictedByInclude}
	if p := doc.IncludedBy; p != nil {
		c.protected = c.protected || p.ProtectedByParent
		c.child = c.child || p.Child
		c.restricted = c.restricted || p.RestrictedByInclude
	}
	return c
}

// scope returns the file's refScope with its context applied.
func (c docContext) scope(mapping *yaml.Node) refScope {
	s := newRefScope(mapping)
	s.childOpen = c.child && !c.protected
	return s
}

func newRefScope(mapping *yaml.Node) refScope {
	return refScope{
		protectedOnly: workflowRestrictsToProtected(mapping),
		mrPipelines:   !workflowRestrictsSource(mapping) || workflowAdmitsMR(mapping),
	}
}

// openEntry returns the first rules: entry that lets the job run on any ref,
// and why; nil when every entry is restricted, the rules can't be read, or
// the workflow already keeps unprotected refs out.
func (s refScope) openEntry(rules *yaml.Node) (*yaml.Node, string) {
	if s.protectedOnly {
		return nil, ""
	}
	return unrestrictedRuleEntry(rules, s.mrPipelines, false, s.childOpen)
}

// fallbackEntry is openEntry narrowed to entries without if: (#1498): a
// when: fallback such as - when: manual, or changes:/exists: alone, which is
// also true for new branches. An if: that only tests that a branch is set, or
// one that admits merge request pipelines, is not counted.
func (s refScope) fallbackEntry(rules *yaml.Node) (*yaml.Node, string) {
	if s.protectedOnly {
		return nil, ""
	}
	return unrestrictedRuleEntry(rules, s.mrPipelines, true, s.childOpen)
}

type guardState int

const (
	guardAbsent      guardState = iota // no rules:/only:/except: at all
	guardIneffective                   // rules: present but no if:/changes:/exists: condition
	guardEffective                     // has a real restriction
)

// unrestrictedRuleEntry returns the first rules: entry that can run the job
// on any ref, and why (#1486). GitLab runs the job by the first entry that
// matches, so one such entry is enough, whatever the others restrict. An
// entry counts when it has no if: (changes:, exists: or when: alone), when
// its if: only tests that a branch is set, or when it admits merge request
// pipelines, which build the MR's unmerged source commit. An earlier when:
// never entry that keeps unprotected refs out restricts every entry after
// it. Other if: conditions (a pipeline source such as schedule or web, a
// project's own variable) depend on settings the file doesn't show and are
// left alone, as are rules glsec can't read (!reference).
func unrestrictedRuleEntry(rules *yaml.Node, mrPipelines, withoutIfOnly, childOpen bool) (*yaml.Node, string) {
	if rules == nil || rules.Kind != yaml.SequenceNode || parser.IsReference(rules) {
		return nil, ""
	}
	mrExcluded := false
	for _, item := range rules.Content {
		if parser.IsReference(item) || item.Kind != yaml.MappingNode {
			return nil, ""
		}
		ifNode := parser.FindKey(item, "if")
		if ifNode != nil && ifNode.Kind != yaml.ScalarNode {
			return nil, ""
		}
		if ruleExcludes(item) {
			if ifNode != nil && ifAdmitsMR(ifNode.Value) {
				mrExcluded = true
			}
			// The narrow form only reports an entry without if: when nothing
			// before it can keep a ref out: an exclusion glsec can't read,
			// such as one on the pipeline source, may be what limits the
			// fallback after it (#1498).
			if ifNode == nil || excludesUnprotected(ifNode.Value) || withoutIfOnly {
				return nil, ""
			}
			continue
		}
		if ifNode == nil {
			return item, ruleEntryWithoutIf(item)
		}
		expr := trimOuterParens(strings.TrimSpace(ifNode.Value))
		// In a child pipeline that a trigger job starts on any ref, the
		// pipeline source is always parent_pipeline (#1502).
		if childOpen && parentPipelineOnlyRe.MatchString(expr) {
			return item, fmt.Sprintf("if: %s is true in every child pipeline, and the trigger job starts this one on any branch", ifNode.Value)
		}
		if withoutIfOnly {
			continue
		}
		switch {
		case branchPresenceRe.MatchString(expr):
			return item, fmt.Sprintf("if: %s only checks that a branch is set", ifNode.Value)
		case mrPipelines && ifAdmitsMR(expr) && !ifRestrictsToProtected(expr):
			return item, fmt.Sprintf("if: %s admits merge request pipelines, which deploy the MR's source commit before anyone merged it", ifNode.Value)
		}
		if mrPipelines && !mrExcluded && refNameGateOpen(expr) {
			return item, fmt.Sprintf("if: %s %s", ifNode.Value, refNameGateWhy)
		}
		if why := openOnAnyBranch(expr, mrPipelines); why != "" {
			return item, fmt.Sprintf("if: %s %s", ifNode.Value, why)
		}
	}
	return nil, ""
}

func ruleEntryWithoutIf(item *yaml.Node) string {
	for _, key := range []string{"changes", "exists"} {
		if parser.FindKey(item, key) != nil {
			return "with " + key + ": and no if: matches on every branch"
		}
	}
	if w := parser.FindKey(item, "when"); w != nil && w.Kind == yaml.ScalarNode {
		return fmt.Sprintf("when: %s has no if: and matches on every branch", w.Value)
	}
	return "has no if: and matches on every branch"
}

var (
	// parentPipelineOnlyRe matches an if: that only tests that the pipeline
	// is a child pipeline.
	parentPipelineOnlyRe = mustCompilePrefiltered(`^\$\{?CI_PIPELINE_SOURCE\}?\s*==\s*["']parent_pipeline["']$`)
	// branchPresenceRe matches an if: that only tests that the pipeline has a
	// branch or ref name, which every branch does.
	branchPresenceRe = mustCompilePrefiltered(`^\$\{?CI_COMMIT_(?:BRANCH|REF_NAME)\}?(?:\s*!=\s*(?:null|""|''))?$`)
	// unprotectedExclusionRe matches a when: never condition that is true on
	// every unprotected ref: not protected, not the default or a named branch,
	// no tag, or a branch or tag that doesn't match a pattern (an unset
	// variable matches no pattern, so merge request pipelines are out too).
	unprotectedExclusionRe = mustCompilePrefiltered(`^(?:\$\{?CI_COMMIT_REF_PROTECTED\}?\s*(?:!=\s*["']true["']|==\s*["']false["'])|\$\{?CI_COMMIT_(?:BRANCH|REF_NAME)\}?\s*!=\s*(?:\$\{?CI_DEFAULT_BRANCH\}?|["'][^"']+["'])|\$\{?CI_DEFAULT_BRANCH\}?\s*!=\s*\$\{?CI_COMMIT_(?:BRANCH|REF_NAME)\}?|\$\{?CI_COMMIT_TAG\}?\s*==\s*(?:null|""|'')|\$\{?CI_COMMIT_(?:BRANCH|REF_NAME|TAG)\}?\s*!~\s*/.*/[a-z]*)$`)
)

// excludesUnprotected reports whether a when: never condition keeps every
// unprotected ref out: one of its || alternatives does, and an && alternative
// does when each of its operands does.
func excludesUnprotected(expr string) bool {
	alts := splitTopLevel(trimOuterParens(strings.TrimSpace(expr)), "||")
	for _, alt := range alts {
		all := true
		for _, op := range splitTopLevel(trimOuterParens(strings.TrimSpace(alt)), "&&") {
			if !unprotectedExclusionRe.MatchString(trimOuterParens(strings.TrimSpace(op))) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

var (
	// mrSourceRe matches an operand that requires a merge request pipeline
	// by its source, in either operand order.
	mrSourceRe = mustCompilePrefiltered(`^(?:\$\{?CI_PIPELINE_SOURCE\}?\s*(?:==\s*["']merge_request_event["']|=~\s*/[^/]*merge_request[^/]*/[a-z]*)|["']merge_request_event["']\s*==\s*\$\{?CI_PIPELINE_SOURCE\}?)$`)
	// mrVarRe matches an operand that tests a merge request variable for
	// presence or a value; these are only set in merge request pipelines.
	mrVarRe = mustCompilePrefiltered(`^(?:\$\{?CI_MERGE_REQUEST_\w+\}?(?:\s*(?:==|=~)\s*(.+))?|(["'][^"']*["'])\s*==\s*\$\{?CI_MERGE_REQUEST_\w+\}?)$`)
	// branchOrTagRe matches an operand that tests the branch or tag of a
	// branch or tag pipeline; both are unset in a merge request pipeline.
	branchOrTagRe = mustCompilePrefiltered(`\$\{?CI_COMMIT_(?:BRANCH|TAG)\b`)
)

// runsOnlyInMRPipelines reports whether every rule that lets the job run
// requires a merge request pipeline, or only: names merge_requests alone.
func runsOnlyInMRPipelines(in *Inheritance, job *yaml.Node) bool {
	if rules := in.Key(job, "rules"); rules != nil {
		if rules.Kind != yaml.SequenceNode {
			return false
		}
		saw := false
		for _, item := range rules.Content {
			if item.Kind != yaml.MappingNode {
				return false
			}
			if ruleExcludes(item) {
				continue
			}
			ifNode := parser.FindKey(item, "if")
			if ifNode == nil || ifNode.Kind != yaml.ScalarNode || !ifRequiresMR(ifNode.Value) {
				return false
			}
			saw = true
		}
		return saw
	}
	return onlyMergeRequests(in.Key(job, "only"))
}

var (
	mrProtectedSourceRe = mustCompilePrefiltered(`^\$\{?CI_MERGE_REQUEST_SOURCE_BRANCH_PROTECTED\}?\s*==\s*["']true["']$`)
	mrSameProjectRe     = mustCompilePrefiltered(`^\$\{?CI_MERGE_REQUEST_SOURCE_PROJECT_(ID|PATH)\}?\s*==\s*\$\{?CI_(?:MERGE_REQUEST_)?PROJECT_(ID|PATH)\}?$|^\$\{?CI_(?:MERGE_REQUEST_)?PROJECT_(ID|PATH)\}?\s*==\s*\$\{?CI_MERGE_REQUEST_SOURCE_PROJECT_(ID|PATH)\}?$`)
)

// protectedSameProjectSource reports && operands that test both that the
// merge request's source branch is protected and that it is in the project
// itself (#1543). Then only who may push to a protected branch of the project
// reaches the job. The protection test alone doesn't do: in a merge request
// from a fork, the fork's own settings decide it, and a maintainer can run
// such a merge request's pipeline in the parent project.
func protectedSameProjectSource(ops []string) bool {
	protected, same := false, false
	for _, op := range ops {
		op = trimOuterParens(strings.TrimSpace(op))
		protected = protected || mrProtectedSourceRe.MatchString(op)
		if m := mrSameProjectRe.FindStringSubmatch(op); m != nil && m[1]+m[3] == m[2]+m[4] {
			same = true
		}
	}
	return protected && same
}

// ifRequiresMR reports whether a rules:if expression is true only in a merge
// request pipeline: every || alternative requires one, and of && operands
// one does while none tests a branch or tag, and the source branch isn't
// required to be a protected one of the project itself.
func ifRequiresMR(expr string) bool {
	expr = trimOuterParens(strings.TrimSpace(expr))
	alts := splitTopLevel(expr, "||")
	if alts == nil {
		return false
	}
	if len(alts) > 1 {
		for _, alt := range alts {
			if !ifRequiresMR(alt) {
				return false
			}
		}
		return true
	}
	ops := splitTopLevel(expr, "&&")
	if protectedSameProjectSource(ops) {
		return false
	}
	if len(ops) > 1 {
		requires := false
		for _, op := range ops {
			if branchOrTagRe.MatchString(op) {
				return false
			}
			requires = requires || ifRequiresMR(op)
		}
		return requires
	}
	if mrSourceRe.MatchString(expr) {
		return true
	}
	m := mrVarRe.FindStringSubmatch(expr)
	if m == nil {
		return false
	}
	v := strings.TrimSpace(m[1] + m[2])
	return v != "null" && v != `""` && v != "''"
}

// onlyMergeRequests reports whether a legacy only: clause admits nothing but
// merge_requests.
func onlyMergeRequests(n *yaml.Node) bool {
	if n == nil {
		return false
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Value == "merge_requests"
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode || c.Value != "merge_requests" {
				return false
			}
		}
		return len(n.Content) > 0
	case yaml.MappingNode:
		// variables: and changes: narrow the refs further.
		return onlyMergeRequests(parser.FindKey(n, "refs"))
	}
	return false
}

// jobAdmitsMR reports whether a job's guard lets a merge-request pipeline run
// it: a rules:if that matches merge_request_event (and is not a when: never
// exclusion), or a legacy only: merge_requests clause.
func jobAdmitsMR(job *yaml.Node) bool {
	if onlyAdmitsMR(parser.FindKey(job, "only")) {
		return true
	}
	rules := parser.FindKey(job, "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return false
	}
	for _, item := range rules.Content {
		if item.Kind != yaml.MappingNode {
			continue
		}
		if ruleExcludes(item) {
			continue
		}
		if ifNode := parser.FindKey(item, "if"); ifNode != nil && ifNode.Kind == yaml.ScalarNode && ifAdmitsMR(ifNode.Value) {
			return true
		}
	}
	return false
}

// onlyAdmitsMR reports whether a legacy only: clause admits merge_requests, in
// any of its scalar / sequence / refs: mapping shapes.
func onlyAdmitsMR(n *yaml.Node) bool {
	if n == nil {
		return false
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Value == "merge_requests"
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if onlyAdmitsMR(c) {
				return true
			}
		}
	case yaml.MappingNode:
		if refs := parser.FindKey(n, "refs"); refs != nil {
			return onlyAdmitsMR(refs)
		}
	}
	return false
}

// ruleExcludes reports whether a rules item is a when: never exclusion, which
// blocks rather than admits the sources it matches.
func ruleExcludes(item *yaml.Node) bool {
	w := parser.FindKey(item, "when")
	return w != nil && w.Kind == yaml.ScalarNode && w.Value == "never"
}

// ifAdmitsMR reports whether a rules:if expression admits merge-request
// pipelines (#1542): one || alternative selects merge_request_event as the
// pipeline source (==, or =~ with a regex that matches it) and no && operand
// of it keeps merge requests out (!= or !~ that matches merge_request_event,
// == or =~ on another source). Other operands are not weighed here. An
// operand glsec can't parse that names merge_request_event counts as
// selecting it unless it negates; an expression whose parentheses don't
// balance falls back to that reading of the whole.
func ifAdmitsMR(expr string) bool {
	alts := splitTopLevel(trimOuterParens(strings.TrimSpace(expr)), "||")
	if alts == nil {
		return namesMRSource(expr)
	}
	for _, alt := range alts {
		selects, excludes := false, false
		for _, op := range splitTopLevel(trimOuterParens(alt), "&&") {
			op = trimOuterParens(strings.TrimSpace(op))
			if inner := splitTopLevel(op, "||"); len(inner) > 1 {
				selects = selects || ifAdmitsMR(op)
				continue
			}
			if mrSourceRe.MatchString(op) {
				if m := ciVarTestRe.FindStringSubmatch(op); m != nil && m[2] == "=~" && !operandMatches("!~", m[3], "merge_request_event") {
					excludes = true
				} else {
					selects = true
				}
				continue
			}
			if m := ciVarTestRe.FindStringSubmatch(op); m != nil && m[1] == "CI_PIPELINE_SOURCE" {
				switch m[2] {
				case "!=", "!~":
					excludes = excludes || operandMatches(m[2], m[3], "merge_request_event")
				case "==":
					excludes = true // another source; mrSourceRe took merge_request_event
				case "=~":
					excludes = excludes || !operandMatches("!~", m[3], "merge_request_event")
					selects = selects || operandMatches("!~", m[3], "merge_request_event")
				}
				continue
			}
			selects = selects || namesMRSource(op)
		}
		if selects && !excludes {
			return true
		}
	}
	return false
}

// namesMRSource is the plain reading of an expression glsec doesn't parse: it
// names merge_request_event and doesn't negate.
func namesMRSource(expr string) bool {
	return strings.Contains(expr, "merge_request_event") && !strings.Contains(expr, "!=") && !strings.Contains(expr, "!~")
}

var (
	// $CI_COMMIT_BRANCH / $CI_COMMIT_REF_NAME equal to the default branch or a
	// named branch, in either operand order.
	protDefaultBranchPat = mustCompilePrefiltered(`^\$CI_COMMIT_(BRANCH|REF_NAME)\s*==\s*\$CI_DEFAULT_BRANCH$|^\$CI_DEFAULT_BRANCH\s*==\s*\$CI_COMMIT_(BRANCH|REF_NAME)$`)
	protNamedBranchPat   = mustCompilePrefiltered(`^\$CI_COMMIT_(BRANCH|REF_NAME)\s*==\s*['"][^'"]+['"]$`)
	// A tag pipeline: the variable alone, a regex match on it, or != null.
	// A quoted operand ($CI_COMMIT_TAG =~ "/^v.*$/") is only true in a tag
	// pipeline too, however GitLab reads it (#1550).
	protTagPat       = mustCompilePrefiltered(`^\$CI_COMMIT_TAG(\s*=~\s*(?:/.*/[a-z]*|"[^"]*"|'[^']*')|\s*!=\s*null)?$`)
	protProtectedPat = mustCompilePrefiltered(`^\$CI_COMMIT_REF_PROTECTED\s*==\s*['"]true['"]$`)
)

// ifRestrictsToProtected reports whether a rules:if expression confines the job
// to a protected ref, tag, or a named branch: the default branch, a tag, an
// explicit CI_COMMIT_REF_PROTECTED == "true", an explicit branch equality, or
// a protected merge request source branch in the project itself (#1543).
//
// && binds tighter than ||, as in GitLab. Every || alternative must restrict,
// because any one of them admits the pipeline; of && operands, one restricting
// operand is enough. An expression whose parentheses don't balance restricts
// nothing, so the error is a finding rather than a silenced one.
func ifRestrictsToProtected(expr string) bool {
	expr = trimOuterParens(strings.TrimSpace(expr))
	if alts := splitTopLevel(expr, "||"); len(alts) > 1 {
		for _, alt := range alts {
			if !ifRestrictsToProtected(alt) {
				return false
			}
		}
		return true
	}
	if ops := splitTopLevel(expr, "&&"); len(ops) > 1 {
		if protectedSameProjectSource(ops) {
			return true
		}
		for _, op := range ops {
			if ifRestrictsToProtected(op) {
				return true
			}
		}
		return false
	}
	return operandRestrictsToProtected(expr)
}

// splitTopLevel splits expr at sep where sep is outside parentheses, quotes
// and /regex/ literals. It returns nil if the parentheses don't balance.
func splitTopLevel(expr, sep string) []string {
	code := exprCode(expr)
	if code == nil {
		return nil
	}
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(expr); i++ {
		if !code[i] {
			continue
		}
		switch {
		case expr[i] == '(':
			depth++
		case expr[i] == ')':
			depth--
			if depth < 0 {
				return nil
			}
		case depth == 0 && strings.HasPrefix(expr[i:], sep):
			parts = append(parts, strings.TrimSpace(expr[start:i]))
			i += len(sep) - 1
			start = i + 1
		}
	}
	if depth != 0 {
		return nil
	}
	return append(parts, strings.TrimSpace(expr[start:]))
}

// trimOuterParens removes parentheses that enclose the whole expression, but
// not the two in "(a) && (b)".
func trimOuterParens(expr string) string {
	for strings.HasPrefix(expr, "(") && closingParen(expr) == len(expr)-1 {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}
	return expr
}

// closingParen returns the index of the parenthesis that closes the one at
// expr[0], or -1.
func closingParen(expr string) int {
	code := exprCode(expr)
	depth := 0
	for i := range code {
		if !code[i] {
			continue
		}
		switch expr[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// exprCode marks the bytes of a rules:if expression that are outside quoted
// strings and /regex/ literals, so parentheses and operators inside them are
// not read as syntax. A regex literal only follows =~ or !~. It returns nil
// for an unterminated string or regex.
func exprCode(expr string) []bool {
	code := make([]bool, len(expr))
	var quote byte
	inRegex := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch {
		case inRegex:
			switch c {
			case '\\':
				i++
			case '/':
				inRegex = false
			}
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '/' && regexFollows(expr[:i]):
			inRegex = true
		default:
			code[i] = true
		}
	}
	if quote != 0 || inRegex {
		return nil
	}
	return code
}

func regexFollows(before string) bool {
	before = strings.TrimSpace(before)
	return strings.HasSuffix(before, "=~") || strings.HasSuffix(before, "!~")
}

func operandRestrictsToProtected(op string) bool {
	return protDefaultBranchPat.MatchString(op) ||
		protNamedBranchPat.MatchString(op) ||
		protTagPat.MatchString(op) ||
		protProtectedPat.MatchString(op)
}

// workflowRestrictsToProtected reports whether the top-level workflow:rules
// confine the pipeline to protected refs: every admitting rule carries an if:
// that restricts to a protected ref, and none admits merge_request_event. An
// unconditional or MR-admitting rule means the workflow does not protect the
// token, so it returns false.
func workflowRestrictsToProtected(mapping *yaml.Node) bool {
	wf := parser.FindKey(mapping, "workflow")
	if wf == nil {
		return false
	}
	rules := parser.FindKey(wf, "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return false
	}
	sawProtected, mrExcluded := false, false
	for _, item := range rules.Content {
		// An entry glsec can't read, such as a !reference into an included
		// file, may admit anything (#1492).
		if item.Kind != yaml.MappingNode || parser.IsReference(item) {
			return false
		}
		ifNode := parser.FindKey(item, "if")
		if ruleExcludes(item) {
			// GitLab stops at the first match, so a when: never entry that is
			// true on every unprotected ref keeps them out of all the entries
			// after it.
			if ifNode != nil && ifNode.Kind == yaml.ScalarNode && excludesUnprotected(ifNode.Value) {
				return true
			}
			if ifNode != nil && ifNode.Kind == yaml.ScalarNode && ifAdmitsMR(ifNode.Value) {
				mrExcluded = true
			}
			continue
		}
		if ifNode == nil || ifNode.Kind != yaml.ScalarNode {
			return false // an unconditional allow admits every source
		}
		if ifAdmitsMR(ifNode.Value) || !ifRestrictsToProtected(ifNode.Value) {
			return false
		}
		// A fork's branch can carry the compared name. When a job asks for
		// merge request pipelines, a maintainer can run that fork's pipeline
		// here, and the workflow lets it through (#1607).
		if !mrExcluded && refNameGateOpen(ifNode.Value) && mrJobConfigured(mapping) {
			return false
		}
		sawProtected = true
	}
	return sawProtected
}

// workflowAdmitsMR reports whether workflow:rules, which
// workflowRestrictsSource found, can let a merge request pipeline run: a rule
// without if:, or one that tests a merge request or neither the branch, the
// tag nor the pipeline source.
func workflowAdmitsMR(mapping *yaml.Node) bool {
	rules := parser.FindKey(parser.FindKey(mapping, "workflow"), "rules")
	for _, item := range rules.Content {
		if item.Kind != yaml.MappingNode {
			return true
		}
		if ruleExcludes(item) {
			continue
		}
		ifNode := parser.FindKey(item, "if")
		if ifNode == nil || ifNode.Kind != yaml.ScalarNode {
			return true
		}
		e := ifNode.Value
		if strings.Contains(e, "merge_request") || strings.Contains(e, "CI_MERGE_REQUEST_") ||
			!branchOrTagRe.MatchString(e) && !strings.Contains(e, "CI_PIPELINE_SOURCE") {
			return true
		}
	}
	return false
}

// jobGuardState classifies a job's execution guard. only:/except: (legacy) and
// any rules item carrying an if:/changes:/exists: condition count as effective.
func jobGuardState(job *yaml.Node) guardState {
	if only := parser.FindKey(job, "only"); only != nil && !isNullNode(only) {
		return guardEffective
	}
	if except := parser.FindKey(job, "except"); except != nil && !isNullNode(except) {
		return guardEffective
	}
	rules := parser.FindKey(job, "rules")
	if rules == nil || isNullNode(rules) {
		return guardAbsent
	}
	// A !reference that points into an included file can't be read here: the
	// rules it stands for are unknown, so they count as a guard (#979).
	if rules.Kind != yaml.SequenceNode || parser.IsReference(rules) {
		return guardEffective
	}
	// Entries that are all when: never keep the job out of every pipeline,
	// as a root file does to switch off an included job (#1548).
	never := len(rules.Content) > 0
	for _, item := range rules.Content {
		if item.Kind != yaml.MappingNode || !ruleExcludes(item) {
			never = false
		}
	}
	if never {
		return guardEffective
	}
	for _, item := range rules.Content {
		if parser.IsReference(item) {
			return guardEffective
		}
		if item.Kind != yaml.MappingNode {
			continue
		}
		if parser.FindKey(item, "if") != nil ||
			parser.FindKey(item, "changes") != nil ||
			parser.FindKey(item, "exists") != nil {
			return guardEffective
		}
	}
	return guardIneffective
}

// workflowRestrictsSource reports whether top-level workflow:rules carries any
// if: condition — treated as restricting which pipeline sources run at all.
func workflowRestrictsSource(mapping *yaml.Node) bool {
	wf := parser.FindKey(mapping, "workflow")
	if wf == nil {
		return false
	}
	rules := parser.FindKey(wf, "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return false
	}
	for _, item := range rules.Content {
		if item.Kind == yaml.MappingNode && parser.FindKey(item, "if") != nil {
			return true
		}
	}
	return false
}

// RunsOnProtectedRefsOnly reports whether a job of the pipeline file doc runs
// on protected refs only: the file's workflow:rules admit protected refs only,
// or the job's own only:/rules: do, with extends: merged in (#1502).
func RunsOnProtectedRefsOnly(doc, job *yaml.Node) bool {
	if newRefScope(parser.Unwrap(doc)).protectedOnly {
		return true
	}
	return jobProtectedOnly(NewInheritance(doc).Effective(job))
}

// IncludeRulesRestricted reports whether an include: entry's rules: keep the
// file off arbitrary branches and merge requests (#1531): every entry that
// includes the file has an if: whose every || branch is restricted to
// protected refs or requires, in one of its && parts, a pipeline source
// other than a push or a merge request (schedule, web, api, trigger, …) or a
// project's own variable ($KIND == "daily", $DEPLOY_DOCS). A user-controlled
// value such as $CI_COMMIT_MESSAGE, a negation (!=) or an entry without if:
// leaves the file open, and so do unreadable rules (!reference).
func IncludeRulesRestricted(rules *yaml.Node, childOpen bool) bool {
	if rules == nil || rules.Kind != yaml.SequenceNode || parser.IsReference(rules) {
		return false
	}
	admitting := 0
	for _, item := range rules.Content {
		if item.Kind != yaml.MappingNode || parser.IsReference(item) {
			return false
		}
		if ruleExcludes(item) {
			continue
		}
		cond := parser.FindKey(item, "if")
		if cond == nil || cond.Kind != yaml.ScalarNode {
			return false
		}
		for _, branch := range strings.Split(trimOuterParens(strings.TrimSpace(cond.Value)), "||") {
			if !ifRestrictsToProtected(branch) && !restrictingConjunct(branch, childOpen) {
				return false
			}
		}
		admitting++
	}
	return admitting > 0
}

var (
	sourceEqualsRe   = mustCompilePrefiltered(`^\$\{?CI_PIPELINE_SOURCE\}?\s*==\s*["']([a-z_]+)["']$`)
	projectVarTestRe = mustCompilePrefiltered(`^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(?:\s*==\s*(?:"[^"]+"|'[^']+')|\s*=~\s*/.+/[a-z]*)?$`)
)

// restrictingConjunct reports an && part of an if: branch that is false on an
// arbitrary push or merge request pipeline: a pipeline source that neither
// is, or a test that a project's own variable is set or has a value.
func restrictingConjunct(branch string, childOpen bool) bool {
	for _, part := range strings.Split(branch, "&&") {
		part = trimOuterParens(strings.TrimSpace(part))
		if m := sourceEqualsRe.FindStringSubmatch(part); m != nil {
			switch m[1] {
			case "push", "merge_request_event", "external_pull_request_event":
			case "parent_pipeline":
				if !childOpen {
					return true
				}
			default:
				return true
			}
			continue
		}
		if m := projectVarTestRe.FindStringSubmatch(part); m != nil && !strings.HasPrefix(m[1], "CI_") && !strings.HasPrefix(m[1], "GITLAB_") {
			return true
		}
	}
	return false
}

// IncludeRulesProtectedOnly reports whether an include: entry's rules: admit
// protected refs only: every entry that includes the file has an if: that
// restricts to the default branch, a named branch, a tag or a protected ref
// (#1502). An entry without if: (exists:, changes:) includes it anywhere.
func IncludeRulesProtectedOnly(rules *yaml.Node) bool {
	if rules == nil || rules.Kind != yaml.SequenceNode || parser.IsReference(rules) {
		return false
	}
	admitting := 0
	for _, item := range rules.Content {
		if item.Kind != yaml.MappingNode || parser.IsReference(item) {
			return false
		}
		if ruleExcludes(item) {
			continue
		}
		cond := parser.FindKey(item, "if")
		if cond == nil || cond.Kind != yaml.ScalarNode || !ifRestrictsToProtected(cond.Value) {
			return false
		}
		admitting++
	}
	return admitting > 0
}

// ciVarTestRe splits an if: atom into variable, operator and operand; a bare
// variable tests that it is set.
var ciVarTestRe = mustCompilePrefiltered(`^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(?:\s*(==|!=|=~|!~)\s*(null|"[^"]*"|'[^']*'|/.*/[a-z]*))?$`)

// openOnAnyBranch returns why an if: is true in a pipeline for any branch
// (#1539), or "" when glsec can't tell. One || alternative whose every &&
// operand is such a test is enough:
//   - a branch-presence test;
//   - a pipeline source compared with != or !~ that leaves push pipelines in
//     (or merge request pipelines, when the workflow admits them);
//   - a test of the commit message, title, description or author, which
//     whoever pushes writes;
//   - a test of a merge request variable, true in every merge request
//     pipeline the pusher opens (when the workflow admits them), or a
//     negative one, which the unset variable of a push pipeline passes.
//     CI_MERGE_REQUEST_SOURCE_BRANCH_PROTECTED, _APPROVED and _EVENT_TYPE
//     depend on someone else and are left alone.
//
// Any other operand, such as a source ==, a project variable or a protected
// ref, keeps the alternative restricted.
func openOnAnyBranch(expr string, mrPipelines bool) string {
	for _, alt := range splitTopLevel(expr, "||") {
		// The pipelines of an unprotected branch the alternative can still be
		// true in.
		kinds := pushPipeline
		if mrPipelines {
			kinds |= mrPipeline
		}
		why, open := "", true
		for _, op := range splitTopLevel(trimOuterParens(alt), "&&") {
			k, w, ok := openAtom(trimOuterParens(op))
			if !ok {
				open = false
				break
			}
			kinds &= k
			if w != "" && (why == "" || why == branchSetWhy) {
				why = w
			}
		}
		switch {
		case !open || kinds == 0:
		case why != "":
			return why
		case kinds == anyPipeline:
			return "excludes a pipeline source but still admits push and merge request pipelines from any branch"
		case kinds&pushPipeline != 0:
			return "excludes a pipeline source but still admits push pipelines from any branch"
		default:
			return "excludes a pipeline source but still admits merge request pipelines from any branch"
		}
	}
	return ""
}

const (
	pushPipeline = 1 << iota
	mrPipeline
	anyPipeline = pushPipeline | mrPipeline
)

const branchSetWhy = "only checks that a branch is set"

// openAtom reports whether an && operand is one openOnAnyBranch reads, the
// pipelines it can be true in, and why it is open ("" for a pipeline source
// test, whose reason depends on what the other operands leave).
func openAtom(atom string) (kinds int, why string, ok bool) {
	if branchPresenceRe.MatchString(atom) {
		return anyPipeline, branchSetWhy, true
	}
	m := ciVarTestRe.FindStringSubmatch(atom)
	if m == nil {
		return 0, "", false
	}
	name, op, val := m[1], m[2], m[3]
	// A test that the variable is unset (== null, == "") is negative too,
	// != null a positive one.
	unset := val == "null" || val == `""` || val == "''"
	negative := (op == "!=" || op == "!~") && !unset || op == "==" && unset
	switch {
	case name == "CI_PIPELINE_SOURCE":
		if !negative {
			return 0, "", false
		}
		if !operandMatches(op, val, "push") {
			kinds |= pushPipeline
		}
		if !operandMatches(op, val, "merge_request_event") {
			kinds |= mrPipeline
		}
		return kinds, "", true
	case name == "CI_COMMIT_MESSAGE" || name == "CI_COMMIT_TITLE" || name == "CI_COMMIT_DESCRIPTION" || name == "CI_COMMIT_AUTHOR":
		return anyPipeline, "tests " + name + ", which whoever pushes writes", true
	case strings.HasPrefix(name, "CI_MERGE_REQUEST_"):
		switch name {
		case "CI_MERGE_REQUEST_SOURCE_BRANCH_PROTECTED", "CI_MERGE_REQUEST_APPROVED", "CI_MERGE_REQUEST_EVENT_TYPE":
			return 0, "", false
		}
		if negative {
			return pushPipeline, "is true in a push pipeline from any branch, where " + name + " is unset", true
		}
		return mrPipeline, "is true in a merge request pipeline from any branch, which runs the MR's unmerged source commit", true
	}
	return 0, "", false
}

// operandMatches reports whether value matches the operand of a != or !~
// test, so the test excludes it. An operand glsec can't read counts as
// matching.
func operandMatches(op, operand, value string) bool {
	if op == "!=" {
		return strings.Trim(operand, `"'`) == value
	}
	i := strings.LastIndex(operand, "/")
	if !strings.HasPrefix(operand, "/") || i <= 0 {
		return true
	}
	pat := operand[1:i]
	if strings.Contains(operand[i+1:], "i") {
		pat = "(?i)" + pat
	}
	re, err := regexp.Compile(pat)
	return err != nil || re.MatchString(value)
}

// RunsOnProtectedRefsOnlyAcross is RunsOnProtectedRefsOnly for a trigger job
// whose rules: point with !reference into another file of the pipeline
// (if: !reference [.is_main_branch, if] with the template in an included
// file, #1550): each such reference is resolved in docs first.
func RunsOnProtectedRefsOnlyAcross(doc, job *yaml.Node, docs []*yaml.Node) bool {
	eff := NewInheritance(doc).Effective(job)
	rules := parser.FindKey(eff, "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return false
	}
	resolve := func(ref *yaml.Node) *yaml.Node {
		for _, d := range docs {
			if r := parser.ResolveReferenceIn(ref, d); r != nil {
				return r
			}
		}
		return nil
	}
	changed := false
	items := make([]*yaml.Node, 0, len(rules.Content))
	for _, item := range rules.Content {
		if parser.IsReference(item) {
			r := resolve(item)
			if r == nil {
				return false
			}
			changed = true
			if r.Kind == yaml.SequenceNode {
				items = append(items, r.Content...)
			} else {
				items = append(items, r)
			}
			continue
		}
		if item.Kind == yaml.MappingNode {
			cp := *item
			cp.Content = append([]*yaml.Node(nil), item.Content...)
			for i := 1; i < len(cp.Content); i += 2 {
				if parser.IsReference(cp.Content[i]) {
					r := resolve(cp.Content[i])
					if r == nil {
						return false
					}
					cp.Content[i] = r
					changed = true
				}
			}
			item = &cp
		}
		items = append(items, item)
	}
	if !changed {
		return false
	}
	newRules := &yaml.Node{Kind: yaml.SequenceNode, Content: items}
	job2 := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: "rules"}, newRules}}
	return jobProtectedOnly(job2)
}

const refNameGateWhy = "compares the ref name, which in a merge request pipeline is the source branch: a fork's branch can have the same name"

// isRefNameGate reports an openEntry reason that is a ref-name comparison
// (#1584): open only when a maintainer runs a fork merge request's pipeline
// in the project, so the rules report it one severity lower.
func isRefNameGate(why string) bool { return strings.HasSuffix(why, refNameGateWhy) }

// refNameGateRe matches a comparison of the ref name or slug with a literal
// or the default branch, in either operand order.
var refNameGateRe = mustCompilePrefiltered(`^(?:\$\{?CI_COMMIT_REF_(?:NAME|SLUG)\}?\s*==\s*(?:"[^"]+"|'[^']+'|\$\{?CI_DEFAULT_BRANCH\}?)|(?:"[^"]+"|'[^']+'|\$\{?CI_DEFAULT_BRANCH\}?)\s*==\s*\$\{?CI_COMMIT_REF_(?:NAME|SLUG)\}?)$`)

// refNameGateOpen reports an if: whose only branch restriction in some ||
// alternative compares $CI_COMMIT_REF_NAME or $CI_COMMIT_REF_SLUG with a name
// (#1584). In a merge request pipeline the ref name is the source branch, and
// a fork's branch can be named main; a parent project member who runs the
// fork's pipeline in the parent runs the job with the parent's variables.
// $CI_COMMIT_BRANCH is unset in merge request pipelines and has no such gap.
// An alternative with any other operand, except a pipeline source test that
// still admits merge request pipelines, is left alone.
func refNameGateOpen(expr string) bool {
	alts := splitTopLevel(expr, "||")
	for _, alt := range alts {
		gate, open := false, true
		for _, op := range splitTopLevel(trimOuterParens(strings.TrimSpace(alt)), "&&") {
			op = trimOuterParens(strings.TrimSpace(op))
			switch {
			case refNameGateRe.MatchString(op):
				gate = true
			case mrSourceRe.MatchString(op):
			default:
				m := ciVarTestRe.FindStringSubmatch(op)
				if m == nil || m[1] != "CI_PIPELINE_SOURCE" || (m[2] != "!=" && m[2] != "!~") || operandMatches(m[2], m[3], "merge_request_event") {
					open = false
				}
			}
		}
		if gate && open {
			return true
		}
	}
	return false
}

// TriggerCanRunInMR reports whether a trigger job can start its child
// pipeline from a merge request pipeline (#1586). pipeline is the root file,
// whose workflow:rules decide whether merge request pipelines run; doc is the
// file the job is in. Rules glsec can't read count as able to.
func TriggerCanRunInMR(pipeline, doc, job *yaml.Node) bool {
	mapping := parser.Unwrap(pipeline)
	if !newRefScope(mapping).mrPipelines || workflowExcludesMR(mapping) {
		return false
	}
	eff := NewInheritance(doc).Effective(job)
	if only := parser.FindKey(eff, "only"); only != nil && !isNullNode(only) {
		return onlyAdmitsMR(only)
	}
	// A job without an if: for merge requests joins a merge request
	// pipeline only when one runs: the workflow admits them, or another job
	// asks for one.
	mrPipelineRuns := func() bool {
		if workflowRestrictsSource(mapping) {
			return workflowAdmitsMR(mapping)
		}
		runs := false
		for _, root := range []*yaml.Node{pipeline, doc} {
			parser.EachJob(root, func(_, j *yaml.Node) {
				runs = runs || jobAdmitsMR(j)
			})
		}
		return runs
	}
	rules := parser.FindKey(eff, "rules")
	if rules == nil {
		if except := parser.FindKey(eff, "except"); except != nil && !isNullNode(except) {
			return false
		}
		return workflowRestrictsSource(mapping) && workflowAdmitsMR(mapping)
	}
	if rules.Kind != yaml.SequenceNode || parser.IsReference(rules) {
		return true
	}
	for _, item := range rules.Content {
		if item.Kind != yaml.MappingNode || parser.IsReference(item) {
			return true
		}
		ifNode := parser.FindKey(item, "if")
		if ifNode == nil {
			return !ruleExcludes(item) && mrPipelineRuns()
		}
		if ifNode.Kind != yaml.ScalarNode {
			return true
		}
		expr := ifNode.Value
		if ruleExcludes(item) {
			if mrSourceRe.MatchString(trimOuterParens(strings.TrimSpace(expr))) {
				return false
			}
			continue
		}
		if ifAdmitsMR(expr) || ifRequiresMR(expr) {
			return true
		}
		if !outsideMRPipelines(expr) && mrPipelineRuns() {
			return true
		}
	}
	return false
}

// outsideMRPipelines reports whether a rules:if expression is false in every
// merge request pipeline: each || alternative tests $CI_COMMIT_BRANCH or
// $CI_COMMIT_TAG for a value, which merge request pipelines don't set, or
// requires a pipeline source other than merge_request_event.
func outsideMRPipelines(expr string) bool {
	alts := splitTopLevel(trimOuterParens(strings.TrimSpace(expr)), "||")
	if alts == nil {
		return false
	}
	for _, alt := range alts {
		out := false
		for _, op := range splitTopLevel(trimOuterParens(alt), "&&") {
			op = trimOuterParens(strings.TrimSpace(op))
			if m := ciVarTestRe.FindStringSubmatch(op); m != nil {
				switch {
				case (m[1] == "CI_COMMIT_BRANCH" || m[1] == "CI_COMMIT_TAG") && (m[2] == "" || m[2] == "==" && m[3] != "null" || m[2] == "=~"):
					out = true
				case m[1] == "CI_PIPELINE_SOURCE" && (m[2] == "==" || m[2] == "=~") && !sourceMatches(m[2], m[3], "merge_request_event"):
					out = true
				}
			}
		}
		if !out {
			return false
		}
	}
	return true
}

// sourceMatches reports whether a == or =~ test of $CI_PIPELINE_SOURCE with
// operand is true for the pipeline source value; a regex glsec can't compile
// counts as matching.
func sourceMatches(op, operand, value string) bool {
	if op == "==" {
		return strings.Trim(operand, `"'`) == value
	}
	return operandMatches(op, operand, value)
}

// workflowExcludesMR reports whether workflow:rules keep every merge request
// pipeline out: an if: $CI_PIPELINE_SOURCE == "merge_request_event" with
// when: never comes before any entry a merge request pipeline can match.
func workflowExcludesMR(mapping *yaml.Node) bool {
	wf := parser.FindKey(mapping, "workflow")
	if wf == nil {
		return false
	}
	rules := parser.FindKey(wf, "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return false
	}
	for _, item := range rules.Content {
		if item.Kind != yaml.MappingNode || parser.IsReference(item) {
			return false
		}
		ifNode := parser.FindKey(item, "if")
		if ifNode == nil || ifNode.Kind != yaml.ScalarNode {
			if !ruleExcludes(item) {
				return false
			}
			continue
		}
		expr := trimOuterParens(strings.TrimSpace(ifNode.Value))
		if ruleExcludes(item) {
			if mrSourceRe.MatchString(expr) {
				return true
			}
			continue
		}
		if !outsideMRPipelines(expr) {
			return false
		}
	}
	return false
}

// mrPipelinesConfigured reports whether the file runs merge request
// pipelines: its workflow:rules admit them, or, without a workflow that
// restricts the source, one of its jobs does; or it includes GitLab's
// MergeRequest-Pipelines workflow template. GitLab runs a fork's merge
// request pipeline in the parent project only then (#1606).
func mrPipelinesConfigured(mapping *yaml.Node) bool {
	if workflowExcludesForkMR(mapping) {
		return false
	}
	if includesMRWorkflowTemplate(mapping) {
		return true
	}
	if workflowRestrictsSource(mapping) {
		return workflowAdmitsMR(mapping)
	}
	return mrJobConfigured(mapping)
}

// mrJobConfigured reports whether a job of the file asks for merge request
// pipelines (a merge_request_event rule, only: merge_requests), or the file
// includes GitLab's MergeRequest-Pipelines workflow template.
func mrJobConfigured(mapping *yaml.Node) bool {
	if workflowExcludesForkMR(mapping) {
		return false
	}
	if includesMRWorkflowTemplate(mapping) {
		return true
	}
	runs := false
	parser.EachJob(mapping, func(_, j *yaml.Node) { runs = runs || jobAdmitsMR(j) })
	return runs
}

func includesMRWorkflowTemplate(mapping *yaml.Node) bool {
	for _, item := range parser.IncludeItems(parser.FindKey(mapping, "include")) {
		if t := parser.FindKey(item, "template"); t != nil && strings.Contains(t.Value, "MergeRequest-Pipelines") {
			return true
		}
	}
	return false
}

// workflowExcludesForkMR reports whether workflow:rules keep a fork's merge
// request pipeline out: a when: never for merge request pipelines comes
// before any entry such a pipeline can match, and every entry that admits
// merge request pipelines requires the source project to be this one
// ($CI_MERGE_REQUEST_SOURCE_PROJECT_ID == $CI_PROJECT_ID), which a fork's
// pipeline run in the parent project doesn't meet.
func workflowExcludesForkMR(mapping *yaml.Node) bool {
	wf := parser.FindKey(mapping, "workflow")
	if wf == nil {
		return false
	}
	rules := parser.FindKey(wf, "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode || len(rules.Content) == 0 {
		return false
	}
	for _, item := range rules.Content {
		if item.Kind != yaml.MappingNode || parser.IsReference(item) {
			return false
		}
		ifNode := parser.FindKey(item, "if")
		if ifNode == nil || ifNode.Kind != yaml.ScalarNode {
			if !ruleExcludes(item) {
				return false
			}
			continue
		}
		expr := trimOuterParens(strings.TrimSpace(ifNode.Value))
		if ruleExcludes(item) {
			if mrSourceRe.MatchString(expr) {
				return true
			}
			continue
		}
		if !outsideMRPipelines(expr) && !requiresSameProject(expr) {
			return false
		}
	}
	return true
}

// requiresSameProject reports whether every || alternative of expr has an &&
// operand that requires the merge request's source project to be this one.
func requiresSameProject(expr string) bool {
	alts := splitTopLevel(expr, "||")
	if alts == nil {
		return false
	}
	for _, alt := range alts {
		same := false
		for _, op := range splitTopLevel(trimOuterParens(strings.TrimSpace(alt)), "&&") {
			if m := mrSameProjectRe.FindStringSubmatch(trimOuterParens(strings.TrimSpace(op))); m != nil && m[1]+m[3] == m[2]+m[4] {
				same = true
			}
		}
		if !same {
			return false
		}
	}
	return true
}
