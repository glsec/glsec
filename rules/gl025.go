// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
	"gopkg.in/yaml.v3"
)

type gl025 struct{}

var GL025 = &gl025{}

func (r *gl025) ID() string { return "GL025" }

// userControlledVarRe matches any CI variable an external contributor can
// influence via branch name, MR title, commit message, etc. CI_COMMIT_REF_SLUG
// is not one: it holds only [a-z0-9-], so it can't add a path segment, a query
// or a field (#1055). CI_COMMIT_TAG is also excluded: creating a tag requires
// push access, which a fork merge-request contributor does not have (#1097).
var userControlledVarRe = mustCompilePrefiltered(
	`\$\{?CI_(?:COMMIT_REF_NAME|COMMIT_BRANCH|COMMIT_MESSAGE|COMMIT_TITLE|COMMIT_DESCRIPTION|MERGE_REQUEST_SOURCE_BRANCH_NAME|MERGE_REQUEST_TITLE)\}?`,
)

// curlWgetRe matches curl or wget invocations.
var curlWgetRe = mustCompilePrefiltered(`\b(?:curl|wget)\b`)

// urlEncodedArgRe matches a --data-urlencode argument. curl percent-encodes
// its value, so a variable there can't change the host, path or other fields.
var urlEncodedArgRe = mustCompilePrefiltered(`--data-urlencode(?:=|\s+)(?:"[^"]*"|'[^']*'|\S+)`)

func (r *gl025) Check(doc *yaml.Node, file string) []finding.Finding {
	var findings []finding.Finding
	in := NewInheritance(doc)
	// An item shared by several jobs through an anchor is checked once (#766).
	seen := map[*yaml.Node]bool{}

	aliases := newUserAliases(doc)
	parser.EachJob(doc, func(name *yaml.Node, job *yaml.Node) {
		for _, l := range CollectJobScriptLines(in.WithDefaultScripts(job, job)) {
			if seen[l] {
				continue
			}
			seen[l] = true
			// A variable that references a user-controlled one is
			// user-controlled too (#1504).
			text, used := aliases.expand(l.Value, name.Value)
			m, at := userVarInRequest(text)
			if m == "" {
				continue
			}
			note := ""
			if used != nil && !strings.Contains(l.Value, strings.Trim(m, "${}")) {
				note = aliasNote(used)
			}
			f := finding.Finding{
				RuleID:   "GL025",
				Severity: finding.Warn,
				Job:      name.Value,
				Message:  "curl/wget request includes user-controlled variable " + m + " — whoever names the branch or writes the commit or merge request controls part of the URL or request body" + note,
				File:     file,
				Line:     parser.ScalarContentLine(l, at),
			}
			if at == 0 {
				f.Col = l.Column
			}
			findings = append(findings, f)
		}
	})

	return findings
}

// shellAssignRe matches a shell variable assignment at the start of a line, with
// an optional export. Group 1 is the name, group 2 the value.
var shellAssignRe = mustCompilePrefiltered(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)

// sanitiserRe matches the usual ways to strip or encode a value before it goes
// into a URL: deleting all but a safe character set, sed, or jq's @uri.
var sanitiserRe = mustCompilePrefiltered(`\btr\s+-(?:cd|dc)\b|\bsed\b|@uri\b`)

// userVarInRequest returns the first user-controlled variable used in a curl
// or wget command in script, or "", and the index of the line it is on. Each shell line is checked on its own
// (with \ continuations joined). A variable assigned from a user-controlled
// one on an earlier line counts as that variable unless the assignment
// sanitises it.
func userVarInRequest(script string) (string, int) {
	tainted := map[string]string{}
	for _, ll := range logicalLines(script) {
		line := ll.text
		if a := shellAssignRe.FindStringSubmatch(line); a != nil {
			if m := userControlledVarRe.FindString(a[2]); m != "" && !sanitiserRe.MatchString(a[2]) {
				tainted[a[1]] = m
			} else if src := taintedRef(a[2], tainted); src != "" {
				tainted[a[1]] = src
			} else {
				delete(tainted, a[1])
			}
		}
		if !curlWgetRe.MatchString(line) {
			continue
		}
		// Only the curl/wget commands of the line make the request: a variable
		// passed to jq or another command of the same pipeline doesn't.
		var parts []string
		for _, text := range commandsWithSubstitutions(line) {
			if name := commandName(commandWords(text)); name == "curl" || name == "wget" {
				parts = append(parts, text)
			}
		}
		if len(parts) == 0 {
			continue
		}
		request := urlEncodedArgRe.ReplaceAllString(strings.Join(parts, " "), "")
		if m := userControlledVarRe.FindString(request); m != "" {
			return m, ll.line
		}
		if src := taintedRef(request, tainted); src != "" {
			return src, ll.line
		}
	}
	return "", 0
}

// shellVarRefRe matches a shell variable reference; group 1 is the name.
var shellVarRefRe = mustCompilePrefiltered(`\$\{?([A-Za-z_][A-Za-z0-9_]*)`)

// taintedRef returns the user-controlled variable behind the first reference
// in s to a tainted shell variable, or "".
func taintedRef(s string, tainted map[string]string) string {
	for _, m := range shellVarRefRe.FindAllStringSubmatch(s, -1) {
		if src, ok := tainted[m[1]]; ok {
			return src
		}
	}
	return ""
}

// commandsWithSubstitutions returns the commands of a script line and those
// inside its $( … ) substitutions, also double-quoted ones such as
// ID="$(curl …)" (#1002).
func commandsWithSubstitutions(line string) []string {
	var out []string
	for _, cmd := range shellCommands(line) {
		out = append(out, cmd.text)
	}
	for _, inner := range substitutionBodies(line) {
		out = append(out, commandsWithSubstitutions(inner)...)
	}
	return out
}

// substitutionBodies returns the text inside each outermost $( … ) of s that
// isn't in single quotes.
func substitutionBodies(s string) []string {
	var bodies []string
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			i++
		case c == '\'':
			quote = c
		case c == '$' && i+1 < len(s) && s[i+1] == '(' && !strings.HasPrefix(s[i:], "$(("):
			depth, j := 1, i+2
			for ; j < len(s) && depth > 0; j++ {
				switch s[j] {
				case '(':
					depth++
				case ')':
					depth--
				}
			}
			if depth == 0 {
				bodies = append(bodies, s[i+2:j-1])
				i = j - 1
			}
		}
	}
	return bodies
}
