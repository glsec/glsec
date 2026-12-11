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

// writtenRefRe matches a $NAME or ${NAME} reference; group 1 or 2 is the name.
var writtenRefRe = mustCompilePrefiltered(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))`)

// heredocWriteRe matches cat with a here-document written to a file with >,
// >> or tee. Group 1 is a quoted delimiter, whose body the shell doesn't
// expand; group 2 or 3 an unquoted one; group 4 or 5 the file.
var heredocWriteRe = mustCompilePrefiltered(`(?m)^[ \t]*cat\s+<<-?\s*(?:'([^']+)'|"([^"]+)"|\\?([A-Za-z_][A-Za-z0-9_.-]*))\s*(?:>>?\s*(\S+)|\|\s*tee\s+(?:(?:-a|--append)\s+)?(\S+))[ \t]*$`)

// writtenFileSecret is a secret variable a script line writes into a file.
type writtenFileSecret struct {
	secret, target string
	// cmd is the index of the writing command among the line's commands,
	// line the index of the item line it starts on.
	cmd, line int
}

// fileSecretName reports a variable that holds a credential worth reporting
// in a file (#1587): a secret-like name, but not a predefined CI_* credential
// that is the job token, which expires when the job ends, before anyone can
// download an artifact. The deploy token in CI_DEPLOY_PASSWORD doesn't expire
// with the job.
func fileSecretName(name string) bool {
	if strings.HasPrefix(name, "CI_") && name != "CI_DEPLOY_PASSWORD" {
		return false
	}
	return isSecretName(name)
}

// secretFileWrites returns the secret variables that an echo or printf, its
// output piped on through commands such as base64 or tr, or a cat
// here-document writes into a file with >, >> or tee. A reference in single
// quotes or a quoted here-document delimiter is not expanded and doesn't
// count, and neither do the variables in own, which the script sets itself.
func secretFileWrites(script string, own map[string]bool) []writtenFileSecret {
	var out []writtenFileSecret
	cmds := shellCommands(script)
	for i := 0; i < len(cmds); i++ {
		words := commandWords(cmds[i].text)
		if len(words) == 0 || (words[0] != "echo" && words[0] != "printf") {
			continue
		}
		name := ""
		for _, m := range writtenRefRe.FindAllStringSubmatch(beforeRedirect(cmds[i].text), -1) {
			if n := m[1] + m[2]; fileSecretName(n) && !own[n] {
				name = n
				break
			}
		}
		if name == "" {
			continue
		}
		targets := redirectTargets(cmds[i].text)
		for j := i; cmds[j].piped && j+1 < len(cmds); j++ {
			next := commandWords(cmds[j+1].text)
			if len(next) == 0 || !keepsContent[next[0]] {
				break
			}
			if next[0] == "tee" && len(next) > 1 {
				targets = append(targets, next[len(next)-1])
			}
			targets = append(targets, redirectTargets(cmds[j+1].text)...)
		}
		for _, t := range targets {
			if t != "/dev/null" && !strings.HasPrefix(t, "&") {
				out = append(out, writtenFileSecret{name, t, i, cmds[i].line})
			}
		}
	}
	for _, m := range heredocWriteRe.FindAllStringSubmatchIndex(script, -1) {
		if m[2] >= 0 {
			continue
		}
		delim, target := group(script, m, 2, 3), group(script, m, 4, 5)
		body := script[m[1]:]
		if end := heredocEnd(body, delim); end >= 0 {
			body = body[:end]
		}
		for _, r := range writtenRefRe.FindAllStringSubmatch(body, -1) {
			if n := r[1] + r[2]; fileSecretName(n) && !own[n] {
				line := strings.Count(script[:m[0]], "\n")
				out = append(out, writtenFileSecret{n, target, commandAt(cmds, line), line})
				break
			}
		}
	}
	return out
}

// keepsContent are the commands an echo of a secret can be piped through
// and still write the secret: they encode or copy it, unlike cut or sed,
// which can take part of it away (a JWT with its signature cut off).
var keepsContent = map[string]bool{"base64": true, "tr": true, "cat": true, "tee": true}

// leadingAssignRe matches NAME=value or NAME+=value at the start of a command,
// also after export, local, declare, typeset or readonly and their flags.
var leadingAssignRe = mustCompilePrefiltered(`^\s*(?:(?:export|local|declare|typeset|readonly)(?:\s+-[A-Za-z]+)*\s+)?([A-Za-z_][A-Za-z0-9_]*)\+?=`)

// scriptVariables returns the variables a job's script sets itself: an
// assignment that starts a command (NAME=…, export NAME=…), a for loop
// variable or a read target. Such a variable is the script's own value, such
// as a hash named BUILD_KEY, not a CI/CD variable.
func scriptVariables(job *yaml.Node) map[string]bool {
	vars := map[string]bool{}
	for _, item := range CollectJobScriptLines(job) {
		for _, c := range shellCommands(item.Value) {
			if m := leadingAssignRe.FindStringSubmatch(c.text); m != nil {
				vars[m[1]] = true
				continue
			}
			words := commandWords(c.text)
			switch {
			case len(words) > 2 && words[0] == "for" && words[2] == "in":
				vars[words[1]] = true
			case len(words) > 0 && words[0] == "read":
				for _, w := range words[1:] {
					if !strings.HasPrefix(w, "-") {
						vars[w] = true
					}
				}
			}
		}
	}
	return vars
}

// group returns the first of the numbered submatches of m that matched.
func group(s string, m []int, groups ...int) string {
	for _, g := range groups {
		if m[2*g] >= 0 {
			return s[m[2*g]:m[2*g+1]]
		}
	}
	return ""
}

// heredocEnd returns the offset in body of the line that ends the
// here-document, or -1.
func heredocEnd(body, delim string) int {
	off := strings.IndexByte(body, '\n')
	for off >= 0 {
		line := body[off+1:]
		if nl := strings.IndexByte(line, '\n'); nl >= 0 {
			line = line[:nl]
		}
		if strings.TrimSpace(line) == delim {
			return off + 1
		}
		next := strings.IndexByte(body[off+1:], '\n')
		if next < 0 {
			return -1
		}
		off += next + 1
	}
	return -1
}

// commandAt returns the index of the last command that starts on or before
// item line line.
func commandAt(cmds []shellCommand, line int) int {
	at := 0
	for i, c := range cmds {
		if c.line <= line {
			at = i
		}
	}
	return at
}

// beforeRedirect returns a command's text up to its first output redirection
// outside quotes, with single-quoted spans blanked.
func beforeRedirect(text string) string {
	masked := maskShellQuotes(text)
	if len(masked) == len(text) {
		if i := strings.IndexByte(masked, '>'); i >= 0 {
			text = text[:i]
		}
	}
	return maskSingleQuoted(text)
}

// uploadedPath reports whether target is a relative path in the project
// directory, the only place artifacts:, cache: and Pages take files from.
func uploadedPath(target string) bool {
	t := artifactPath(target)
	return t != "" && !strings.HasPrefix(t, "/") && !strings.HasPrefix(t, "~") && !strings.Contains(t, "$") && !strings.Contains(t, "..")
}

// cacheUploads reports whether a cache: block, one mapping or a list of
// them, stores target at the end of the job: policy: pull only restores.
func cacheUploads(cache *yaml.Node, target string) bool {
	if cache == nil {
		return false
	}
	caches := []*yaml.Node{cache}
	if cache.Kind == yaml.SequenceNode {
		caches = cache.Content
	}
	for _, c := range caches {
		if c.Kind != yaml.MappingNode {
			continue
		}
		if p := parser.FindKey(c, "policy"); p != nil && p.Kind == yaml.ScalarNode && p.Value == "pull" {
			continue
		}
		if artifactCovers(c, target) {
			return true
		}
	}
	return false
}

// pagesServes reports whether a Pages job publishes target: it is in the
// pages:publish directory, public by default.
func pagesServes(name string, job *yaml.Node, target string) bool {
	if !pagesJob(name, job) {
		return false
	}
	dir := "public"
	if pub := pagesPublish(job); pub != nil {
		if pub.Kind != yaml.ScalarNode || strings.Contains(pub.Value, "$") {
			return false
		}
		dir = artifactPath(pub.Value)
	}
	dir = strings.TrimSuffix(dir, "/")
	t := artifactPath(target)
	return dir == "" || dir == "." || t == dir || strings.HasPrefix(t, dir+"/")
}

// removedAfter reports whether the job removes target (rm, shred), or a
// directory it is in, after it is written: in a later command of the same
// line, a later script line, or after_script.
func removedAfter(lines []*yaml.Node, item *yaml.Node, cmd int, target string) bool {
	target = artifactPath(target)
	seen := false
	for _, l := range lines {
		if l == item {
			seen = true
		} else if !seen {
			continue
		}
		for k, c := range shellCommands(l.Value) {
			if l == item && k <= cmd {
				continue
			}
			words := commandWords(c.text)
			if len(words) == 0 || (words[0] != "rm" && words[0] != "shred") {
				continue
			}
			for _, w := range words[1:] {
				w = strings.TrimSuffix(artifactPath(w), "/")
				if w == target || w != "" && strings.HasPrefix(target, w+"/") {
					return true
				}
			}
		}
	}
	return false
}

// checkSecretFiles reports a secret variable a job writes into a file that
// its artifacts, its cache or GitLab Pages upload (#1587). Masking hides a
// value in the job log only. The first such write is reported.
func checkSecretFiles(name *yaml.Node, job, artifacts, cache *yaml.Node, in *Inheritance, raw *yaml.Node, file string) *finding.Finding {
	lines := CollectJobScriptLines(job)
	own := scriptVariables(job)
	var found *finding.Finding
	eachJobScriptLine(job, func(item *yaml.Node) bool {
		for _, w := range secretFileWrites(blankShellComments(item.Value), own) {
			if !uploadedPath(w.target) || removedAfter(lines, item, w.cmd, w.target) {
				continue
			}
			target := artifactPath(w.target)
			f := finding.Finding{
				RuleID: "GL014",
				Job:    name.Value,
				File:   file,
				Line:   parser.ScalarContentLine(item, w.line),
				Col:    item.Column,
			}
			switch {
			case pagesServes(name.Value, job, target):
				f.Severity = finding.Error
				f.Message = fmt.Sprintf("job %q writes secret variable %s to %q, which GitLab Pages publishes — every visitor of the site can read the value; masking hides it in the job log only", name.Value, w.secret, target)
			case artifacts != nil && artifactCovers(artifacts, target) && !artifactsAccessNone(in, raw):
				if sensitiveEntryCovers(artifacts, target) {
					continue
				}
				f.Severity = finding.Warn
				who := "anyone who can download the job's artifacts"
				if artifactsRestricted(in, raw) {
					f.Severity = finding.Info
					who = "every member allowed by artifacts:access"
				}
				f.Message = fmt.Sprintf("job %q writes secret variable %s to %q, which its artifacts upload — %s reads the value in clear; masking hides it in the job log only", name.Value, w.secret, target, who)
			case cacheUploads(cache, target):
				f.Severity = finding.Warn
				f.Message = fmt.Sprintf("job %q writes secret variable %s to %q, which its cache stores — every job that restores the cache, and anyone who can read the runner's cache storage, reads the value in clear; masking hides it in the job log only", name.Value, w.secret, target)
			default:
				continue
			}
			found = &f
			return false
		}
		return true
	})
	return found
}

// artifactsAccessNone reports artifacts:access: none, which keeps the
// artifacts from every user.
func artifactsAccessNone(in *Inheritance, job *yaml.Node) bool {
	for _, a := range in.Chain(job, "artifacts") {
		if v := parser.FindKey(a, "access"); v != nil && v.Kind == yaml.ScalarNode {
			return strings.EqualFold(v.Value, "none")
		}
	}
	return false
}

// sensitiveEntryCovers reports whether an artifacts:paths entry that GL005
// already reports by its name (.env, *.token, .npmrc, …) uploads target, so
// the file is not reported twice.
func sensitiveEntryCovers(artifacts *yaml.Node, target string) bool {
	paths := parser.FindKey(artifacts, "paths")
	if paths == nil || paths.Kind != yaml.SequenceNode {
		return false
	}
	for _, entry := range paths.Content {
		if entry.Kind != yaml.ScalarNode || matchesSensitivePattern(entry.Value) == "" {
			continue
		}
		if artifactGlobsMatch(&yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{entry}}, target) {
			return true
		}
	}
	return false
}
