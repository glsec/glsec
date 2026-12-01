// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"path"
	"strings"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
	"gopkg.in/yaml.v3"
)

type gl002 struct{}

var GL002 = &gl002{}

func (r *gl002) ID() string { return "GL002" }

// userControlledVars are GitLab CI predefined variables whose values are
// set by external actors (commit authors, MR creators) and can contain
// shell metacharacters like $(...) or `...`.
var userControlledVars = []string{
	"CI_COMMIT_REF_NAME",
	"CI_COMMIT_BRANCH",
	"CI_COMMIT_TAG",
	"CI_COMMIT_TAG_MESSAGE",
	"CI_COMMIT_TITLE",
	"CI_COMMIT_MESSAGE",
	"CI_COMMIT_DESCRIPTION",
	"CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
	"CI_MERGE_REQUEST_TITLE",
	"CI_MERGE_REQUEST_DESCRIPTION",
	"CI_PIPELINE_NAME",
	// Set only in external pull request pipelines (a project mirroring an
	// external repository). The source branch lives in the contributor's fork
	// on the external host, so the pull request author names it — the same
	// trust level as CI_MERGE_REQUEST_SOURCE_BRANCH_NAME, and not slugified.
	"CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME",
	// Identity variables controlled directly by an untrusted contributor via
	// the commit or their own account profile. In fork MR pipelines these
	// reflect the external MR author. CI_COMMIT_AUTHOR is "Name <email>" taken
	// verbatim from the commit; GITLAB_USER_NAME/EMAIL are user-editable.
	// GITLAB_USER_LOGIN is deliberately excluded — its charset is restricted.
	"CI_COMMIT_AUTHOR",
	"GITLAB_USER_NAME",
	"GITLAB_USER_EMAIL",
	// Ends in @refs/heads/<branch> (GitLab 19.0), so it carries the branch name
	// the pusher chose, like CI_COMMIT_REF_NAME.
	"CI_CONFIG_REF_URI",
	// Free text on tag pipelines, the same trust as CI_COMMIT_TAG_MESSAGE.
	"CI_RELEASE_DESCRIPTION",
	// The release author chooses the free-text release name.
	"CI_RELEASE_NAME",
	// ChatOps slash-command arguments are supplied by the caller.
	"CHAT_INPUT",
	// GitLab Duo flows: the comment that triggered the flow, and the JSON
	// context of the merge request, issue or epic (diff and comments).
	"AI_FLOW_INPUT",
	"AI_FLOW_CONTEXT",
}

// userVarRe matches any user-controlled variable reference ($VAR or ${VAR})
// followed by a word boundary so that e.g. $CI_COMMIT_REF_NAME_EXTRA is not matched.
var userVarRe = mustCompilePrefiltered(
	`\$\{?(` + strings.Join(userControlledVars, "|") + `)\b`,
)

// evalArgRe matches a command that parses its argument as code, up to and
// including the opening quote of that argument. Inside double quotes the
// outer shell expands variables first; inside single quotes a child shell
// or eval still expands them when it runs the script (#1356).
var evalArgRe = mustCompilePrefiltered(
	`(?:^|[\s;&|/(` + "`" + `])(eval|(?:ba|z|da|k)?sh[ \t]+(?:-[a-zA-Z]+[ \t]+)*-[a-zA-Z]*c|python[23]?(?:\.\d+)?[ \t]+(?:-[a-zA-Z]+[ \t]+)*-c|node[ \t]+(?:-e|--eval|-p|--print)|(?:perl|ruby)[ \t]+(?:-[a-zA-Z]+[ \t]+)*-[a-zA-Z]*e)[ \t]+(['"])`,
)

func (r *gl002) Check(doc *yaml.Node, file string) []finding.Finding {
	var findings []finding.Finding
	aliases := newUserAliases(doc)
	EachScriptLine(doc, file, func(line *yaml.Node, file, job string) {
		direct := checkScriptLine(line, file)
		for _, f := range direct {
			f.Job = job
			findings = append(findings, f)
		}
		// A variable whose value references a user-controlled one is
		// user-controlled too (#1504). Only code passed to eval, sh -c or an
		// interpreter is reported through it; unquoted use of such a variable
		// mostly ends in a redirect target or a deliberate word split.
		cp, used := aliases.expandedLine(line, job)
		if cp == nil {
			return
		}
		seen := map[string]bool{}
		for _, f := range direct {
			seen[fmt.Sprint(f.Line, f.Message)] = true
		}
		for _, f := range checkEvaluatedArgs(cp, file, maskShellQuotes(blankHeredocBodies(cp.Value)), map[string]bool{}) {
			if f.Severity == finding.Info || seen[fmt.Sprint(f.Line, f.Message)] {
				continue
			}
			f.Job = job
			f.Message += aliasNote(used)
			findings = append(findings, f)
		}
	})
	return findings
}

func checkScriptLine(node *yaml.Node, file string) []finding.Finding {
	masked := maskShellQuotes(blankHeredocBodies(node.Value))
	seen := map[string]bool{}
	findings := checkEvaluatedArgs(node, file, masked, seen)
	matches := userVarRe.FindAllStringSubmatchIndex(masked, -1)
	for _, loc := range matches {
		dollarPos := loc[0]
		varName := masked[loc[2]:loc[3]]
		if seen[varName] {
			continue
		}
		if !startsShellRef(masked, dollarPos) {
			continue
		}
		if notWordSplit(masked, dollarPos, loc[3]) {
			continue
		}
		// CHAT_INPUT holds the ChatOps command's arguments, and splitting it
		// is what makes them arguments; whoever runs the command already
		// chooses them. As code it stays reported (#1289).
		if varName == "CHAT_INPUT" && !unquotedCode(masked[commandStart(masked, dollarPos):dollarPos]) {
			continue
		}
		seen[varName] = true
		at := strings.Count(masked[:dollarPos], "\n")
		f := finding.Finding{
			RuleID:   "GL002",
			Severity: finding.Warn,
			Message: fmt.Sprintf(
				"unquoted user-controlled variable $%s in script — value is %s; the shell splits it into words and expands globs, so it can add arguments",
				varName, whoSets(varName),
			),
			File: file,
			Line: parser.ScalarContentLine(node, at),
		}
		if refNameVars[varName] {
			f.Severity = finding.Info
			f.Message = fmt.Sprintf(
				"unquoted ref-name variable $%s in script — Git ref names can't contain spaces or glob characters, so the shell can't split it, but quote it: the value is %s",
				varName, whoSets(varName),
			)
		}
		if at == 0 {
			f.Col = node.Column
		}
		findings = append(findings, f)
	}
	return findings
}

// refNameVars hold a Git ref name, or end in one. git check-ref-format
// forbids spaces, control characters and *?[ in ref names, so an unquoted
// expansion is never split or globbed (#1054). Only quoting hygiene is left,
// unless the value is parsed again as code (checkEvaluatedArgs).
var refNameVars = map[string]bool{
	"CI_COMMIT_REF_NAME": true, "CI_COMMIT_BRANCH": true, "CI_COMMIT_TAG": true,
	"CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": true, "CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME": true,
	"CI_CONFIG_REF_URI": true,
}

// whoSets says who controls a user-controlled variable, for the message.
func whoSets(name string) string {
	switch {
	case strings.HasPrefix(name, "GITLAB_USER_"):
		return "taken from the profile of the user who started the pipeline"
	case strings.HasPrefix(name, "AI_FLOW_"):
		return "taken from the comment and merge request or issue that triggered the flow"
	case name == "CHAT_INPUT":
		return "supplied by the ChatOps command caller"
	case name == "CI_RELEASE_NAME":
		return "chosen by the release author"
	case strings.Contains(name, "MERGE_REQUEST") || strings.Contains(name, "PULL_REQUEST"):
		return "set by the merge request author"
	case strings.Contains(name, "MESSAGE") || strings.Contains(name, "TITLE") || strings.Contains(name, "DESCRIPTION") || strings.Contains(name, "AUTHOR"):
		return "written by whoever creates the commit, tag or release"
	case strings.Contains(name, "REF_NAME") || strings.Contains(name, "BRANCH") || strings.Contains(name, "TAG") || name == "CI_CONFIG_REF_URI":
		return "the branch or tag name chosen by whoever pushed it"
	}
	return "set by commit authors"
}

// checkEvaluatedArgs reports user-controlled variables inside the quoted
// argument of a command that evaluates it as code (eval, sh -c, python -c,
// …). masked is maskShellQuotes(node.Value); masking keeps offsets, so the
// command is located on the masked copy, where a keyword inside a quoted
// string cannot match, and the argument is read from the raw value.
// Single-quoted scripts are only flagged for eval and POSIX shells: those
// expand $VAR when they run the script. python/node/perl/ruby do not.
func checkEvaluatedArgs(node *yaml.Node, file, masked string, seen map[string]bool) []finding.Finding {
	var findings []finding.Finding
	for _, m := range evalArgRe.FindAllStringSubmatchIndex(masked, -1) {
		open := m[1] - 1
		if open < 0 || open >= len(masked) {
			continue
		}
		quote := masked[open]
		end := strings.IndexByte(masked[open+1:], quote)
		if end < 0 {
			continue
		}
		arg := node.Value[open+1 : open+1+end]
		cmd := strings.Join(strings.Fields(masked[m[2]:m[3]]), " ")
		if quote == '\'' && !shellOrEvalCode(cmd) {
			continue
		}
		for _, loc := range userVarRe.FindAllStringSubmatchIndex(arg, -1) {
			// \$VAR is a literal dollar sign, and $$VAR is the PID
			// followed by literal text. For a double-quoted argument the
			// outer shell expands it first and for a single-quoted one
			// only the inner shell does; both read the run of $ the same way.
			if !startsShellRef(arg, loc[0]) {
				continue
			}
			varName := arg[loc[2]:loc[3]]
			if seen[varName] {
				continue
			}
			seen[varName] = true
			line, col := scriptMatchPos(node, open)
			findings = append(findings, finding.Finding{
				RuleID:   "GL002",
				Severity: finding.Warn,
				Message: fmt.Sprintf(
					"user-controlled variable $%s is expanded into code evaluated by `%s` — quoting does not help, a crafted value runs as a command",
					varName, cmd,
				),
				File: file,
				Line: line,
				Col:  col,
			})
		}
	}
	return findings
}

// startsShellRef reports whether the $ at s[dollar] starts a variable
// reference when a POSIX shell reads s. GitLab does not expand script
// lines; the shell does, and there $$ is the process ID (#1566). In a run of
// unescaped $ signs ending at dollar, an even count is PIDs followed by
// literal text and an odd count means the last $ starts the reference. A
// backslash-escaped \$ is a literal dollar sign and doesn't count; an
// escaped backslash before it (\\$) doesn't escape it.
func startsShellRef(s string, dollar int) bool {
	run := 0
	i := dollar
	for i >= 0 && s[i] == '$' {
		run++
		i--
	}
	backslashes := 0
	for i >= 0 && s[i] == '\\' {
		backslashes++
		i--
	}
	if backslashes%2 == 1 {
		run--
	}
	return run%2 == 1
}

// declarationWords take assignments as arguments and, like a plain
// assignment, don't word-split their values.
var declarationWords = map[string]bool{
	"export": true, "local": true, "readonly": true, "declare": true, "typeset": true,
}

// notWordSplit reports whether the unquoted variable reference at
// masked[dollarPos:end] sits where the shell does not word-split it, so a
// crafted value can't add arguments or commands there:
//   - the value of an assignment: X=$V, export X=$V, local X=$V, A=1 X=$V cmd
//   - inside [[ … ]]
//   - the word after case
//   - ${V+x} and ${V:+x}, which expand to x or nothing, never to the value
func notWordSplit(masked string, dollarPos, end int) bool {
	rest := masked[end:]
	if strings.HasPrefix(rest, "+") || strings.HasPrefix(rest, ":+") {
		return true
	}
	start := commandStart(masked, dollarPos)
	words := strings.Fields(masked[start:dollarPos])
	for len(words) > 0 && shellKeywords[words[0]] && !declarationWords[words[0]] {
		words = words[1:]
	}
	if len(words) > 0 && words[0] == "[[" && !containsWord(words, "]]") {
		return true
	}
	if len(words) == 1 && words[0] == "case" {
		return true
	}
	// The word holding the reference must be NAME=…, and every word before it
	// an assignment or a declaration builtin with its options.
	cur := ""
	if len(words) > 0 && dollarPos > 0 && !isShellSpace(masked[dollarPos-1]) {
		cur, words = words[len(words)-1], words[:len(words)-1]
	}
	if !assignmentRe.MatchString(cur) {
		return false
	}
	for i, w := range words {
		switch {
		case assignmentRe.MatchString(w):
		case declarationWords[w]:
		case strings.HasPrefix(w, "-") && i > 0 && declarationWords[words[0]]:
		default:
			return false
		}
	}
	return true
}

var (
	// evalWordsRe matches eval with any arguments before the one at the end:
	// eval joins them all into code.
	evalWordsRe = mustCompilePrefiltered(`^\s*eval\s+(?:\S+\s+)*$`)
	// codeFlagRe matches a command whose next argument is code: sh -c,
	// python -c, node -e, perl -e.
	codeFlagRe = mustCompilePrefiltered(`(?:^|\s)(?:(?:ba|z|da|k)?sh\s+(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*c|python[23]?(?:\.\d+)?\s+(?:-[a-zA-Z]+\s+)*-c|node\s+(?:-e|--eval|-p|--print)|(?:perl|ruby)\s+(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*e)\s+$`)
)

// unquotedCode reports whether an unquoted expansion after before is parsed
// as code: an argument of eval, or the one right after sh -c and the like.
func unquotedCode(before string) bool {
	return evalWordsRe.MatchString(before) || codeFlagRe.MatchString(before)
}

// shellOrEvalCode reports whether cmd is eval or a POSIX shell -c invocation,
// whose script is expanded by a shell even when the caller quoted it with
// single quotes.
func shellOrEvalCode(cmd string) bool {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return false
	}
	name := path.Base(fields[0])
	return name == "eval" || posixShells[name]
}

// commandStart returns where the simple command holding pos starts. The
// braces of a ${…} expansion don't separate commands, only those of a
// `{ …; }` group do (#976).
func commandStart(masked string, pos int) int {
	for i := pos - 1; i >= 0; i-- {
		switch c := masked[i]; c {
		case ';', '&', '|', '\n', '(', ')', '`':
			return i + 1
		case '{':
			if i == 0 || masked[i-1] != '$' {
				return i + 1
			}
		case '}':
			if i == 0 || strings.IndexByte(" \t;\n", masked[i-1]) >= 0 {
				return i + 1
			}
		}
	}
	return 0
}

func containsWord(words []string, w string) bool {
	for _, x := range words {
		if x == w {
			return true
		}
	}
	return false
}

// heredocEvaluators read a here-document as code, as a shell does
// (posixShells): ssh and su run it in a remote or login shell, the others
// interpret it, after the outer shell expanded it.
var heredocEvaluators = map[string]bool{
	"ssh": true, "su": true, "eval": true, "python": true, "python3": true, "node": true, "perl": true, "ruby": true, "php": true,
}

// blankHeredocBodies blanks the bodies of here-documents in a script, keeping
// newlines and offsets. A body is data: the shell expands $VAR in it but
// doesn't split, glob or parse the value (#1053), and an apostrophe in it
// opens no quote. Bodies on a line that hands them to a shell or interpreter
// (sh <<EOF, ssh host <<EOF, cat <<EOF | bash) are code and stay. The
// operators are found on the quote-masked script, where a << inside quotes
// is gone; masking keeps offsets, so both share positions.
func blankHeredocBodies(orig string) string {
	if !strings.Contains(orig, "<<") {
		return orig
	}
	masked := maskShellQuotes(orig)
	b := []byte(orig)
	// Quote masking blanks newlines inside quotes too, so lines are cut at
	// the newlines of orig.
	for i := 0; i < len(orig); {
		end := strings.IndexByte(orig[i:], '\n')
		if end < 0 {
			break
		}
		line := masked[i : i+end]
		var delims []string
		for j := 0; j+1 < len(line); j++ {
			if line[j] != '<' || line[j+1] != '<' || j+2 < len(line) && line[j+2] == '<' {
				continue
			}
			if inArithmetic(line[:j]) {
				j++
			} else if m := heredocRe.FindStringSubmatch(orig[i+j:]); m != nil {
				delims = append(delims, m[1]+m[2]+m[3])
				j += len(m[0]) - 1
			} else {
				j++
			}
		}
		code := len(delims) > 0 && evaluatesHeredoc(line)
		i += end + 1
		for _, delim := range delims {
			for i < len(orig) {
				end := strings.IndexByte(orig[i:], '\n')
				if end < 0 {
					end = len(orig) - i
				}
				body := orig[i : i+end]
				if !code {
					for k := i; k < i+end; k++ {
						b[k] = ' '
					}
				}
				i += end + 1
				if strings.TrimSpace(body) == delim {
					break
				}
			}
		}
	}
	return string(b)
}

// evaluatesHeredoc reports whether a script line hands a here-document to a
// shell or interpreter.
func evaluatesHeredoc(line string) bool {
	for _, w := range strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == '|' || r == ';' || r == '&' || r == '(' }) {
		if b := path.Base(w); posixShells[b] || heredocEvaluators[b] {
			return true
		}
	}
	return false
}

// maskShellQuotes replaces the contents of single- and double-quoted shell
// strings with spaces. Variable references inside either quote type are safe
// from word splitting and should not be flagged; masking them makes the
// caller's regex only see genuinely unquoted occurrences.
//
// Backslash escapes outside quotes are also masked (two spaces replace the
// pair) because \$VAR is not a variable reference.
func maskShellQuotes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	maskShell(s, 0, &b, false)
	return b.String()
}

// maskShell writes the masked form of s from i on. In a command substitution
// (inSubst) it stops after the ) that closes it. A $( inside double quotes
// starts a new quoting context, as in the shell: in "$(jq --arg t "$TAG")"
// the inner "$TAG" is quoted on its own, and an unquoted $TAG in there would
// be split.
func maskShell(s string, i int, b *strings.Builder, inSubst bool) int {
	depth := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			b.WriteString("  ")
			i += 2
		case c == '\'':
			b.WriteByte('\'')
			i++
			for i < len(s) && s[i] != '\'' {
				b.WriteByte(' ')
				i++
			}
			if i < len(s) {
				b.WriteByte('\'')
				i++
			}
		case c == '"':
			b.WriteByte('"')
			i++
			for i < len(s) && s[i] != '"' {
				switch {
				case s[i] == '\\' && i+1 < len(s):
					b.WriteString("  ")
					i += 2
				case strings.HasPrefix(s[i:], "$(") && !strings.HasPrefix(s[i:], "$(("):
					b.WriteString("$(")
					i = maskShell(s, i+2, b, true)
				default:
					b.WriteByte(' ')
					i++
				}
			}
			if i < len(s) {
				b.WriteByte('"')
				i++
			}
		case inSubst && c == '(':
			depth++
			b.WriteByte(c)
			i++
		case inSubst && c == ')':
			b.WriteByte(c)
			i++
			if depth == 0 {
				return i
			}
			depth--
		default:
			b.WriteByte(c)
			i++
		}
	}
	return i
}
