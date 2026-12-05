// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
	"gopkg.in/yaml.v3"
)

type gl011 struct{}

var GL011 = &gl011{}

// gl011Match records the provenance of executed code for accurate diagnostics.
type gl011Match uint8

const (
	gl011None gl011Match = iota
	gl011EncodedPayload
	gl011RemoteDownload
)

func (r *gl011) ID() string { return "GL011" }

const shellAlt = `bash|sh|python[23]?|ruby|perl|node`

// shellPath is an optional path before an interpreter name, so a pipe into
// /bin/bash or /usr/bin/python3 is read the same as bash or python3 (#1325,
// metamorphic): writing the shell with a path must not evade the rule.
const shellPath = `(?:\.{0,2}/(?:[\w.-]+/)*)?`

// pipeInto matches a pipe and any command wrappers before the interpreter it
// feeds. Wrapper options come from commandWrappers so this stays in sync with
// unwrapCommand; su, runuser and env have dedicated handling there (#1131,
// #1591). Value-taking options consume their value before the interpreter.
var pipeInto = pipeIntoPattern()

func pipeIntoPattern() string {
	wrappers := make([]string, 0, len(commandWrappers)+1)
	for _, name := range slices.Sorted(maps.Keys(commandWrappers)) {
		wrapper := commandWrappers[name]
		options := []string{}
		if wrapper.values != "" {
			// commandWrapper.skip consumes a following value when the first
			// value-taking short option is the final character in the cluster.
			options = append(options, `-[a-zA-Z]*[`+wrapper.values+`]\s+[^\s|;&]+`)
		}
		options = append(options, `-[a-zA-Z]+[^\s|;&]*`, `-[a-zA-Z]+`)
		for _, long := range wrapper.long {
			long = regexp.QuoteMeta(long)
			options = append(options, long+`=[^\s|;&]*`, long+`\s+[^\s|;&]+`)
		}
		// Unknown long flags are still dropped by commandWrapper.skip, but
		// they do not consume a following word unless written with '='.
		options = append(options, `--[a-zA-Z][\w-]*(?:=[^\s|;&]*)?`, `--`)
		wrapperPattern := `(?:` + strings.Join(options, `|`) + `)`
		positional := strings.Repeat(`\s+[^\s|;&]+`, wrapper.args)
		wrappers = append(wrappers, regexp.QuoteMeta(name)+`(?:\s+`+wrapperPattern+`)*`+positional+`\s+`)
	}
	// Keep the wrappers with bespoke argument rules that are already supported
	// by pipeInto: su -c sh, runuser -u app -- bash, and env FOO=1 bash.
	wrappers = append(wrappers, `(?:su|runuser|env)(?:\s+(?:`+
		`-[ugCDhprtU]\s+[^\s|;&-][^\s|;&]*`+
		`|-[abcdefijklmnoqsvwxyzABEFGHIJKLMNOPQRSTVWXYZ]|-[a-zA-Z]{2,}`+
		`|--[a-zA-Z][\w-]*(?:=[^\s|;&]*)?|--`+
		`|[A-Za-z_]\w*=[^\s|;&]*))*\s+`)
	return `\|\s*(?:` + strings.Join(wrappers, `|`) + `)*`
}

var (
	// interpreterDashCRe matches a pipe into an interpreter that gets its code
	// from the command line, so the piped input is data: -c for shells and
	// python (python3 -c, bash -ec), -e/-p for node, -e/-E for perl and ruby,
	// also bundled (perl -ne, perl -lane) (#1057). -e alone is errexit for a
	// shell, so curl … | bash -e still runs the download.
	interpreterDashCRe = mustCompilePrefiltered(pipeInto + shellPath + `(?:` +
		`(?:bash|sh|python[23]?)(?:\s+-[a-zA-Z]+)*?\s+-[a-zA-Z]*c\b` +
		`|node(?:\s+--?[a-zA-Z][a-zA-Z-]*)*?\s+(?:-e|--eval|-p|--print)\b` +
		`|(?:perl|ruby)(?:\s+-[a-zA-Z]+)*?\s+-[a-zA-Z]*[eE][a-zA-Z]*\b)`)
	// downloadToolRe matches curl or wget anywhere in a script line.
	downloadToolRe = mustCompilePrefiltered(`\b(?:curl|wget)\b`)
	// pipeToShellRe matches a pipe into a shell interpreter.
	pipeToShellRe = mustCompilePrefiltered(pipeInto + shellPath + `(?:` + shellAlt + `)\b`)
	// processSubstRe matches bash process substitution: <(curl ...) or <(wget ...).
	processSubstRe = mustCompilePrefiltered(`<\s*\(\s*(?:curl|wget)\b`)
	// cmdSubstRe matches command substitution passed to a shell: bash -c "$(curl ...)".
	// eval runs its substitution's text as shell code too, but is anchored directly
	// before the substitution so an unrelated eval on the same line does not match (#1567).
	cmdSubstRe = mustCompilePrefiltered(`\b(?:bash|sh)\b.*\$\(\s*(?:curl|wget)\b|\beval\s+["']?\$\(\s*(?:curl|wget)\b`)
	// downloadSubstRe matches a curl/wget inside a command substitution: $(curl ...) or $(wget ...).
	downloadSubstRe = mustCompilePrefiltered(`\$\(\s*(?:curl|wget)\b`)
	// base64ExecRe matches a base64-decode piped straight into a shell, e.g.
	// echo "…" | base64 -d | bash — an inline-obfuscated payload with no download tool.
	base64ExecRe = mustCompilePrefiltered(`\bbase64\s+(?:-d|--decode)\b.*` + pipeInto + shellPath + `(?:` + shellAlt + `)\b`)
	// hexExecRe matches a hex dump reversed by xxd -r and piped into a shell,
	// e.g. echo 6375… | xxd -r -p | bash — the same as base64ExecRe in hex.
	hexExecRe = mustCompilePrefiltered(`\bxxd\b[^|]*\s-[a-z]*r[a-z]*\b.*` + pipeInto + shellPath + `(?:` + shellAlt + `)\b`)
	// base32ExecRe matches a base32-decode piped straight into a shell, the
	// base32 form of base64ExecRe (#1346).
	base32ExecRe = mustCompilePrefiltered(`\bbase32\s+(?:-d|--decode)\b.*` + pipeInto + shellPath + `(?:` + shellAlt + `)\b`)
	// escapePrinterRe and hexEscapeRe together match printf '\x63\x75…' | sh or
	// echo -e "\x63…" | sh. The escapes sit inside quotes, so hexEscapeRe is
	// matched against the raw line.
	escapePrinterRe = mustCompilePrefiltered(`\b(?:printf|echo\s+-[a-zA-Z]*e[a-zA-Z]*)\b`)
	hexEscapeRe     = mustCompilePrefiltered(`\\x[0-9a-fA-F]{2}`)
	// psDownload matches a PowerShell download: Invoke-WebRequest and
	// Invoke-RestMethod with their aliases (curl and wget alias the former in
	// Windows PowerShell), or a WebClient DownloadString/DownloadData call.
	psDownload = `(?:\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget)\b|\bnew-object\s+(?:system\.)?net\.webclient\s*\)\s*\.\s*download(?:string|data)\b)`
	// psPipeExecRe matches a download piped into Invoke-Expression:
	// iwr URL | iex, irm URL | Select … | Invoke-Expression. The pipeline ends
	// at the next ;, so a later statement's iex doesn't count.
	psPipeExecRe = mustCompilePrefiltered(`(?i)` + psDownload + `[^;]*\|\s*(?:iex|invoke-expression)\b`)
	// psArgExecRe matches Invoke-Expression whose argument is the download:
	// iex (irm URL), iex "& {$(irm URL)}", iex ((New-Object Net.WebClient).DownloadString(URL)).
	// Invoke-Expression on a local string has no download there and stays quiet.
	psArgExecRe = mustCompilePrefiltered(`(?i)\b(?:iex|invoke-expression)\b[\s("'&{$]*` + psDownload)
	// downloadThenExecRe matches a download saved to a file and executed on the same
	// line, e.g. curl … -o f && bash f, or curl … > f; sh f. The redirect alternative
	// uses [^0-9&]> so stderr/merge redirects (2>, &>) do not count as a save-to-file.
	// The save must belong to the download command itself — [^|] keeps the -o/>
	// from crossing a pipe, so `wget … | gpg --dearmor -o keyring && sh -c '…'`
	// (a keyring install, where the -o is gpg's) is not read as a download saved
	// and executed (#1099).
	downloadThenExecRe = mustCompilePrefiltered(`\b(?:curl|wget)\b[^|]*(?:\s-o\b|\s--output\b|[^0-9&]>).*(?:;|&&)\s*` + shellPath + `(?:` + shellAlt + `)\s+\S`)
	// verifyingChecksumRe matches a genuine integrity VERIFICATION, not a bare
	// hash computation: sha256sum/sha512sum/shasum with -c/--check, gpg --verify,
	// or cosign verify. A bare `sha256sum file` (no -c) only prints a digest and
	// gates nothing, so it does not match (#1412).
	verifyingChecksumRe = mustCompilePrefiltered(`\b(?:sha256sum|sha512sum|shasum)\b[^|;&]*\s(?:-[a-zA-Z]*c\b|--check\b)|\bgpg\b[^|;&]*--verify\b|\bcosign\b[^|;&]*\bverify\b`)
	// execInterpreterRe matches a command whose program is a shell interpreter,
	// so the command that runs downloaded or piped code can be located to check
	// that a verification precedes and gates it.
	execInterpreterRe = mustCompilePrefiltered(`^` + shellPath + `(?:` + shellAlt + `)\b`)
	// quotedRe matches single- or double-quoted substrings, stripped before matching so
	// a "| bash" inside a string literal does not trigger.
	quotedRe = mustCompilePrefiltered(`"[^"]*"|'[^']*'`)
)

func (r *gl011) Check(doc *yaml.Node, file string) []finding.Finding {
	var findings []finding.Finding
	EachScriptLine(doc, file, func(item *yaml.Node, file, job string) {
		// Each line of a block on its own: a curl on one line and a pipe into
		// an interpreter on another are two unrelated commands.
		for _, l := range logicalLines(item.Value) {
			kind := isDownloadExecute(l.text)
			if child := childShellDownloadExecute(l.text); child > kind {
				kind = child
			}
			if kind == gl011None {
				continue
			}
			// Quote the offending command, not the whole `;`-joined line, so a
			// log line before it (echo start; curl … | bash) is left out and
			// the finding reads the same however the commands are laid out
			// (#1325).
			quoted := offendingCommand(l.text)
			message := fmt.Sprintf("script line downloads and executes remote code without integrity verification: %q", truncate(quoted, 80))
			if kind == gl011EncodedPayload {
				message = fmt.Sprintf("script line decodes and executes an opaque payload in an interpreter — the executable code is difficult to review: %q", truncate(quoted, 80))
			}
			f := finding.Finding{
				RuleID:   "GL011",
				Severity: finding.Error,
				Job:      job,
				Message:  message,
				File:     file,
				Line:     parser.ScalarContentLine(item, l.line),
			}
			if l.line == 0 {
				f.Col = item.Column
			}
			findings = append(findings, f)
		}
	})
	return append(findings, embeddedPayloadFindings(doc, file)...)
}

// childShellDownloadExecute classifies code executed by a new shell:
// sh -c "curl … | sh", docker run img sh -c '…', ssh host '…', including
// locally sourced encoded payloads. Quoted child scripts are checked as
// lines of their own (#1069).
func childShellDownloadExecute(line string) gl011Match {
	if !strings.Contains(line, "sh") {
		return gl011None
	}
	result := gl011None
	for _, cmd := range shellCommands(line) {
		_, inner, _, ok := childShellScript(commandWords(cmd.text))
		if !ok || len(inner) >= len(line) {
			continue
		}
		for _, l := range logicalLines(inner) {
			kind := isDownloadExecute(l.text)
			if child := childShellDownloadExecute(l.text); child > kind {
				kind = child
			}
			if kind == gl011RemoteDownload {
				return kind
			}
			if kind > result {
				result = kind
			}
		}
	}
	return result
}

// isDownloadExecute identifies the kind of execution, rather than merely
// whether the line matches. A download elsewhere on the line must not make
// an unrelated decoder pipeline appear to execute remote code (#1306).
func isDownloadExecute(line string) gl011Match {
	kind := detectDownloadExecute(line)
	// A genuine integrity verification that runs before and &&-gates the
	// execution means the code is checked before it runs, so the line is not
	// flagged. A bare hash, an unrelated checksum, or a check after the execute
	// does not gate anything and must not suppress the finding (#1412).
	if kind != gl011None && verificationGatesExecution(line) {
		return gl011None
	}
	return kind
}

// detectDownloadExecute classifies the kind of execution without applying the
// integrity-verification guard. A download elsewhere on the line must not make
// an unrelated decoder pipeline appear to execute remote code (#1306).
func detectDownloadExecute(line string) gl011Match {
	// An interpreter given its program on the command line reads stdin as
	// data: curl … | python3 -c "import json, sys; …" runs no downloaded code.
	stripped := interpreterDashCRe.ReplaceAllString(quotedRe.ReplaceAllString(line, ""), "| data")
	// Command/process substitution intentionally lives inside quotes, so match the raw line.
	if processSubstRe.MatchString(line) || cmdSubstRe.MatchString(line) {
		return gl011RemoteDownload
	}
	// A download inside $(…) piped into an interpreter, e.g. echo "$(curl …)" | bash.
	// The quoted substitution is stripped above, so match the raw line.
	if downloadSubstRe.MatchString(line) && pipeToShell(interpreterDashCRe.ReplaceAllString(line, "| data")) {
		return gl011RemoteDownload
	}
	if downloadFeedsInterpreter(stripped) {
		return gl011RemoteDownload
	}
	if pipeToShell(stripped) && (base64ExecRe.MatchString(stripped) || base32ExecRe.MatchString(stripped) || hexExecRe.MatchString(stripped)) {
		return gl011EncodedPayload
	}
	if hexEscapeRe.MatchString(line) && escapePrinterRe.MatchString(stripped) && pipeToShell(stripped) {
		return gl011EncodedPayload
	}
	// Retain the original broad detection for downloads invoked through wrappers
	// (xargs, busybox, docker, shell groups). Pipeline scoping above selects the
	// provenance of decoded payloads; it must not suppress these findings.
	if downloadToolRe.MatchString(stripped) && pipeToShell(stripped) {
		return gl011RemoteDownload
	}
	// PowerShell commands usually arrive quoted (pwsh -c "…"), so match the raw line.
	// Both need iex or Invoke-Expression; psPipeExecRe's own prefilter has the
	// download words instead, which are on most curl and wget lines (#1336).
	if psArgExecRe.possible(line) && (psPipeExecRe.MatchString(line) || psArgExecRe.MatchString(line)) {
		return gl011RemoteDownload
	}
	if downloadThenExecRe.MatchString(stripped) {
		return gl011RemoteDownload
	}
	return gl011None
}

// verificationGatesExecution reports whether a genuine integrity check gates the
// executed code: a verifying form (sha*sum -c/--check, gpg --verify, cosign
// verify) that precedes the interpreter execution and is chained to it with &&,
// so a failed check stops the execution. A bare `sha256sum file` (no -c), a
// checksum of an unrelated file, or a check after the execute does not gate and
// returns false (#1412).
func verificationGatesExecution(line string) bool {
	cmds := shellCommands(line)
	// execStart is the first command of the interpreter execution. In a
	// download pipeline (curl … | bash) it is the pipeline's first command; for
	// a saved file (… && bash file) it is the interpreter command itself.
	execStart := -1
	for i, c := range cmds {
		if !execInterpreterRe.MatchString(c.text) {
			continue
		}
		start := i
		for start > 0 && cmds[start-1].piped {
			start--
		}
		execStart = start
		break
	}
	if execStart <= 0 {
		return false
	}
	// A verifying command must sit before the execution and reach it through an
	// unbroken && chain, so its failure aborts before the code runs.
	for i := 0; i < execStart; i++ {
		if !verifyingChecksumRe.MatchString(cmds[i].text) {
			continue
		}
		gated := true
		for k := i; k < execStart; k++ {
			if !cmds[k].andThen {
				gated = false
				break
			}
		}
		if gated {
			return true
		}
	}
	return false
}

// downloadFeedsInterpreter checks pipeline membership, not mere co-occurrence
// on a script line. Only a real curl/wget command upstream of the interpreter
// makes the executed bytes a remote download.
func downloadFeedsInterpreter(script string) bool {
	if !downloadToolRe.MatchString(script) || !pipeToShellRe.MatchString(script) {
		return false
	}
	cmds := shellCommands(script)
	for i := 0; i < len(cmds); {
		j := i
		for j < len(cmds)-1 && cmds[j].piped {
			j++
		}
		if j > i {
			hasDownload := false
			var pipeline strings.Builder
			for k := i; k <= j; k++ {
				if k > i {
					pipeline.WriteString(" | ")
				}
				pipeline.WriteString(cmds[k].text)
				if k < j {
					if downloadToolRe.MatchString(cmds[k].text) {
						hasDownload = true
					}
				}
			}
			if hasDownload && pipeToShell(pipeline.String()) {
				return true
			}
		}
		i = j + 1
	}
	return false
}

// pipeToShell confirms that a pipeline target unwraps to an interpreter. The
// regular expression is a cheap candidate gate; parsing each actual target
// prevents an option value such as `sudo -u node` from looking like `node`.
func pipeToShell(script string) bool {
	if !pipeToShellRe.MatchString(script) {
		return false
	}
	commands := shellCommands(script)
	for i := 1; i < len(commands); i++ {
		if !commands[i-1].piped {
			continue
		}
		words := unwrapPipeTarget(shellWords(commands[i].text))
		if len(words) == 0 {
			continue
		}
		switch commandName(words) {
		case "bash", "sh", "python", "python2", "python3", "ruby", "perl", "node":
			return true
		}
	}
	return false
}

// unwrapPipeTarget follows command wrappers until it reaches the program that
// receives the pipe. Most wrappers are described by commandWrappers; su and
// runuser keep their existing bespoke pipe-target option behavior (#1131).
func unwrapPipeTarget(words []string) []string {
	for len(words) > 0 {
		name := commandName(words)
		switch {
		case name == "env":
			words = skipEnvOptions(words[1:])
		case name == "su":
			words = skipSuPipeOptions(words[1:])
		case name == "runuser":
			words = skipRunuserPipeOptions(words[1:])
		case assignmentRe.MatchString(words[0]):
			words = words[1:]
		default:
			wrapper, ok := commandWrappers[name]
			if !ok {
				return words
			}
			words = wrapper.skip(words[1:])
		}
	}
	return nil
}

func skipSuPipeOptions(words []string) []string {
	var selectedShell []string
	for len(words) > 0 {
		option := words[0]
		if option == "-c" || option == "--command" {
			if len(words) == 1 {
				return nil
			}
			return append(shellWords(words[1]), words[2:]...)
		}
		if option == "-s" || option == "--shell" {
			if len(words) > 1 {
				selectedShell = shellWords(words[1])
				words = words[2:]
			} else {
				return nil
			}
			continue
		}
		if strings.HasPrefix(option, "--shell=") {
			selectedShell = shellWords(strings.TrimPrefix(option, "--shell="))
			words = words[1:]
			continue
		}
		if !strings.HasPrefix(option, "-") {
			// `su USER -c COMMAND`: skip the user and keep reading options.
			words = words[1:]
			continue
		}
		words = words[1:]
		if option == "-g" || option == "--group" {
			words = words[min(1, len(words)):]
		}
	}
	return selectedShell
}

func skipRunuserPipeOptions(words []string) []string {
	var selectedShell []string
	hasUser := false
	for len(words) > 0 {
		option := words[0]
		if option == "--" {
			return words[1:]
		}
		if !strings.HasPrefix(option, "-") {
			// runuser accepts the user before the command when -- is omitted.
			if hasUser {
				return words
			}
			if len(words) > 1 {
				return words[1:]
			}
			return selectedShell
		}
		words = words[1:]
		switch {
		case option == "-u" || option == "--user":
			hasUser = true
			words = words[min(1, len(words)):]
		case option == "-s" || option == "--shell":
			if len(words) > 0 {
				selectedShell = shellWords(words[0])
				words = words[1:]
			}
		case strings.HasPrefix(option, "--shell="):
			selectedShell = shellWords(strings.TrimPrefix(option, "--shell="))
		case option == "-g" || option == "--group" || option == "-G" || option == "--supp-group":
			words = words[min(1, len(words)):]
		}
	}
	return selectedShell
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// offendingCommand narrows a logical line to the download-execute command it
// contains, so the finding quotes that and not an unrelated earlier command
// joined with ; (#1325). When the pattern spans a ; (curl -o f; sh f), no
// single segment matches, so the whole line is kept.
func offendingCommand(line string) string {
	segments := splitTopLevelSemicolons(line)
	if len(segments) < 2 {
		return strings.TrimSpace(line)
	}
	for _, seg := range segments {
		s := strings.TrimSpace(seg)
		if isDownloadExecute(s) != gl011None || childShellDownloadExecute(s) != gl011None {
			return s
		}
	}
	return strings.TrimSpace(line)
}

// splitTopLevelSemicolons splits text at ; outside quotes, command
// substitutions and parentheses.
func splitTopLevelSemicolons(text string) []string {
	var segments []string
	var quote byte
	depth, start := 0, 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(text) {
				i++
			}
		case c == '\\' && i+1 < len(text):
			i++
		case c == '\'' || c == '"':
			quote = c
		case c == '(' || c == '{':
			depth++
		case (c == ')' || c == '}') && depth > 0:
			depth--
		case c == ';' && depth == 0:
			segments = append(segments, text[start:i])
			start = i + 1
		}
	}
	return append(segments, text[start:])
}
