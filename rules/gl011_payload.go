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

// minEmbeddedPayload is the shortest encoded literal reported as an embedded
// payload: short constants such as a base64 "user:password" or a test string
// stay below it (#1306).
const minEmbeddedPayload = 60

// payloadEncoding is the alphabet a decoder command reverses.
type payloadEncoding int

const (
	encNone payloadEncoding = iota
	encBase64
	encBase32
	encHex
)

// embeddedPayloadFindings reports a script line that decodes a long literal
// base64, base32 or hex payload into a file or a program other than a shell,
// such as echo <base64> | base64 -d > /tmp/.c (#1306). When the decoded file
// is executed later in the same job (sh /tmp/.c), the finding is raised to an
// execution error, since the run code is hidden from review (#1346). Decoded
// straight into a shell, the line is already reported by isDownloadExecute;
// decoding a variable is left out.
func embeddedPayloadFindings(doc *yaml.Node, file string) []finding.Finding {
	// Cheap pass: the decode lines, and whether any job has one at all. Most
	// pipelines have none, so the shell parsing below is skipped entirely.
	type candidate struct {
		node *yaml.Node
		job  string
	}
	var candidates []candidate
	EachScriptLine(doc, file, func(item *yaml.Node, _, job string) {
		if strings.Contains(item.Value, "base64") ||
			strings.Contains(item.Value, "base32") || strings.Contains(item.Value, "xxd") {
			candidates = append(candidates, candidate{item, job})
		}
	})
	if len(candidates) == 0 {
		return nil
	}

	// The files each job runs as a script, to tell a decoded file that is
	// executed later (error) from one that is only data (warn) (#1346).
	executed := map[string]map[string]bool{}
	EachScriptLine(doc, file, func(item *yaml.Node, _, job string) {
		for _, l := range logicalLines(item.Value) {
			for _, path := range executedScriptPaths(l.text) {
				if executed[job] == nil {
					executed[job] = map[string]bool{}
				}
				executed[job][path] = true
			}
		}
	})

	var findings []finding.Finding
	for _, c := range candidates {
		for _, l := range logicalLines(c.node.Value) {
			path, ok := embeddedPayloadFile(l.text)
			if !ok {
				continue
			}
			sev := finding.Warn
			msg := fmt.Sprintf("script line decodes an embedded payload; its content is hidden from review — commit the decoded file in readable form, or download it and verify a checksum: %q", truncate(l.text, 80))
			if path != "" && executed[c.job][path] {
				sev = finding.Error
				msg = fmt.Sprintf("script line decodes an embedded payload into %s, which the job runs as a script later; the executed code is hidden from review — commit it in readable form: %q", path, truncate(l.text, 80))
			}
			f := finding.Finding{
				RuleID:   "GL011",
				Severity: sev,
				Job:      c.job,
				Message:  msg,
				File:     file,
				Line:     parser.ScalarContentLine(c.node, l.line),
			}
			if l.line == 0 {
				f.Col = c.node.Column
			}
			findings = append(findings, f)
		}
	}
	return findings
}

// embeddedPayloadFile reports a pipeline that feeds a long encoded literal
// (echo, printf or a here-string) to a decoder whose output goes to a file or
// another program, not to a shell or interpreter. path is the file the decoded
// bytes are written to, or "" when they go into another program.
func embeddedPayloadFile(line string) (path string, ok bool) {
	cmds := shellCommands(line)
	for i := 0; i < len(cmds); {
		j := i
		for j < len(cmds)-1 && cmds[j].piped {
			j++
		}
		pipeline := cmds[i : j+1]
		i = j + 1
		for k, c := range pipeline {
			enc, isDecoder := payloadDecoder(commandWords(c.text))
			if !isDecoder {
				continue
			}
			literal := hereStringLiteral(c.text, enc)
			if !literal && k > 0 {
				literal = printsEncodedLiteral(commandWords(pipeline[k-1].text), enc)
			}
			if !literal {
				continue
			}
			if k+1 < len(pipeline) {
				// Into a shell or interpreter is executing code, which
				// isDownloadExecute already reports.
				if interpreterNames[commandName(commandWords(pipeline[k+1].text))] {
					continue
				}
				return "", true // into another program (tar, tee): no later file to correlate
			}
			if target := fileRedirectTarget(c); target != "" {
				return target, true
			}
		}
	}
	return "", false
}

// interpreterNames are the programs that run decoded text as code when it is
// piped into them.
var interpreterNames = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true,
	"python": true, "python2": true, "python3": true, "ruby": true, "perl": true, "node": true,
	"pwsh": true, "powershell": true, "source": true, ".": true, "eval": true,
}

// interpreterOpts describes which options of a script interpreter pass inline
// code (or a module name) instead of a script file, and which options consume
// the next word as their argument (#1681, #1690).
type interpreterOpts struct {
	noExecShort      string
	noExecLong       []string
	argShort         string
	attachedArgShort string
	argLong          []string
	plusOpts         bool
}

var (
	shOpts     = interpreterOpts{noExecShort: "c", argShort: "oO", plusOpts: true}
	bashOpts   = interpreterOpts{noExecShort: "c", argShort: "oO", argLong: []string{"--rcfile", "--init-file"}, plusOpts: true}
	pythonOpts = interpreterOpts{noExecShort: "cm", argShort: "WX", argLong: []string{"--check-hash-based-pycs"}}
	rubyOpts   = interpreterOpts{noExecShort: "ce", argShort: "rIEC"}
	perlOpts   = interpreterOpts{noExecShort: "ceE", argShort: "I", attachedArgShort: "Mm"}
	nodeOpts   = interpreterOpts{
		noExecShort: "cep",
		noExecLong:  []string{"--eval", "--print", "--check"},
		argShort:    "rC",
		argLong: []string{
			"--conditions", "--cpu-prof-dir", "--cpu-prof-interval", "--cpu-prof-name",
			"--debug-port", "--diagnostic-dir", "--disable-proto", "--dns-result-order",
			"--env-file", "--env-file-if-exists",
			"--es-module-specifier-resolution", "--experimental-loader",
			"--experimental-policy", "--experimental-specifier-resolution",
			"--heap-prof-dir", "--heap-prof-interval", "--heap-prof-name",
			"--heapsnapshot-near-heap-limit", "--heapsnapshot-signal",
			"--icu-data-dir", "--import", "--input-type",
			"--inspect-port", "--inspect-publish-uid", "--loader",
			"--max-http-header-size", "--openssl-config", "--policy-integrity",
			"--redirect-warnings", "--report-dir", "--report-directory",
			"--report-filename", "--report-signal", "--require",
			"--secure-heap", "--secure-heap-min", "--snapshot-blob",
			"--test-concurrency", "--test-name-pattern", "--test-reporter",
			"--test-reporter-destination", "--test-shard", "--test-timeout",
			"--title", "--tls-cipher-list", "--tls-keylog",
			"--trace-event-categories", "--trace-event-file-pattern",
			"--unhandled-rejections", "--use-largepages", "--v8-pool-size",
			"--watch-path",
		},
	}
)

// scriptInterpreters run a file given as their first non-option argument.
var scriptInterpreters = map[string]interpreterOpts{
	"sh": shOpts, "bash": bashOpts, "dash": shOpts, "zsh": shOpts, "ksh": shOpts, "ash": shOpts,
	"python": pythonOpts, "python2": pythonOpts, "python3": pythonOpts,
	"ruby": rubyOpts, "perl": perlOpts, "node": nodeOpts,
}

// executedScriptPaths returns the files a line runs as a script: the argument
// of a shell/interpreter (sh f, bash -x f), and the target of . / source. A
// -c/-e command string is not a file, and arguments after the script are its
// data, not code, so `sh sweep data1 data2` runs only sweep (#1346).
func executedScriptPaths(line string) []string {
	var paths []string
	for _, c := range shellCommands(line) {
		words := commandWords(c.text)
		name := commandName(words)
		switch name {
		case ".", "source":
			if len(words) > 1 {
				paths = append(paths, words[1])
			}
		default:
			opts, ok := scriptInterpreters[name]
			if !ok {
				continue
			}
			for idx := 1; idx < len(words); idx++ {
				w := words[idx]
				if w == "--" {
					if idx+1 < len(words) {
						paths = append(paths, words[idx+1])
					}
					break
				}
				if isInterpreterOption(w, opts) {
					if runsCommandString(w, opts) {
						break // -c/-e/-m: the code is inline (or a module), not a file
					}
					if takesOptionArg(w, opts) {
						idx++
					}
					continue
				}
				paths = append(paths, w)
				break
			}
		}
	}
	return paths
}

func isInterpreterOption(w string, opts interpreterOpts) bool {
	return len(w) > 1 && (w[0] == '-' || opts.plusOpts && w[0] == '+')
}

// runsCommandString reports an interpreter flag whose value is an inline
// command string (or module name) rather than a script file, also bundled as in
// sh -xc (#1681). Scanning stops at any short option that takes an argument so
// attached values like -Mstrict or -Waction are not misread as further flags.
func runsCommandString(flag string, opts interpreterOpts) bool {
	if strings.HasPrefix(flag, "--") {
		for _, long := range opts.noExecLong {
			if flag == long || strings.HasPrefix(flag, long+"=") {
				return true
			}
		}
		return false
	}
	if flag[0] != '-' {
		return false
	}
	for i := 1; i < len(flag); i++ {
		if strings.IndexByte(opts.noExecShort, flag[i]) >= 0 {
			return true
		}
		if strings.IndexByte(opts.argShort, flag[i]) >= 0 || strings.IndexByte(opts.attachedArgShort, flag[i]) >= 0 {
			return false
		}
	}
	return false
}

// takesOptionArg reports whether flag consumes the next word as its argument:
// a matching long option without =VALUE, or a short option whose argument is
// not attached to the same word (#1690). Options in attachedArgShort (such as
// perl -M/-m) end the cluster scan without ever consuming a separate word.
func takesOptionArg(flag string, opts interpreterOpts) bool {
	if strings.HasPrefix(flag, "--") {
		for _, long := range opts.argLong {
			if flag == long {
				return true
			}
		}
		return false
	}
	for i := 1; i < len(flag); i++ {
		if strings.IndexByte(opts.argShort, flag[i]) >= 0 {
			return i == len(flag)-1
		}
		if strings.IndexByte(opts.attachedArgShort, flag[i]) >= 0 {
			return false
		}
	}
	return false
}

// payloadDecoder reports a command that decodes an encoded payload and the
// alphabet it reverses: base64 (base64 -d/--decode, macOS -D, openssl base64
// -d), base32 (base32 -d/--decode), or a hex dump (xxd -r).
func payloadDecoder(words []string) (payloadEncoding, bool) {
	switch commandName(words) {
	case "base64", "base32":
		enc := encBase64
		if commandName(words) == "base32" {
			enc = encBase32
		}
		for _, w := range words[1:] {
			if w == "-d" || w == "--decode" || w == "-D" ||
				len(w) > 2 && w[0] == '-' && w[1] != '-' && strings.ContainsAny(w[1:], "dD") {
				return enc, true
			}
		}
	case "openssl":
		hasBase64, hasDecode := false, false
		for _, w := range words[1:] {
			switch w {
			case "base64", "-base64", "-a":
				hasBase64 = true
			case "-d":
				hasDecode = true
			}
		}
		if hasBase64 && hasDecode {
			return encBase64, true
		}
	case "xxd":
		for _, w := range words[1:] {
			if len(w) > 1 && w[0] == '-' && w[1] != '-' && strings.ContainsRune(w[1:], 'r') {
				return encHex, true
			}
		}
	}
	return encNone, false
}

// printsEncodedLiteral reports an echo or printf whose argument is a long
// encoded literal; a variable or substitution in it doesn't count.
func printsEncodedLiteral(words []string, enc payloadEncoding) bool {
	switch commandName(words) {
	case "echo", "printf":
	default:
		return false
	}
	for _, w := range words[1:] {
		if isEncodedLiteral(w, enc) {
			return true
		}
	}
	return false
}

// hereStringLiteral reports a decoder fed a long literal through a
// here-string: base64 -d <<< "…".
func hereStringLiteral(text string, enc payloadEncoding) bool {
	_, rest, ok := strings.Cut(text, "<<<")
	if !ok {
		return false
	}
	words := shellWords(rest)
	return len(words) > 0 && isEncodedLiteral(words[0], enc)
}

// isEncodedLiteral reports a word of at least minEmbeddedPayload characters
// from the encoding's alphabet and nothing else, with base64/base32 padding
// allowed at the end.
func isEncodedLiteral(w string, enc payloadEncoding) bool {
	if enc == encHex {
		w = strings.ReplaceAll(w, " ", "")
	} else {
		w = strings.TrimRight(w, "=")
	}
	if len(w) < minEmbeddedPayload {
		return false
	}
	for i := 0; i < len(w); i++ {
		if !encodingChar(w[i], enc) {
			return false
		}
	}
	return true
}

// encodingChar reports whether c is in the encoding's alphabet.
func encodingChar(c byte, enc payloadEncoding) bool {
	hexDigit := '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
	switch enc {
	case encHex:
		return hexDigit
	case encBase32:
		// RFC 4648: A–Z and 2–7 (either case tolerated).
		return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '2' <= c && c <= '7'
	default: // encBase64
		return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '+' || c == '/'
	}
}

// fileRedirectTarget returns the file a command's output is redirected to, or
// "" for none or only /dev/null and the standard streams.
func fileRedirectTarget(c shellCommand) string {
	for _, target := range rcRedirectTargets(c.text) {
		if target != "/dev/null" && !strings.HasPrefix(target, "/dev/std") {
			return strings.Trim(target, `"'`)
		}
	}
	return ""
}
