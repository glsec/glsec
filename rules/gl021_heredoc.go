// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
)

// heredocPrint is a here-document body line that cat or tee prints: text is
// the print command it stands for, opener the line of the cat <<EOF.
type heredocPrint struct {
	line, opener int
	text         string
}

// heredocPrinters print a here-document to stdout unless redirected.
var heredocPrinters = map[string]bool{"cat": true, "tee": true}

// gl021Heredocs returns script with its here-document bodies blanked, as
// blankHeredocBodies does: a body written to a file or into a command is
// data, not output, and a body a shell or interpreter runs stays (#1652).
// For a body that cat or tee prints under an unquoted delimiter, so the shell
// expands its variables, it also returns each body line as the echo it stands
// for, with the opener's redirects and pipes: cat <<EOF | base64 becomes
// echo <line> cat | base64.
func gl021Heredocs(script string) (string, []heredocPrint) {
	blanked := blankHeredocBodies(script)
	if blanked == script {
		return script, nil
	}
	var prints []heredocPrint
	lines := strings.Split(script, "\n")
	for i := 0; i < len(lines); i++ {
		masked := maskShellQuotes(lines[i])
		var delims []string
		opAt, quoted := -1, false
		for j := 0; j+1 < len(masked); j++ {
			if masked[j] != '<' || masked[j+1] != '<' || j+2 < len(masked) && masked[j+2] == '<' {
				continue
			}
			if inArithmetic(masked[:j]) {
				j++
				continue
			}
			m := heredocRe.FindStringSubmatch(lines[i][j:])
			if m == nil {
				j++
				continue
			}
			delims = append(delims, m[1]+m[2]+m[3])
			opAt, quoted = j, m[1] != "" || m[2] != "" || strings.HasPrefix(strings.TrimLeft(m[0][2:], "- \t"), `\`)
			masked = masked[:j] + strings.Repeat(" ", len(m[0])) + masked[j+len(m[0]):]
			j += len(m[0]) - 1
		}
		if len(delims) == 0 {
			continue
		}
		var prefix, rest string
		printer := len(delims) == 1 && !quoted && !evaluatesHeredoc(masked)
		if printer {
			left := opAt - 1
			for left >= 0 && !isShellSep(masked[left]) {
				left--
			}
			right := opAt
			for right < len(masked) && !isShellSep(masked[right]) {
				right++
			}
			seg := masked[left+1 : right]
			printer = heredocPrinters[commandName(commandWords(seg))]
			prefix, rest = masked[:left+1], seg+masked[right:]
		}
		opener := i
		for _, delim := range delims {
			for i++; i < len(lines); i++ {
				if strings.TrimSpace(lines[i]) == delim {
					break
				}
				if printer {
					prints = append(prints, heredocPrint{line: i, opener: opener, text: prefix + "echo " + heredocBodyWords(lines[i]) + " " + rest})
				}
			}
		}
	}
	return blanked, prints
}

// heredocBodyText are the characters a body holds as plain text that echo
// arguments would read as quotes or shell operators.
const heredocBodyText = "\"'`|&;()<>#"

// heredocBodyWords is a body line as echo arguments: quotes and shell
// operators in a body are plain text, so they are blanked; variable
// references and backslashes stay.
func heredocBodyWords(line string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(heredocBodyText, r) {
			return ' '
		}
		return r
	}, line)
}
