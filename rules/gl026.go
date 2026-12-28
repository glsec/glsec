// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
	"gopkg.in/yaml.v3"
)

type gl026 struct{}

var GL026 = &gl026{}

func (r *gl026) ID() string { return "GL026" }

var (
	// shaRe matches a full 40-character lowercase hex commit SHA.
	shaRe = mustCompilePrefiltered(`[0-9a-f]{40}`)

	// gitCheckoutRe matches a git checkout invocation.
	gitCheckoutRe = mustCompilePrefiltered(`\bgit\b[^|;&]*\bcheckout\b`)

	// branchFlagRe captures the value of --branch or -b.
	// Handles both space-separated (--branch main) and equals-sign (--branch=main) forms.
	branchFlagRe = mustCompilePrefiltered(`(?:--branch|-b)(?:\s+|=)(\S+)`)
)

// shaVarRe matches a predefined variable that holds a commit SHA, such as
// $CI_COMMIT_SHA, ${CI_MERGE_REQUEST_DIFF_BASE_SHA} or the deprecated
// $CI_BUILD_REF: immutable like a literal SHA.
var shaVarRe = mustCompilePrefiltered(`^\$\{?(?:CI_[A-Z_]*_SHA|CI_BUILD_REF|SHA)\}?$`)

// checksOutMutableRef reports whether a command is `git checkout <ref>` with a
// ref other than a commit SHA. Creating a local branch (-b, -B, --orphan) and
// restoring files (git checkout -- path, git checkout <ref> -- path,
// git checkout .) are not ref checkouts, and neither are other subcommands
// that only contain the word (git submodule update --checkout, git lfs
// checkout, git config checkout.defaultRemote).
func checksOutMutableRef(words []string) bool {
	args, otherRepo := gitArgs(words)
	if len(args) == 0 || args[0] != "checkout" {
		return false
	}
	var refs []string
	for _, a := range args[1:] {
		switch {
		case a == "-b" || a == "-B" || a == "--orphan" || a == "--":
			return false
		case strings.HasPrefix(a, "-"):
		default:
			refs = append(refs, a)
		}
	}
	if len(refs) == 0 || refs[0] == "." || len(refs) > 1 {
		return false // no ref, or files: git checkout . / git checkout file1 file2
	}
	if !otherRepo && ownBranchVarRe.MatchString(refs[0]) {
		return false
	}
	return !shaRe.MatchString(refs[0]) && !shaVarRe.MatchString(refs[0])
}

// pinsCommit reports a git command that fixes the revision to a full commit
// SHA: git checkout <sha>, git switch --detach <sha>, git reset --hard <sha>,
// or git fetch <remote> <sha>, whose FETCH_HEAD is then that commit (#1048).
func pinsCommit(words []string) bool {
	args, _ := gitArgs(words)
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "checkout", "switch", "reset", "fetch":
	default:
		return false
	}
	for _, a := range args[1:] {
		if fullSHARe.MatchString(a) || shaVarRe.MatchString(a) {
			return true
		}
	}
	return false
}

// ownBranchVarRe matches a branch of the project the pipeline runs for,
// optionally on the origin remote. Checking it out in the project's own
// clone brings in no third-party code (#984).
var ownBranchVarRe = mustCompilePrefiltered(`^["']?(?:origin/)?\$\{?(?:CI_DEFAULT_BRANCH|CI_COMMIT_REF_NAME|CI_COMMIT_BRANCH|CI_MERGE_REQUEST_SOURCE_BRANCH_NAME|CI_MERGE_REQUEST_TARGET_BRANCH_NAME)\}?["']?$`)

// ownRepoSourceRe matches a clone source that is the project's own
// repository: the checkout (., $CI_PROJECT_DIR), its remote
// ($CI_REPOSITORY_URL), or a URL built from the project's predefined
// variables: $CI_PROJECT_URL, a bare $CI_PROJECT_PATH, https://gitlab.com/$CI_PROJECT_PATH, or the server host or URL with $CI_PROJECT_PATH,
// over HTTPS with any credentials or over SSH (#1049).
var ownRepoSourceRe = mustCompilePrefiltered(`^(?:\.|\./|\$\{?CI_PROJECT_DIR\}?|\$\{?CI_REPOSITORY_URL\}?|(?:` +
	`\$\{?CI_PROJECT_URL\}?` +
	`|\$\{?CI_SERVER_URL\}?/\$\{?CI_PROJECT_PATH\}?` +
	`|(?:https?://(?:[^@/]+@)?|ssh://(?:[^@/]+@)?|git@)\$\{?CI_SERVER_(?:HOST|FQDN|SHELL_SSH_HOST)\}?(?::\d+|:\$\{?CI_SERVER_(?:PORT|SHELL_SSH_PORT)\}?)?[:/]\$\{?CI_PROJECT_PATH\}?` +
	`|https?://gitlab\.com/\$\{?CI_PROJECT_PATH\}?` +
	`|\$\{?CI_PROJECT_PATH\}?` +
	`)(?:\.git)?/?)$`)

// localCloneSource reports whether a git clone copies the project's own
// repository.
func localCloneSource(words []string) bool {
	seenClone := false
	for i := 1; i < len(words); i++ {
		w := strings.Trim(words[i], `"'`)
		switch {
		case !seenClone:
			seenClone = w == "clone"
		case w == "-b" || w == "--branch" || w == "--depth" || w == "-o" || w == "--origin" || w == "-c" || w == "--config":
			i++
		case strings.HasPrefix(w, "-"):
		default:
			return ownRepoSourceRe.MatchString(w)
		}
	}
	return false
}

func (r *gl026) Check(doc *yaml.Node, file string) []finding.Finding {
	var findings []finding.Finding
	in := NewInheritance(doc)
	// What each line says on its own, cached for lines shared through an
	// anchor (#766). Only the bare-clone finding depends on the job.
	facts := nodeMemo[gl026Facts]{}

	parser.EachJob(doc, func(name *yaml.Node, job *yaml.Node) {
		lines := CollectJobScriptLines(in.WithDefaultScripts(job, job))
		if len(lines) == 0 {
			return
		}
		all := make([]gl026Facts, len(lines))
		// A bare `git clone` paired with `git checkout <sha>` is the safe pattern.
		hasSHACheckout, fetchedSHA, cloned, mirror, checksOutHead, submoduleUpdate := false, false, false, false, false, false
		var gitlink map[string]bool
		for i, l := range lines {
			all[i] = facts.get(l, func() gl026Facts { return gl026Line(l, file) })
			hasSHACheckout = hasSHACheckout || all[i].shaCheckout
			checksOutHead = checksOutHead || all[i].checksOutHead
			for _, v := range all[i].gitlinkVars {
				if gitlink == nil {
					gitlink = map[string]bool{}
				}
				gitlink[v] = true
			}
			submoduleUpdate = submoduleUpdate || all[i].submoduleUpdate
			fetchedSHA = fetchedSHA || all[i].shaFetch
			mirror = mirror || all[i].mirrorPush
		}
		// A checkout of the commit the project records for a submodule
		// (V=$(git rev-parse HEAD:<path>) … git checkout "$V") pins (#1663).
		for i := range lines {
			for _, v := range all[i].checkedOutVars {
				hasSHACheckout = hasSHACheckout || gitlink[v]
			}
		}
		for i := range lines {
			// A mirror or migration job copies the moving source on purpose;
			// pinning its clone to a SHA would defeat it (#1441).
			if mirror && all[i].thirdPartyClone {
				cloned = true
				continue
			}
			for _, f := range all[i].findings {
				f.Job = name.Value
				findings = append(findings, f)
			}
			// A mutable-ref checkout only brings in third-party code once an
			// earlier line of the job cloned a third-party repository (#1098).
			if cloned || all[i].noCheckoutClone {
				for j, f := range all[i].checkouts {
					if gitlink[all[i].checkoutVars[j]] {
						continue
					}
					f.Job = name.Value
					findings = append(findings, f)
				}
			}
			cloned = cloned || all[i].thirdPartyClone
			// After git fetch <remote> <sha>, FETCH_HEAD is that commit.
			if !fetchedSHA {
				for _, f := range all[i].fetchHead {
					f.Job = name.Value
					findings = append(findings, f)
				}
			}
			// A --no-checkout clone is reported once the job checks out the
			// HEAD it cloned: git checkout without a ref, or a sparse
			// checkout. A git submodule update then checks out the commit the
			// project records instead (#1664).
			noCheckoutHead := all[i].noCheckoutClone && checksOutHead && !submoduleUpdate && !all[i].bareClone
			if (all[i].bareClone || noCheckoutHead) && !hasSHACheckout {
				ln, col := all[i].cloneLine, all[i].cloneCol
				if !all[i].bareClone {
					ln, col = all[i].noCheckoutLine, all[i].noCheckoutCol
				}
				findings = append(findings, finding.Finding{
					RuleID:   "GL026",
					Severity: finding.Warn,
					Job:      name.Value,
					Message:  "git clone without --branch clones HEAD of the default branch — follow with git checkout <sha> to pin the revision",
					File:     file,
					Line:     ln,
					Col:      col,
				})
			}
		}
	})

	return findings
}

// gl026Facts is what one script item says on its own.
type gl026Facts struct {
	shaCheckout     bool              // pins a commit SHA (pinsCommit)
	shaFetch        bool              // git fetch <remote> <sha>
	fetchHead       []finding.Finding // git checkout FETCH_HEAD, without Job
	bareClone       bool              // git clone without --branch
	cloneLine       int               // position of the first bare git clone
	cloneCol        int
	thirdPartyClone bool // git clone of a repository other than the project's own
	noCheckoutClone bool // a git clone --no-checkout, whose item's checkouts count
	noCheckoutLine  int  // position of the first such clone
	noCheckoutCol   int
	checksOutHead   bool              // git checkout without a ref, or git sparse-checkout set/add/reapply/init
	submoduleUpdate bool              // git submodule update: checks out the commit the project records
	mirrorPush      bool              // git push that mirrors to another remote (mirrorsToRemote)
	checkouts       []finding.Finding // git checkout <mutable ref>, without Job; reported only after a third-party clone
	checkoutVars    []string          // for each checkout, the variable it checks out, or ""
	gitlinkVars     []string          // variables assigned $(git rev-parse HEAD:<path>)
	checkedOutVars  []string          // variables any git checkout in the item checks out
	findings        []finding.Finding // the findings that don't depend on the job, without Job
}

// gl026Line checks one script item.
func gl026Line(l *yaml.Node, file string) (lf gl026Facts) {
	line := l.Value
	if strings.Contains(line, "rev-parse") {
		for _, m := range gl026GitlinkRe.FindAllStringSubmatch(line, -1) {
			lf.gitlinkVars = append(lf.gitlinkVars, m[1])
		}
	}
	lf.shaCheckout = gitCheckoutRe.MatchString(line) && shaRe.MatchString(line)
	if strings.Contains(line, "git") {
		for _, cmd := range shellCommands(line) {
			words := commandWords(cmd.text)
			lf.mirrorPush = lf.mirrorPush || mirrorsToRemote(words)
			lf.checksOutHead = lf.checksOutHead || gl026ChecksOutHead(words)
			if args, _ := gitArgs(words); len(args) > 0 && args[0] == "checkout" {
				if v := gl026CheckoutVar(words); v != "" {
					lf.checkedOutVars = append(lf.checkedOutVars, v)
				}
			}
			if args, _ := gitArgs(words); len(args) > 1 && args[0] == "submodule" && args[1] == "update" {
				lf.submoduleUpdate = true
			}
			if pinsCommit(words) {
				lf.shaCheckout = true
				if args, _ := gitArgs(words); args[0] == "fetch" {
					lf.shaFetch = true
				}
			}
		}
	}
	// A clone is decided per shell command: a pattern over the whole item
	// would join git on one line with clone on another, or in a comment
	// (#1662).
	if strings.Contains(line, "clone") {
		clones := gl026Clones(line, 0, 0)
		for _, c := range clones {
			if localCloneSource(c.words) {
				return lf
			}
		}
		for _, c := range clones {
			// A copy of a repository already on disk fetches nothing.
			if gl026LocalSource(gl026CloneSource(c.words), line) {
				continue
			}
			lf.thirdPartyClone = true
			ln, col := scriptLinePos(l, c.line)
			m := branchFlagRe.FindStringSubmatch(strings.Join(c.words, " "))
			switch {
			// --no-checkout checks out no files: a later checkout or
			// submodule update picks the revision, and a later
			// git checkout <branch> is still reported (#1664).
			case len(m) < 2 && gl026NoCheckout(c.words):
				if !lf.noCheckoutClone {
					lf.noCheckoutClone, lf.noCheckoutLine, lf.noCheckoutCol = true, ln, col
				}
			case len(m) < 2:
				if !lf.bareClone {
					lf.bareClone, lf.cloneLine, lf.cloneCol = true, ln, col
				}
			case !shaRe.MatchString(m[1]):
				lf.findings = append(lf.findings, finding.Finding{
					RuleID:   "GL026",
					Severity: finding.Warn,
					Message:  "git clone uses mutable ref \"" + strings.Trim(m[1], `"'`) + "\" — pin to a full commit SHA with git checkout after cloning",
					File:     file,
					Line:     ln,
					Col:      col,
				})
			}
		}
		// After a --no-checkout clone the item's own checkouts decide.
		if len(clones) > 0 && !lf.noCheckoutClone {
			return lf
		}
	}
	if gitCheckoutRe.MatchString(line) {
		for _, cmd := range shellCommands(line) {
			words := commandWords(cmd.text)
			if !checksOutMutableRef(words) {
				continue
			}
			f := finding.Finding{
				RuleID:   "GL026",
				Severity: finding.Warn,
				Message:  "git checkout uses a mutable ref — pin to a full 40-character commit SHA",
				File:     file,
				Line:     parser.ScalarContentLine(l, cmd.line),
			}
			if cmd.line == 0 {
				f.Col = l.Column
			}
			if args, _ := gitArgs(words); containsWord(args, "FETCH_HEAD") {
				lf.fetchHead = append(lf.fetchHead, f)
				continue
			}
			lf.checkouts = append(lf.checkouts, f)
			lf.checkoutVars = append(lf.checkoutVars, gl026CheckoutVar(words))
		}
	}
	return lf
}

// gl026Clone is a git clone command found in a script item.
type gl026Clone struct {
	words []string // from git on
	line  int      // item line the command starts on
}

// gl026Clones returns the git clone commands of a script item, decided per
// shell command (#1662). git may follow a wrapper (retry, a PowerShell
// if (…) { git clone … }), and a quoted argument may be a script another
// shell runs (bash -c "…", ssh host "…", vmctl exec "…"), which is searched
// too. Text a print command writes is not a clone.
func gl026Clones(script string, line, depth int) []gl026Clone {
	var out []gl026Clone
	for _, cmd := range shellCommands(script) {
		if !strings.Contains(cmd.text, "clone") {
			continue
		}
		words := commandWords(cmd.text)
		if gl026Printers[commandName(words)] {
			continue
		}
		at := line
		if depth == 0 {
			at = cmd.line
		}
		found := false
		for i, w := range words {
			if commandName([]string{w}) != "git" {
				continue
			}
			if args, _ := gitArgs(words[i:]); len(args) > 0 && args[0] == "clone" {
				out = append(out, gl026Clone{words: words[i:], line: at})
				found = true
				break
			}
		}
		if found || depth > 1 || len(words) < 2 {
			continue
		}
		for _, w := range words[1:] {
			if strings.Contains(w, "clone") && strings.ContainsAny(w, " \t") {
				out = append(out, gl026Clones(w, at, depth+1)...)
			}
		}
	}
	return out
}

// gl026CloneValueOptions are git clone options that take the next word as
// their value.
var gl026CloneValueOptions = map[string]bool{
	"-b": true, "--branch": true, "--depth": true, "-o": true, "--origin": true, "-c": true, "--config": true,
	"--reference": true, "--reference-if-able": true, "--separate-git-dir": true, "-u": true, "--upload-pack": true,
	"--filter": true, "--shallow-since": true, "--shallow-exclude": true, "-j": true, "--jobs": true,
	"--template": true, "--bundle-uri": true, "--server-option": true,
}

// gl026CloneSource returns the repository a git clone copies.
func gl026CloneSource(words []string) string {
	args, _ := gitArgs(words)
	for i := 1; i < len(args); i++ {
		switch a := args[i]; {
		case gl026CloneValueOptions[a]:
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return a
		}
	}
	return ""
}

// gl026MktempRe matches a variable assigned a temporary directory.
var gl026MktempRe = mustCompilePrefiltered(`([A-Za-z_][A-Za-z0-9_]*)=["']?\$\(\s*mktemp\b`)

// gl026LocalSource reports a clone source that is a path on the runner:
// absolute, relative, under ~, a file:// URL, or under a directory the
// item made with mktemp. Its content came from an earlier fetch, which is
// checked on its own.
func gl026LocalSource(src, item string) bool {
	if src == "" {
		return false
	}
	for _, p := range []string{"/", "./", "../", "~/", "file://"} {
		if strings.HasPrefix(src, p) {
			return true
		}
	}
	m := gl021VarRefRe.FindStringSubmatchIndex(src)
	if m == nil || m[0] != 0 || !strings.HasPrefix(src[m[1]:], "/") {
		return false
	}
	name := src[m[2]:m[3]]
	for _, a := range gl026MktempRe.FindAllStringSubmatch(item, -1) {
		if a[1] == name {
			return true
		}
	}
	return false
}

// gl026NoCheckout reports a git clone with --no-checkout or -n.
func gl026NoCheckout(words []string) bool {
	args, _ := gitArgs(words)
	for _, a := range args[1:] {
		if a == "--no-checkout" || a == "-n" {
			return true
		}
	}
	return false
}

// gl026GitlinkRe matches a variable assigned the commit the project's own
// HEAD records for a submodule path: V=$(git rev-parse HEAD:<path>), also
// with $CI_COMMIT_SHA for HEAD. git -C <dir> is another repository's HEAD
// and doesn't match.
var gl026GitlinkRe = mustCompilePrefiltered(`(?:^|[\s;&|(])([A-Za-z_][A-Za-z0-9_]*)=["']?\$\(\s*git\s+rev-parse\s+(?:--verify\s+)?(?:HEAD|\$\{?CI_COMMIT_SHA\}?):[^\s)"']+\s*\)`)

// gl026CheckoutVar returns the variable a git checkout checks out, as in
// git checkout "$V", or "".
func gl026CheckoutVar(words []string) string {
	args, _ := gitArgs(words)
	var ref string
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if ref != "" {
			return ""
		}
		ref = a
	}
	if m := gl021VarRefRe.FindStringSubmatch(ref); m != nil && m[0] == ref {
		return m[1]
	}
	return ""
}

// gl026ChecksOutHead reports a git command that fills the working tree from
// the HEAD a --no-checkout clone left: git checkout with no ref and no path,
// or git sparse-checkout set, add, reapply or init.
func gl026ChecksOutHead(words []string) bool {
	args, _ := gitArgs(words)
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "sparse-checkout":
		return len(args) > 1 && (args[1] == "set" || args[1] == "add" || args[1] == "reapply" || args[1] == "init")
	case "checkout":
		for _, a := range args[1:] {
			if !strings.HasPrefix(a, "-") {
				return false
			}
		}
		return true
	}
	return false
}

var gl026Printers = map[string]bool{"echo": true, "printf": true, "print": true, "Write-Host": true, "Write-Output": true}

// mirrorsToRemote reports a git push that copies a repository wholesale to
// another remote: git push --mirror, or git push --force/--all/--tags to a
// remote other than origin (a URL, a variable or another remote name). A job
// that does this is a mirror or migration job, not a build checkout (#1441).
// A forced push back to origin, or a plain push, is not.
func mirrorsToRemote(words []string) bool {
	args, _ := gitArgs(words)
	if len(args) == 0 || args[0] != "push" {
		return false
	}
	wholesale, target := false, ""
	for i := 1; i < len(args); i++ {
		a := strings.Trim(args[i], `"'`)
		switch {
		case a == "--mirror":
			return true
		case a == "--force" || a == "-f" || a == "--all" || a == "--tags" ||
			strings.HasPrefix(a, "--force-with-lease"):
			wholesale = true
		case a == "-o" || a == "--push-option" || a == "--receive-pack" || a == "--exec":
			i++ // the option's value, not the remote
		case strings.HasPrefix(a, "-"):
		case target == "":
			target = a
		}
	}
	return wholesale && target != "" && target != "origin"
}
