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

type gl022 struct{}

var GL022 = &gl022{}

func (r *gl022) ID() string { return "GL022" }

// pmInstallCheck describes how to detect an unpinned package manager install.
type pmInstallCheck struct {
	manager string
	trigger prefiltered // matches the install command
	pinned  prefiltered // if present, version is pinned → no finding
	skip    prefiltered // if present, skip the line entirely (e.g. -r file)
	// mask matches the check against a quote-masked copy of the line, so that
	// package names mentioned in prose (`echo "run npm install locally"`) are
	// not read as install commands.
	mask bool
	// run marks a launcher that fetches a package and executes it in one step,
	// so the finding says it runs rather than installs.
	run bool
}

// adhocFirstArg matches the first non-flag argument of an install command,
// i.e. an explicitly named package. The argument must be unquoted: after
// masking, a quoted argument carries no version information, so flagging it
// would report `yarn add "pkg@1.2.3"` as unpinned.
const adhocFirstArg = `\s+(?:-{1,2}[\w=@./:-]+\s+)*[^-\s"']`

// toolPinned matches a pinned Python tool: pkg==1.2.3, pkg~=1.2, or a version
// or commit as the ref of a pkg@ or git+https:// source.
const toolPinned = `[=~]=\d|@v?\d|@[0-9a-f]{7,}`

// toolLocal matches a Python tool installed from disk: ., ./dist/x.whl or
// /opt/tool, also after --from or --spec.
const toolLocal = `[\s=]["']?(?:\.{1,2}(?:[/\[\s"']|$)|/)`

// pmUpdateCheck describes explicit update-to-latest commands that are always wrong in CI.
type pmUpdateCheck struct {
	manager string
	re      prefiltered
}

var (
	pmInstallChecks = []pmInstallCheck{
		{
			manager: "pip",
			trigger: mustCompilePrefiltered(`\bpip[23]?\s+install\b`),
			pinned:  mustCompilePrefiltered(`==|~=|!=|>=|<=`),
			skip:    mustCompilePrefiltered(`\s-r\s|\s-r$|-e\s|--editable\s|\.\s*(?:$|&&|\|)|\s["']?\.{1,2}(?:/|\[|["']|\s|$)|--upgrade\b|-U\b`),
		},
		{
			manager: "npm (global)",
			trigger: mustCompilePrefiltered(`\bnpm\s+(?:install|i|add)\b.*(?:-g\b|--global\b)`),
			pinned:  mustCompilePrefiltered(`@\d`),
		},
		{
			// A named package installed on top of the manifest — the dependency
			// is in no package.json and no lockfile, so the registry decides the
			// version on every run. Bare `npm install` is GL023's territory.
			manager: "npm (ad-hoc)",
			trigger: mustCompilePrefiltered(`\bnpm\s+(?:install|i|add)` + adhocFirstArg),
			pinned:  mustCompilePrefiltered(`@\d`),
			skip:    mustCompilePrefiltered(`-g\b|--global\b|\s\.{1,2}/|\sfile:|\s\.\s*(?:$|&&|\|)`),
			mask:    true,
		},
		{
			manager: "yarn (ad-hoc)",
			trigger: mustCompilePrefiltered(`\byarn\s+(?:global\s+)?add` + adhocFirstArg),
			pinned:  mustCompilePrefiltered(`@\d`),
			skip:    mustCompilePrefiltered(`\s\.{1,2}/|\sfile:|\slink:`),
			mask:    true,
		},
		{
			manager: "pnpm (ad-hoc)",
			trigger: mustCompilePrefiltered(`\bpnpm\s+add` + adhocFirstArg),
			pinned:  mustCompilePrefiltered(`@\d`),
			skip:    mustCompilePrefiltered(`\s\.{1,2}/|\sfile:|\slink:|\sworkspace:`),
			mask:    true,
		},
		{
			// npx resolves node_modules/.bin first, so a bare `npx eslint` almost
			// always runs a project devDependency. Only the forms that say the
			// package comes from the registry are flagged: an explicit -y/--yes
			// (or npm_config_yes=true), or a dist-tag on the package name.
			manager: "npx",
			trigger: mustCompilePrefiltered(`\bnpm_config_yes=true\s+npx\b|\b(?:npx|npm\s+(?:exec|x))\s+(?:-{1,2}[\w=@./:-]+\s+)*?(?:-y|--yes)\b|\bnpx\s+(?:-{1,2}[\w=@./:-]+\s+)*(?:@[\w.-]+/)?[\w.-]+@[A-Za-z]`),
			pinned:  mustCompilePrefiltered(`@\d`),
			mask:    true,
			run:     true,
		},
		{
			manager: "pnpm/yarn dlx",
			trigger: mustCompilePrefiltered(`\b(?:pnpm|yarn)\s+dlx` + adhocFirstArg),
			pinned:  mustCompilePrefiltered(`@\d`),
			skip:    mustCompilePrefiltered(`\s\.{1,2}/|\sfile:|\slink:`),
			mask:    true,
			run:     true,
		},
		{
			// Like npx, bunx first resolves a locally installed binary. Only an
			// explicit floating dist-tag proves that CI fetches a registry package.
			manager: "bunx / bun x",
			trigger: mustCompilePrefiltered(`\b(?:bunx|bun\s+x)\s+(?:-{1,2}[\w=@./:-]+\s+)*(?:@[\w.-]+/)?[\w.-]+@[A-Za-z]`),
			pinned:  mustCompilePrefiltered(`@\d`),
			mask:    true,
			run:     true,
		},
		{
			manager: "uvx / pipx run",
			trigger: mustCompilePrefiltered(`\b(?:uvx|uv\s+tool\s+run|pipx\s+run)` + adhocFirstArg),
			pinned:  mustCompilePrefiltered(`@\d|==\d`),
			// A local project as the package source: `uvx --from . tool`.
			skip: mustCompilePrefiltered(`(?:uvx|run|--from|--spec)(?:\s+|=)\.{1,2}(?:/|\s|$)`),
			mask: true,
			run:  true,
		},
		{
			manager: "pipx",
			trigger: mustCompilePrefiltered(`\bpipx\s+install` + adhocFirstArg),
			pinned:  mustCompilePrefiltered(toolPinned),
			skip:    mustCompilePrefiltered(toolLocal),
			mask:    true,
		},
		{
			manager: "uv tool",
			trigger: mustCompilePrefiltered(`\buv\s+tool\s+install` + adhocFirstArg),
			// A constraints file sets the versions.
			pinned: mustCompilePrefiltered(toolPinned + `|\s(?:-c|--constraints?)[\s=]`),
			skip:   mustCompilePrefiltered(toolLocal),
			mask:   true,
		},
		{
			// -v is --verbosity here, not a version.
			manager: "dotnet tool",
			trigger: mustCompilePrefiltered(`\bdotnet\s+tool\s+(?:install|update)\b`),
			pinned:  mustCompilePrefiltered(`--version[\s=]+["']?\d`),
			mask:    true,
		},
		{
			// Any variable: -c conda-forge $PKGS hides the package from pmVarPkg.
			manager: "conda",
			trigger: mustCompilePrefiltered(`\bconda\s+install\b`),
			pinned:  mustCompilePrefiltered(`\S[=<>]=?\d`),
			skip:    mustCompilePrefiltered(`\s(?:--file|-f|--revision|--clone)[\s=]|\s["']?\$\{?[A-Za-z_]`),
			mask:    true,
		},
		{
			// --version is a Git ref and can be a branch, so only a version counts.
			manager: "helm plugin",
			trigger: mustCompilePrefiltered(`\bhelm\s+plugin\s+install\b`),
			pinned:  mustCompilePrefiltered(`--version[\s=]+["']?v?(?:\d|\$)`),
			skip:    mustCompilePrefiltered(`\binstall\s+["']?/`),
			mask:    true,
		},
		{
			manager: "bundler (ad-hoc)",
			trigger: mustCompilePrefiltered(`\bbundle\s+add` + adhocFirstArg),
			// Accepts a quoted constraint too: --version '~> 7.1'.
			pinned: mustCompilePrefiltered(`(?:-v|--version)\s+["']?[~^><=\s]*\d`),
			mask:   true,
		},
		{
			manager: "apt-get",
			trigger: mustCompilePrefiltered(`\bapt(?:-get)?\s+install\b`),
			pinned:  mustCompilePrefiltered(`\b\S+=\d`),
		},
		{
			manager: "apk",
			trigger: mustCompilePrefiltered(`\bapk\s+add\b`),
			pinned:  mustCompilePrefiltered(`\b\S+=\d`),
		},
		{
			manager: "gem",
			trigger: mustCompilePrefiltered(`\bgem\s+install\b`),
			pinned:  mustCompilePrefiltered(`(?:-v|--version)\s+\d`),
		},
		{
			manager: "cargo",
			trigger: mustCompilePrefiltered(`\bcargo\s+install\b`),
			pinned:  mustCompilePrefiltered(`(?:--version|--vers)\s+\d`),
		},
		{
			manager: "composer require",
			trigger: mustCompilePrefiltered(`\bcomposer\s+(?:global\s+)?require\b`),
			pinned:  mustCompilePrefiltered(`:\S`),
		},
		{
			manager: "yum",
			trigger: mustCompilePrefiltered(`\byum\s+install\b`),
			pinned:  mustCompilePrefiltered(`\b\S+-\d`),
		},
		{
			manager: "dnf",
			trigger: mustCompilePrefiltered(`\bdnf\s+install\b`),
			pinned:  mustCompilePrefiltered(`\b\S+-\d`),
		},
		{
			manager: "zypper",
			trigger: mustCompilePrefiltered(`\bzypper\s+(?:install|in)\b`),
			pinned:  mustCompilePrefiltered(`\b\S+=\d`),
		},
		{
			manager: "go",
			trigger: mustCompilePrefiltered(`\bgo\s+install\b`),
			pinned:  mustCompilePrefiltered(`@v?\d`),
			// Local builds (no module, or a relative/absolute path target) need no version.
			skip: mustCompilePrefiltered(`\bgo\s+install\s*$|\bgo\s+install\s+(?:-\S+\s+)*[./]`),
		},
	}

	// pmVarPkg matches an install whose first non-flag argument is a CI variable
	// (e.g. `apt-get install -y $PKG`). The version can't be checked statically, so
	// the line is skipped to avoid false positives.
	pmVarPkg = mustCompilePrefiltered(`\b(?:install|add|require|in|npx|npm\s+(?:exec|x)|dlx|uvx|uv\s+tool\s+run|pipx\s+run)\s+(?:-\S+\s+)*["']?\$\{?[A-Za-z_]`)

	// varPinnedRe matches a version given through a variable: pkg@$V,
	// pkg==$V, pkg=$V, -v $V, --version=${V}. The value is unknown statically,
	// like a package named by a variable (pmVarPkg), so it isn't flagged.
	varPinnedRe = mustCompilePrefiltered(`(?:@|==|[^\s=-]=|(?:-v|--version|--vers)[\s=]+)["']?\$\{?[A-Za-z_]`)

	// localPackageRe matches a package file or directory on disk, such as
	// ./dist/tool.deb or /tmp/pkg.whl (a relative path or a package file): a local build, not a registry package.
	localPackageRe = mustCompilePrefiltered(`(?:^|\s)["']?\.{1,2}/\S*|\S+\.(?:deb|rpm|whl|apk)\b`)

	pmUpdateChecks = []pmUpdateCheck{
		{"npm", mustCompilePrefiltered(`\bnpm\s+update\b`)},
		{"yarn", mustCompilePrefiltered(`\byarn\s+upgrade\b`)},
		{"pnpm", mustCompilePrefiltered(`\bpnpm\s+update\b`)},
		{"composer", mustCompilePrefiltered(`\bcomposer\s+update\b`)},
		{"bundler", mustCompilePrefiltered(`\bbundle\s+update\b`)},
		{"gem", mustCompilePrefiltered(`\bgem\s+update\b`)},
		{"cargo", mustCompilePrefiltered(`\bcargo\s+update\b`)},
		{"pip (--upgrade)", mustCompilePrefiltered(`\bpip[23]?\s+install\b.*(?:--upgrade\b|-U\b)`)},
		{"go get -u", mustCompilePrefiltered(`\bgo\s+get\s+(?:-\S+\s+)*?-u(?:=\w+)?(?:\s|$)`)},
		{"poetry", mustCompilePrefiltered(`\bpoetry\s+update\b`)},
		{"uv", mustCompilePrefiltered(`\buv\s+(?:lock|sync)\b.*\s(?:--upgrade|-U)(?:\s|$)`)},
	}
)

// npmAuditFixForce matches `npm audit fix` with --force anywhere among its
// flags. --force lets npm apply semver-major upgrades to direct dependencies
// and rewrite the lockfile. Bare `npm audit fix` stays within the manifest's
// semver ranges and is not flagged (#1358).
var npmAuditFixForce = mustCompilePrefiltered(`\bnpm\s+audit\s+fix\b(?:\s+-{1,2}[\w=@./:-]+)*?\s+--force(?:$|[\s;&|)])`)

func (r *gl022) Check(doc *yaml.Node, file string) []finding.Finding {
	var findings []finding.Finding
	in := NewInheritance(doc)

	// A script line shared by several jobs through an anchor is checked
	// once; the other jobs' findings would be merged by finding.Dedupe.
	seen := map[*yaml.Node]bool{}
	parser.EachJob(doc, func(name *yaml.Node, job *yaml.Node) {
		lines := CollectJobScriptLines(in.WithDefaultScripts(job, job))
		for _, l := range lines {
			if seen[l] {
				continue
			}
			seen[l] = true
			if f := checkPMLine(l.Value, file, l.Line, l.Column); f != nil {
				f.Job = name.Value
				findings = append(findings, *f)
			}
		}
	})

	return findings
}

func checkPMLine(line, file string, lineNum, col int) *finding.Finding {
	// Explicit update commands — always wrong in CI.
	for _, uc := range pmUpdateChecks {
		if uc.re.MatchString(line) {
			if uc.manager == "pip (--upgrade)" && !pipUpgradeHasPackage(line) {
				continue
			}
			f := finding.Finding{
				RuleID:   "GL022",
				Severity: finding.Warn,
				Message:  fmt.Sprintf("%s update command used in CI — always pulls latest, making the pipeline non-reproducible", uc.manager),
				File:     file,
				Line:     lineNum,
				Col:      col,
			}
			return &f
		}
	}

	// Checked on the quote-masked line, so prose such as
	// `echo "run npm audit fix --force"` is not read as a command.
	if npmAuditFixForce.MatchString(maskShellQuotes(line)) {
		return &finding.Finding{
			RuleID:   "GL022",
			Severity: finding.Warn,
			Message:  "npm audit fix --force used in CI — applies semver-major dependency upgrades without review and rewrites the lockfile",
			File:     file,
			Line:     lineNum,
			Col:      col,
		}
	}

	// Install without version pin.
	for _, ic := range pmInstallChecks {
		// Only the trigger runs against the masked copy: masking exists to stop
		// prose inside a quoted string from reading as a command. The pin check
		// stays on the raw line so that a quoted version constraint
		// (`bundle add rails --version '~> 7.1'`) still counts as pinned.
		probe := line
		if ic.mask {
			probe = maskShellQuotes(line)
		}
		if !ic.trigger.MatchString(probe) {
			continue
		}
		if ic.skip.isSet() && ic.skip.MatchString(line) {
			continue
		}
		if pmVarPkg.MatchString(line) {
			continue
		}
		if ic.pinned.isSet() && ic.pinned.MatchString(line) {
			continue
		}
		// Only the rest of the install command can pin or name a package: not
		// a VAR=$X prefix in front of it, and not other commands in a block.
		args := line[ic.trigger.FindStringIndex(probe)[1]:]
		if end := strings.IndexAny(args, "\n;|&"); end >= 0 {
			args = args[:end]
		}
		if varPinnedRe.MatchString(args) || localPackageRe.MatchString(args) {
			continue
		}
		manager := ic.manager
		if manager == "apt-get" && strings.HasPrefix(ic.trigger.FindString(probe), "apt ") {
			manager = "apt" // name the command as written (#1005)
		}
		msg := fmt.Sprintf("%s install without version pin — use an exact version to make the pipeline reproducible", manager)
		if ic.run {
			msg = fmt.Sprintf("%s fetches and runs a package without version pin — use an exact version to make the pipeline reproducible", manager)
		}
		f := finding.Finding{
			RuleID:   "GL022",
			Severity: finding.Warn,
			Message:  msg,
			File:     file,
			Line:     lineNum,
			Col:      col,
		}
		return &f
	}

	return nil
}

// isPipModule reports the module name of a `python -m pip` invocation.
func isPipModule(name string) bool {
	return name == "pip" || name == "pip3" || name == "pip2"
}

// pipRemoteSource reports a VCS or HTTP source, which can change
// independently of the pipeline.
func pipRemoteSource(arg string) bool {
	return strings.HasPrefix(arg, "git+") || strings.HasPrefix(arg, "https://") || strings.HasPrefix(arg, "http://")
}

// pipUpgradeHasPackage distinguishes an ad-hoc registry package from an
// upgrade of only a requirements file or local project. File/option arguments
// are not package names, even when -U precedes them.
func pipUpgradeHasPackage(line string) bool {
	for _, cmd := range shellCommands(line) {
		words := commandWords(cmd.text)
		// The update regex also recognises these pip launchers. Normalize
		// them before checking the install subcommand and its arguments.
		if len(words) >= 3 {
			switch {
			// Only a Python interpreter runs `-m pip`, so any launcher before
			// it is pip, including a shell variable or a path (#1319 follow-up:
			// $PYTHON -m pip, python3.$V -m pip, C:\\Py\\python.exe -m pip).
			case words[1] == "-m" && isPipModule(words[2]):
				words = words[2:]
			case commandName(words) == "uv" && words[1] == "pip":
				words = words[1:]
			}
		}
		if len(words) < 3 || (commandName(words) != "pip" && commandName(words) != "pip3" && commandName(words) != "pip2") || words[1] != "install" {
			continue
		}
		upgrade := false
		packageNamed := false
		for i := 2; i < len(words); i++ {
			arg := words[i]
			if arg == "-U" || arg == "--upgrade" {
				upgrade = true
				continue
			}
			// Editable installs may name an unpinned remote VCS/HTTP source.
			// Local editable paths are still safe from this upgrade check.
			switch arg {
			case "-e", "--editable":
				if i+1 < len(words) && pipRemoteSource(words[i+1]) {
					packageNamed = true
				}
				i++
				continue
			// Other options consume a file, path, URL or option value,
			// not an independently upgraded package.
			case "-r", "--requirement", "-c", "--constraint", "-t",
				"-i", "--index-url", "--extra-index-url", "-f", "--find-links",
				"--trusted-host", "--proxy", "--timeout", "--retries",
				"--cert", "--client-cert", "--src", "--target", "--prefix",
				"--root", "--platform", "--python-version", "--implementation", "--abi",
				"--only-binary", "--no-binary", "--progress-bar", "--config-settings", "--upgrade-strategy":
				i++
				continue
			}
			if strings.HasPrefix(arg, "--editable=") {
				if pipRemoteSource(strings.TrimPrefix(arg, "--editable=")) {
					packageNamed = true
				}
				continue
			}
			if strings.HasPrefix(arg, "-") {
				continue
			}
			// A VCS or HTTP source can change independently of the pipeline.
			// Unlike a local wheel or directory, it remains an unpinned upgrade.
			if pipRemoteSource(arg) {
				packageNamed = true
				continue
			}
			if arg == "." || arg == ".." || strings.HasPrefix(arg, ".[") || strings.HasPrefix(arg, "..[") ||
				strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") ||
				strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "file:") ||
				strings.HasSuffix(arg, ".whl") || strings.HasSuffix(arg, ".tar.gz") || strings.HasSuffix(arg, ".zip") {
				continue
			}
			packageNamed = true
		}
		if upgrade && packageNamed {
			return true
		}
	}
	return false
}
