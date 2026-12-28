// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
)

func findings021(t *testing.T, yaml string) []finding.Finding {
	t.Helper()
	doc, err := parser.Parse([]byte(yaml), "test.yml")
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	return GL021.Check(doc.Root, "test.yml")
}

func TestGL021_EchoToken(t *testing.T) {
	f := findings021(t, `
debug:
  script:
    - echo $MY_API_TOKEN
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(f))
	}
	if f[0].Severity != finding.Warn {
		t.Errorf("expected Warn severity, got %s", f[0].Severity)
	}
}

func TestGL021_CredentialFilesInLog(t *testing.T) {
	for _, tc := range []struct {
		line string
		want int
	}{
		{`cat .npmrc`, 1}, {`head -n 5 .pypirc`, 1},
		{`tail ~/.netrc`, 1}, {`less /kaniko/.docker/config.json`, 1},
		{`more .dockercfg`, 1}, {`cat .yarnrc.yml`, 1}, {`cat _netrc`, 1},
		{`cat ./app/config.json`, 0}, {`echo cat .npmrc`, 0},
		{`cat .npmrc > copy.txt`, 0}, {`cat .npmrc | tee output.txt`, 1},
		{`cat .npmrc 2>/dev/null`, 1}, {`# cat .npmrc`, 0},
		{`cat '.npmrc'`, 1}, {`cat .npmrc > 'copy file'`, 0},
		{`cat .npmrc 1>&2`, 1}, {`sudo cat /tmp/.netrc`, 1},
		{`{ cat .npmrc; } > copy.txt`, 0},
		{`cat .npmrc | sed 's/a/b/'`, 0},
		{`cat /kaniko/.docker/config.json | sed 's/"password":".*"/"password":"***"/'`, 0},
		{`cat .npmrc | grep -q registry`, 0},
		{`cat .npmrc | sed 's/a/b/' > out`, 0},
		{`cat .npmrc | tee output.txt > /dev/null`, 0},
		{`cat .npmrc | tee output.txt | cat`, 1},
		{`AUTH=$(cat ~/.docker/config.json | base64 -w0)`, 0},
		{`export AUTH=$(cat ~/.docker/config.json | base64)`, 0},
		{`X=$(cat .npmrc)`, 0}, {`X=$(cat .npmrc | tee output.txt)`, 0},
		{`X=$(cat .npmrc )`, 0}, {`X=$(echo test; cat .npmrc | tee out)`, 0},
		{`X=$(cat .npmrc); cat .npmrc`, 1},
		{`echo '$('; cat .npmrc`, 1}, {`echo "$(true)"; cat .npmrc`, 1},
		{`echo \$(; cat .npmrc`, 1}, {`X=$(echo (a); cat .npmrc )`, 0},
		{`cat .npmrc $(echo other)`, 1},
		{`cat .npmrc &> out.log`, 0},
		{`if [ -f .npmrc ]; then cat .npmrc; fi`, 1},
		{`cat other.txt`, 0},
	} {
		t.Run(tc.line, func(t *testing.T) {
			f := findings021(t, "job:\n  script:\n    - "+strconv.Quote(tc.line)+"\n")
			if len(f) != tc.want {
				t.Fatalf("got %d findings, want %d: %v", len(f), tc.want, f)
			}
		})
	}
}

func TestGL021InSubstitution(t *testing.T) {
	for prefix, want := range map[string]bool{
		``:                 false,
		`X=$(`:             true,
		`X="$(`:            true,
		`X=$(a) `:          false,
		`X="$(a)" `:        false,
		`X="$(a) `:         false,
		`X=$(a "b" `:       true,
		`X=$(a (b `:        true,
		`X=$(a (b) `:       true,
		`X=$(a (b)) `:      false,
		`X=\$(`:            false,
		`echo '$(' `:       false,
		`echo '$(`:         false,
		`echo "'$(" `:      true,
		`echo "\"$(a) `:    false,
		`echo '"' $(`:      true,
		`echo "(" `:        false,
		`echo ")" $(a ")"`: true,
	} {
		if got := gl021InSubstitution(prefix); got != want {
			t.Errorf("gl021InSubstitution(%s) = %v, want %v", prefix, got, want)
		}
	}
}

func TestGL021_EchoPassword(t *testing.T) {
	f := findings021(t, `
debug:
  script:
    - echo $DEPLOY_PASSWORD
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for PASSWORD variable, got %d", len(f))
	}
}

func TestGL021_EchoCIJobToken(t *testing.T) {
	f := findings021(t, `
debug:
  script:
    - echo $CI_JOB_TOKEN
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for CI_JOB_TOKEN, got %d", len(f))
	}
}

func TestGL021_PrintfSecret(t *testing.T) {
	f := findings021(t, `
debug:
  script:
    - printf "%s\n" "$API_SECRET"
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for printf with secret, got %d", len(f))
	}
}

func TestGL021_EchoKey(t *testing.T) {
	f := findings021(t, `
debug:
  script:
    - echo $AWS_SECRET_ACCESS_KEY
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for _KEY variable, got %d", len(f))
	}
}

func TestGL021_SafePresenceCheck_NoFinding(t *testing.T) {
	f := findings021(t, `
debug:
  script:
    - '[ -n "$MY_API_TOKEN" ] && echo "token set"'
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for presence check, got %d", len(f))
	}
}

func TestGL021_MultilineGroupRedirect(t *testing.T) {
	// A { … } group redirected to a file across several physical lines of a
	// block scalar writes to the file, not the log (#1370).
	redirected := findings021(t, "w:\n  script:\n    - |\n      {\n        echo \"//r/:_authToken=${CI_JOB_TOKEN}\"\n      } > .npmrc\n")
	if len(redirected) != 0 {
		t.Errorf("multi-line group redirected to a file: got %d findings, want 0: %+v", len(redirected), redirected)
	}
	appended := findings021(t, "w:\n  script:\n    - |\n      {\n        echo \"_authToken=${CI_JOB_TOKEN}\"\n      } >> .npmrc\n")
	if len(appended) != 0 {
		t.Errorf("multi-line group appended to a file: got %d findings, want 0", len(appended))
	}
	// A plain multi-line block scalar with no enclosing group still leaks.
	plain := findings021(t, "w:\n  script:\n    - |\n      echo \"$CI_JOB_TOKEN\"\n      make build\n")
	if len(plain) != 1 {
		t.Errorf("multi-line plain echo: got %d findings, want 1", len(plain))
	}
	// Piped to tee duplicates to stdout, so it reaches the log and is reported.
	tee := findings021(t, "w:\n  script:\n    - echo \"${CI_JOB_TOKEN}\" | tee -a .npmrc\n")
	if len(tee) != 1 {
		t.Errorf("tee -a .npmrc: got %d findings, want 1", len(tee))
	}
}

func TestGL021_PresenceAndDefaultExpansionRegressions(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		want         bool
	}{
		{"presence then print", `test -n "$CI_JOB_TOKEN" && echo "$CI_JOB_TOKEN"`, true},
		{"presence of another variable then print", `[ -n "$API_KEY" ] && echo "$DEPLOY_TOKEN"`, true},
		{"default expansion prints a set secret", `echo "${CI_JOB_TOKEN:-missing}"`, true},
		{"safe confirmation and another printed secret", `echo "${CI_JOB_TOKEN:+ (set)}" "$DEPLOY_TOKEN"`, true},
		{"quoted pipe before another printed secret", `echo "ready | set" "$DEPLOY_TOKEN"`, true},
		{"quoted semicolon before another printed secret", `echo "ready; set" "$DEPLOY_TOKEN"`, true},
		{"presence then safe confirmation", `test -n "$CI_JOB_TOKEN" && echo "token is set"`, false},
		{"safe conditional expansion", `echo "${CI_JOB_TOKEN:+ (set)}"`, false},
		{"literal reference", `echo '$CI_JOB_TOKEN'`, false},
		{"redirected value", `test -n "$CI_JOB_TOKEN" && echo "$CI_JOB_TOKEN" > token.txt`, false},
		{"non-printing argument", `test -n "$CI_JOB_TOKEN" && curl -H "JOB-TOKEN: $CI_JOB_TOKEN" https://example.org`, false},
		{"bash child-shell print", `bash -c "true; echo $DEPLOY_TOKEN"`, true},
		{"bash single-command child-shell", `bash -c "echo $DEPLOY_TOKEN"`, true},
		{"bash single-quoted child-shell", `sh -c 'echo $DEPLOY_TOKEN'`, true},
		{"eval single-command child-shell", `eval "echo $DEPLOY_TOKEN"`, true},
		{"ssh remote child-shell print", `ssh host "cd /app && echo $DEPLOY_TOKEN"`, true},
		{"sh child-shell printf", `sh -c "echo hi; printf '%s' $DEPLOY_TOKEN"`, true},
		{"bash combined flags child-shell print", `bash -eo pipefail -c "true; echo $DEPLOY_TOKEN"`, true},
		{"bash separate flags child-shell print", `bash -o pipefail -c "true; echo $DEPLOY_TOKEN"`, true},
		{"bash login child-shell print", `bash --login -c "true; echo $DEPLOY_TOKEN"`, true},
		{"eval child-shell print", `eval "true; echo $DEPLOY_TOKEN"`, true},
		{"su child-shell print", `su app -c "cd /app; echo $DEPLOY_TOKEN"`, true},
		{"child-shell redirect", `bash -c "true; echo $DEPLOY_TOKEN" > secret.txt`, false},
		{"child-shell non-logging pipe", `ssh host "echo $DEPLOY_TOKEN" | docker login --password-stdin`, false},
		{"ssh single-quoted literal", `ssh host 'echo $DEPLOY_TOKEN'`, false},
		{"child-shell with flags redirected", `bash -eo pipefail -c "true; echo $DEPLOY_TOKEN" > secret.txt`, false},
		// #1653: a subshell piped into a consumer inside the child script.
		{"child-shell subshell piped", `bash -c "(echo $ACCOUNT_PASS) | tool import"`, false},
		{"child-shell plain pipe", `bash -c "echo $ACCOUNT_PASS | tool import"`, false},
		{"child-shell subshell printed twice into a consumer", `docker exec -e PASS=$PASS --tty node /bin/bash -c "echo $KEY > /pk && (echo $ACCOUNT_PASS; echo $ACCOUNT_PASS) | clef importraw /pk && rm -f /pk"`, false},
		{"child-shell subshell prints", `bash -c "(echo $ACCOUNT_PASS)"`, true},
		{"child-shell subshell into tee", `bash -c "(echo $ACCOUNT_PASS) | tee out.txt"`, true},
		{"child-shell subshell into encoder", `bash -c "(echo $ACCOUNT_PASS) | base64"`, true},
		{"print after a child shell", `bash -c "(echo $ACCOUNT_PASS) | tool import"; echo "$DEPLOY_TOKEN"`, true},
		{"eval subshell piped", `eval "(echo $ACCOUNT_PASS) | tool import"`, false},
		{"subshell piped into a consumer", `(echo $ACCOUNT_PASS) | tool import`, false},
		{"group piped into a consumer", `{ echo "$ACCOUNT_PASS"; } | ssh-add -`, false},
		{"subshell piped into an encoder", `(echo $ACCOUNT_PASS) | base64`, true},
		{"group piped into tee", `{ echo "$ACCOUNT_PASS"; } | tee out.txt`, true},
		{"group into tee redirected", `{ echo "$ACCOUNT_PASS"; } | tee out.txt > /dev/null`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := findings021(t, "job:\n  script:\n    - "+strconv.Quote(tc.script)+"\n")
			if (len(f) == 1) != tc.want || len(f) > 1 {
				t.Fatalf("got %d findings, want %v: %+v", len(f), tc.want, f)
			}
			if tc.want && (f[0].RuleID != "GL021" || f[0].Severity != finding.Warn || f[0].Line != 3) {
				t.Errorf("expected GL021 warn at line 3, got %+v", f[0])
			}
		})
	}
}

func TestGL021_NoSecretVar_NoFinding(t *testing.T) {
	f := findings021(t, `
debug:
  script:
    - echo "Branch is $CI_COMMIT_REF_NAME"
    - echo "Job ID: $CI_JOB_ID"
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for non-secret variables, got %d", len(f))
	}
}

func TestGL021_NoPrintCommand_NoFinding(t *testing.T) {
	f := findings021(t, `
deploy:
  script:
    - curl -H "Authorization: Bearer $API_TOKEN" https://api.example.com/deploy
`)
	if len(f) != 0 {
		t.Errorf("expected no finding when no print command present, got %d", len(f))
	}
}

func TestGL021_BraceExpansion(t *testing.T) {
	f := findings021(t, `
debug:
  script:
    - echo ${DEPLOY_PASSWORD}
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for brace expansion, got %d", len(f))
	}
}

func TestGL021_BeforeScript(t *testing.T) {
	f := findings021(t, `
debug:
  before_script:
    - echo $CI_REGISTRY_PASSWORD
  script:
    - docker login
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding in before_script, got %d", len(f))
	}
}

func TestGL021_MultipleFindings(t *testing.T) {
	f := findings021(t, `
debug:
  script:
    - echo $API_TOKEN
    - echo $DEPLOY_PASSWORD
    - echo "non-secret info"
`)
	if len(f) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(f))
	}
}

func TestGL021_PasswordStdin_NoFinding(t *testing.T) {
	// `echo "$SECRET" | docker login --password-stdin` pipes the value to the
	// command's stdin, not the job log — the idiom GL029 recommends.
	f := findings021(t, `
build:
  before_script:
    - echo "${CI_REGISTRY_PASSWORD}" | docker login --username "${CI_REGISTRY_USER}" --password-stdin "${CI_REGISTRY}"
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for --password-stdin idiom, got %d", len(f))
	}
}

func TestGL021_BlockScalarCrossLine_NoFinding(t *testing.T) {
	// echo (non-secret) and the secret var are on different lines of one block
	// scalar — the secret is passed as a curl header, never printed.
	f := findings021(t, `
deps:
  script:
    - |
      if curl -H "JOB-TOKEN: $CI_JOB_TOKEN" -sLO "$PACKAGE_URL"; then
        echo "Found dependencies in package registry."
      fi
`)
	if len(f) != 0 {
		t.Errorf("expected no finding when echo and secret are on different lines, got %d", len(f))
	}
}

func TestGL021_BlockScalarSameLine_Finding(t *testing.T) {
	// A real leak inside a block scalar (echo + secret on the same line) must
	// still be caught.
	f := findings021(t, `
deps:
  script:
    - |
      echo "starting"
      echo "$DEPLOY_TOKEN"
      echo "done"
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for echo of secret inside block scalar, got %d", len(f))
	}
}

func TestGL021_RedirectToFile_NoFinding(t *testing.T) {
	f := findings021(t, `
deploy:
  script:
    - echo "$AWS_ACCESS_KEY_ID" >> ~/.s3cfg
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for redirect to file, got %d", len(f))
	}
}

func TestGL021_PipeToConsumer_NoFinding(t *testing.T) {
	f := findings021(t, `
deploy:
  script:
    - echo "$CARGO_TOKEN" | cargo login
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for echo piped into a command, got %d", len(f))
	}
}

func TestGL021_SshAddStdin_NoFinding(t *testing.T) {
	// The very idiom GL032's message recommends; the key never hits the log.
	f := findings021(t, `
deploy:
  script:
    - echo "$SSH_PRIVATE_KEY" | tr -d '\r' | ssh-add -
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for echo piped into ssh-add, got %d", len(f))
	}
}

func TestGL021_ProcessSubstitution_NoFinding(t *testing.T) {
	f := findings021(t, `
deploy:
  script:
    - ssh-add <(echo "$DEPLOY_SSH_KEY")
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for process substitution, got %d", len(f))
	}
}

func TestGL021_CommandSubstitution_NoFinding(t *testing.T) {
	f := findings021(t, `
query:
  script:
    - 'export AUTH="Basic $(echo -n "$MIMIR_API_USER:$MIMIR_API_KEY" | base64)"'
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for command substitution, got %d", len(f))
	}
}

func TestGL021_SingleQuotedLiteral_NoFinding(t *testing.T) {
	f := findings021(t, `
notice:
  script:
    - "echo '$GITLAB_STATE_CLEANER_TOKEN is deprecated'"
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for single-quoted literal, got %d", len(f))
	}
}

func TestGL021_PresenceCheckTestN_NoFinding(t *testing.T) {
	f := findings021(t, `
guard:
  script:
    - 'test -n "$GITLAB_TOKEN" || { echo "GITLAB_TOKEN not set"; exit 1; }'
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for test -n presence check, got %d", len(f))
	}
}

func TestGL021_SecretAsCommandArg_NoFinding(t *testing.T) {
	// echo is an unrelated warning on the same line; the secret is an argument
	// of a different command, not printed.
	f := findings021(t, `
publish:
  script:
    - 'gnome-extensions upload --password "$EGO_PASSWORD" "$FILE" || { echo "upload failed"; exit 1; }'
`)
	if len(f) != 0 {
		t.Errorf("expected no finding when secret is an arg of a non-print command, got %d", len(f))
	}
}

func TestGL021_CredentialHelperString_NoFinding(t *testing.T) {
	// The echo lives inside a git credential-helper string argument; git
	// consumes the helper's output, it is never printed to the log.
	f := findings021(t, `
update:
  before_script:
    - 'git config --local credential.helper "!echo \"password=$LOCKFILE_UPDATE_GITLAB_TOKEN\"; :"'
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for echo inside credential.helper string, got %d", len(f))
	}
}

func TestGL021_BraceVarRedirect_NoFinding(t *testing.T) {
	// Regression: the closing `}` of ${VAR} must not be treated as a command
	// separator, or the trailing redirect is missed and this is flagged.
	f := findings021(t, `
deploy:
  script:
    - echo "secret_key = ${AWS_SECRET_ACCESS_KEY}" >> ~/.s3cfg
`)
	if len(f) != 0 {
		t.Errorf("expected no finding for brace-var redirect to file, got %d", len(f))
	}
}

func TestGL021_EchoWithTextPrefix_Finding(t *testing.T) {
	// A genuine leak: the secret is printed to the log alongside text.
	f := findings021(t, `
debug:
  script:
    - echo "token=$API_TOKEN"
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding for echoed secret with text, got %d", len(f))
	}
}

func TestGL021_BlockScalarLineNumber(t *testing.T) {
	// The secret echo is on file line 5; a block scalar's node.Line points at
	// the `- |` line (3), so the offset must account for the indicator line.
	f := findings021(t, `job:
  script:
    - |
      echo "start"
      echo "$DEPLOY_TOKEN"`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(f))
	}
	if f[0].Line != 5 {
		t.Errorf("expected line 5, got %d", f[0].Line)
	}
}

func TestGL021_LineNumber(t *testing.T) {
	f := findings021(t, `
debug:
  script:
    - echo $MY_API_TOKEN
`)
	if len(f) != 1 {
		t.Fatalf("expected 1 finding")
	}
	if f[0].Line == 0 {
		t.Error("expected non-zero line number")
	}
}

func TestGL021_PowerShellPrintedSecrets(t *testing.T) {
	for _, tc := range []struct {
		name, script, variable string
	}{
		{"echo environment variable", `echo $env:DEPLOY_TOKEN`, "$env:DEPLOY_TOKEN"},
		{"braced environment variable", `echo ${env:DEPLOY_TOKEN}`, "${env:DEPLOY_TOKEN}"},
		{"mixed-case environment drive", `echo $eNv:DEPLOY_TOKEN`, "$eNv:DEPLOY_TOKEN"},
		{"host output", `Write-Host "token is $env:DEPLOY_TOKEN"`, "$env:DEPLOY_TOKEN"},
		{"success output", `Write-Output ${ENV:DEPLOY_PASSWORD}`, "${ENV:DEPLOY_PASSWORD}"},
		{"information output", `Write-Information $env:API_SECRET -InformationAction Continue`, "$env:API_SECRET"},
		{"write alias", `write $env:SSH_PRIVATE_KEY`, "$env:SSH_PRIVATE_KEY"},
		{"mixed-case command", `wRiTe-HoSt $env:DEPLOY_TOKEN`, "$env:DEPLOY_TOKEN"},
		{"mixed-case output command", `WRITE-OUTPUT $env:DEPLOY_TOKEN`, "$env:DEPLOY_TOKEN"},
		{"mixed-case information command", `WRITE-INFORMATION $env:DEPLOY_TOKEN`, "$env:DEPLOY_TOKEN"},
		{"mixed-case alias", `WrItE $env:DEPLOY_TOKEN`, "$env:DEPLOY_TOKEN"},
		{"mixed-case secret name", `Write-Host ${Env:Deploy_Token}`, "${Env:Deploy_Token}"},
		{"unscoped PowerShell variable", `Write-Host $DEPLOY_TOKEN`, "$DEPLOY_TOKEN"},
		{"non-secret before secret", `Write-Output $env:GPG_KEY_ID $env:DEPLOY_TOKEN`, "$env:DEPLOY_TOKEN"},
		{"host output bypasses pipeline", `Write-Host $env:DEPLOY_TOKEN | Out-Null`, "$env:DEPLOY_TOKEN"},
		{"host output bypasses success redirection", `Write-Host $env:DEPLOY_TOKEN > token.txt`, "$env:DEPLOY_TOKEN"},
		{"host output bypasses capture", `$value = $(Write-Host $env:DEPLOY_TOKEN)`, "$env:DEPLOY_TOKEN"},
		{"information output bypasses pipeline", `Write-Information $env:DEPLOY_TOKEN -InformationAction Continue | Out-Null`, "$env:DEPLOY_TOKEN"},
		{"quoted redirect is text", `Write-Host "literal 6> $env:DEPLOY_TOKEN"`, "$env:DEPLOY_TOKEN"},
		{"escaped backtick still expands", "Write-Host \"``$env:DEPLOY_TOKEN\"", "$env:DEPLOY_TOKEN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := findings021(t, "deploy:\n  tags: [windows]\n  script:\n    - "+strconv.Quote(tc.script)+"\n")
			if len(f) != 1 {
				t.Fatalf("got %d findings, want 1", len(f))
			}
			want := finding.Finding{
				RuleID: "GL021", Severity: finding.Warn, Job: "deploy", File: "test.yml", Line: 4, Col: 7,
				Message: "script prints secret variable " + tc.variable + " — value may appear in job logs",
			}
			if f[0] != want {
				t.Errorf("got %+v, want %+v", f[0], want)
			}
		})
	}
}

func TestGL021_PowerShellClean(t *testing.T) {
	for _, script := range []string{
		`Write-Host '$env:DEPLOY_TOKEN'`,
		`Write-Output '${env:DEPLOY_TOKEN}'`,
		`Write-Host $env:GPG_KEY_ID`,
		`Write-Host ${env:DOCKER_PASSWORD_FILE}`,
		`Write-Host $env:DEPLOY_TOKENIZER_URL`,
		`Write-Host $env:DOCKER_TLS_CERTDIR`,
		`Write-Host $env:CI_RUNNER_SHORT_TOKEN`,
		`Write-Host $env:deploy_token_url`,
		`Write-Host $env:ci_runner_short_token`,
		`Write-Host $env:CI_COMMIT_BRANCH`,
		`Invoke-WebRequest -Headers $env:API_TOKEN https://example.com`,
		`my-Write-Host $env:DEPLOY_TOKEN`,
		`git config helper "Write-Host $env:DEPLOY_TOKEN"`,
		`echo $env:DEPLOY_TOKEN | docker login --password-stdin`,
		`Write-Output ${env:DEPLOY_TOKEN} > token.txt`,
		`Write-Output $env:DEPLOY_TOKEN | Set-Content token.txt`,
		`Write-Host $env:DEPLOY_TOKEN 6> $null`,
		`Write-Host $env:DEPLOY_TOKEN *> $null`,
		`Write-Host $env:DEPLOY_TOKEN 6> 'private log.txt'`,
		`Write-Information ${env:DEPLOY_TOKEN} -InformationAction Continue 6>> info.log`,
		"Write-Host \"`$env:DEPLOY_TOKEN\"",
		`echo $deploy_token`,
	} {
		t.Run(script, func(t *testing.T) {
			f := findings021(t, "deploy:\n  tags: [windows]\n  script:\n    - "+strconv.Quote(script)+"\n")
			if len(f) != 0 {
				t.Errorf("got %v, want no findings", f)
			}
		})
	}
}

func TestGL021_EmptyQuotedCommandFragment(t *testing.T) {
	for _, script := range []string{`echo'' "$DEPLOY_TOKEN"`, `''echo "$DEPLOY_TOKEN"`, `printf'' '%s' "$DEPLOY_TOKEN"`} {
		t.Run(script, func(t *testing.T) {
			f := findings021(t, "debug:\n  script:\n    - "+strconv.Quote(script)+"\n")
			if len(f) != 1 {
				t.Fatalf("got %d findings, want 1 for POSIX quoted command fragment", len(f))
			}
		})
	}
}

// A substring expansion is shown with its closing brace (#977). From offset 4
// to the end prints most of the value; a short ${NAME:0:4} is exempt (#1370).
func TestGL021_SubstringExpansionName(t *testing.T) {
	doc, err := parser.Parse([]byte("job:\n  script:\n    - echo \"suffix ${PUBLISH_TOKEN:4}\"\n"), "test.yml")
	if err != nil {
		t.Fatal(err)
	}
	f := GL021.Check(doc.Root, "test.yml")
	if len(f) != 1 || !strings.Contains(f[0].Message, "${PUBLISH_TOKEN} ") {
		t.Errorf("got %v, want a message naming ${PUBLISH_TOKEN}", f)
	}
}

// An escaped reference prints its name, and a group or subshell whose output
// is redirected or piped doesn't print to the log (#982).
func TestGL021_EscapesAndDivertedGroups(t *testing.T) {
	for _, tc := range []struct {
		line string
		want int
	}{
		{`echo "//registry.example.com/:_authToken=\${CI_JOB_TOKEN}" >> .npmrc`, 0},
		{`echo "token is \$CI_JOB_TOKEN"`, 0},
		{`{ echo "//registry.example.com/:_authToken=${CI_JOB_TOKEN}"; } >> .npmrc`, 0},
		{`( echo "$SSH_PRIVATE_KEY" ) | ssh-add -`, 0},
		{`{ echo "$GPG_PRIVATE_KEY"; } | gpg --import`, 0},
		{`{ echo "$API_TOKEN"; }`, 1},
		{`( echo "$API_TOKEN" ) || true`, 1},
		{`echo "$API_TOKEN"`, 1},
	} {
		doc, err := parser.Parse([]byte("job:\n  script:\n    - '"+tc.line+"'\n"), "test.yml")
		if err != nil {
			t.Fatal(err)
		}
		if got := len(GL021.Check(doc.Root, "test.yml")); got != tc.want {
			t.Errorf("%s: got %d findings, want %d", tc.line, got, tc.want)
		}
	}
}

// An escaped character outside quotes doesn't open a quote (#982).
func TestGroupOutputDiverted_Escape(t *testing.T) {
	s := `{ echo \"$NPM_TOKEN; } >> .npmrc`
	if !groupOutputDiverted(s, strings.Index(s, "$NPM_TOKEN")) {
		t.Error("the group's output goes to .npmrc")
	}
}

// A credential file printed without a token in it, or only a few bytes of
// it, reveals nothing (#1285).
func TestGL021_HarmlessCredentialFilePrints(t *testing.T) {
	for name, tc := range map[string]struct {
		script string
		want   int
	}{
		"placeholder single quoted": {"- echo '//r/:_authToken=${CI_JOB_TOKEN}' > .npmrc\n    - cat .npmrc", 0},
		"placeholder escaped":       {"- echo \"//r/:_authToken=\\${CI_JOB_TOKEN}\" >> .npmrc\n    - cat .npmrc", 0},
		"expanded token":            {"- echo \"//r/:_authToken=${NPM_TOKEN}\" > .npmrc\n    - cat .npmrc", 1},
		"not written":               {"- cat .npmrc", 1},
		"npm config set":            {"- npm config set //r/:_authToken x\n    - echo '//r/:_authToken=${T}' > .npmrc\n    - cat .npmrc", 1},
		"pypirc placeholder":        {"- echo 'password = ${PYPI_TOKEN}' > .pypirc\n    - cat .pypirc", 1},
		"head -c 5":                 {"- head -c 5 .pypirc", 0},
		"tail -c5":                  {"- tail -c5 .pypirc", 0},
		"tail --bytes=16":           {"- tail --bytes=16 .pypirc", 0},
		"tail -c 17":                {"- tail -c 17 .pypirc", 1},
		"tail -c +5":                {"- tail -c +5 .pypirc", 1},
		"head -n 5":                 {"- head -n 5 .pypirc", 1},
	} {
		t.Run(name, func(t *testing.T) {
			if f := checkRule(t, GL021, "job:\n  script:\n    "+tc.script+"\n"); len(f) != tc.want {
				t.Fatalf("got %v, want %d findings", f, tc.want)
			}
		})
	}
}

func TestGL021DefaultScripts(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       int
	}{
		{"default after_script", `
default:
  after_script:
    - echo "$DEPLOY_TOKEN"
job:
  script: [make]
`, 1},
		{"default hooks", `
default:
  hooks:
    pre_get_sources_script:
      - echo "$DEPLOY_TOKEN"
job:
  script: [make]
`, 1},
		{"reported once for several jobs", `
default:
  before_script:
    - echo "$DEPLOY_TOKEN"
a:
  script: [make]
b:
  script: [make test]
`, 1},
		{"own before_script replaces default", `
default:
  before_script:
    - echo "$DEPLOY_TOKEN"
job:
  before_script: [make deps]
  script: [make]
`, 0},
		{"inherit list without before_script", `
default:
  before_script:
    - echo "$DEPLOY_TOKEN"
job:
  inherit:
    default: [image]
  script: [make]
`, 0},
		{"template before_script replaces default", `
default:
  before_script:
    - echo "$DEPLOY_TOKEN"
.base:
  before_script: [make deps]
job:
  extends: .base
  script: [make]
`, 0},
		{"uncalled function in default", `
default:
  before_script:
    - |
      show() {
        echo "$DEPLOY_TOKEN"
      }
job:
  script: [make]
`, 0},
		{"called function in default", `
default:
  before_script:
    - |
      show() {
        echo "$DEPLOY_TOKEN"
      }
job:
  script: [show]
`, 1},
		{"no jobs", `
default:
  before_script:
    - echo "$DEPLOY_TOKEN"
`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if f := checkRule(t, GL021, tc.yaml); len(f) != tc.want {
				t.Errorf("want %d findings, got %d: %v", tc.want, len(f), f)
			}
		})
	}
}

// A here-document body is data unless a shell runs it or cat/tee prints it
// with its variables expanded (#1652).
func TestGL021_Heredoc(t *testing.T) {
	cases := []struct {
		name  string
		block string
		lines []int
	}{
		{"echo in body written to a file", `cat > out.txt <<EOF
echo "$DEPLOY_TOKEN"
EOF`, nil},
		{"credential helper appended to git config", `cat >> "$GIT_CONFIG_GLOBAL" <<'GITCFG'
[credential "https://gitlab.com"]
    helper = "!f() { echo username=gitlab-ci-token; echo \"password=${DEPLOY_TOKEN}\"; }; f"
GITCFG`, nil},
		{"cat to a file", `cat <<EOF > config.yml
token: $DEPLOY_TOKEN
EOF`, nil},
		{"quoted delimiter is literal", `cat <<'EOF'
token: $DEPLOY_TOKEN
EOF`, nil},
		{"escaped delimiter is literal", `cat <<\EOF
token: $DEPLOY_TOKEN
EOF`, nil},
		{"piped into a consumer", `cat <<EOF | kubectl apply -f -
token: $DEPLOY_TOKEN
EOF`, nil},
		{"captured in a substitution", `CONFIG=$(cat <<EOF
token: $DEPLOY_TOKEN
EOF
)`, nil},
		{"escaped reference", `cat <<EOF
token: \$DEPLOY_TOKEN
EOF`, nil},
		{"tee to /dev/null", `tee config.yml > /dev/null <<EOF
token: $DEPLOY_TOKEN
EOF`, nil},
		{"group redirected", `{
  cat <<EOF
token: $DEPLOY_TOKEN
EOF
} > config.yml`, nil},
		{"other command reads it", `kubectl create secret generic s --from-file=/dev/stdin <<EOF
$DEPLOY_TOKEN
EOF`, nil},
		{"cat prints the body", `cat <<EOF
token: $DEPLOY_TOKEN
EOF`, []int{5}},
		{"tab-stripped delimiter", "cat <<-EOF\n\ttoken: ${DEPLOY_TOKEN}\n\tEOF", []int{5}},
		{"tee prints too", `tee config.yml <<EOF
token: $DEPLOY_TOKEN
EOF`, []int{5}},
		{"piped into an encoder", `cat <<EOF | base64
token: $DEPLOY_TOKEN
EOF`, []int{5}},
		{"echo outside the heredoc", `echo "$DEPLOY_TOKEN"
cat > out.txt <<EOF
x
EOF`, []int{4}},
		{"echo after the end delimiter", `cat > out.txt <<EOF
x
EOF
echo "$DEPLOY_TOKEN"`, []int{7}},
		{"body fed to a shell", `bash <<EOF
echo "$DEPLOY_TOKEN"
EOF`, []int{5}},
		{"quotes and operators in a printed body", `cat <<EOF
{"password": "$DEPLOY_TOKEN"} # (a | b) && c; <x>
EOF`, []int{5}},
		{"arithmetic shift after the opener", `cat <<EOF > out.txt; echo $((1 << 2))
token: $DEPLOY_TOKEN
EOF`, nil},
		{"<< without a delimiter word", `cat <<EOF > out.txt; x <<$Y
token: $DEPLOY_TOKEN
EOF`, nil},
		{"body without an end delimiter", `cat <<EOF
token: $DEPLOY_TOKEN`, []int{5}},
		{"body piped to a shell", `cat <<EOF | sh
echo "$DEPLOY_TOKEN"
EOF`, []int{5}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "job:\n  script:\n    - |\n" + indentBlock(tc.block) + "\n"
			f := findings021(t, src)
			var got []int
			for _, x := range f {
				got = append(got, x.Line)
			}
			if !slices.Equal(got, tc.lines) {
				t.Fatalf("lines %v, want %v: %+v\n%s", got, tc.lines, f, src)
			}
			if tc.name == "piped into an encoder" && !strings.Contains(f[0].Message, "encoder") {
				t.Errorf("message %q, want the encoder form", f[0].Message)
			}
		})
	}
}

// A group spanning lines and piped into tee or an encoder still prints the
// secret; piped into a consumer it does not (#1653).
func TestGL021_MultilineGroupPipe(t *testing.T) {
	for _, tc := range []struct {
		pipe string
		want int
	}{
		{"| base64", 1},
		{"| tee out.txt", 1},
		{"| ssh-add -", 0},
		{"> out.txt", 0},
	} {
		src := "job:\n  script:\n    - |\n      {\n        echo \"$ACCOUNT_PASS\"\n      } " + tc.pipe + "\n"
		if f := findings021(t, src); len(f) != tc.want {
			t.Errorf("%s: got %d findings, want %d: %+v", tc.pipe, len(f), tc.want, f)
		}
	}
}
