// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"

	"github.com/glsec/glsec/internal/finding"
	"github.com/glsec/glsec/internal/parser"
)

func TestGL014_SecretWrittenToUploadedFile(t *testing.T) {
	const art = "  artifacts:\n    paths: [app.conf]\n"
	cases := []struct {
		name, src string
		want      finding.Severity
		msg       string
	}{
		{"artifact", "build:\n  script:\n    - echo \"db_password=$DB_PASSWORD\" > app.conf\n" + art, finding.Warn, "artifacts upload"},
		{"append, braces", "build:\n  script:\n    - echo \"x=${DB_PASSWORD}\" >> ./app.conf\n" + art, finding.Warn, "DB_PASSWORD"},
		{"project dir prefix", "build:\n  script:\n    - echo \"$DB_PASSWORD\" > $CI_PROJECT_DIR/app.conf\n" + art, finding.Warn, "artifacts upload"},
		{"printf into tee", "build:\n  script:\n    - printf '%s' \"$API_TOKEN\" | tee app.conf\n" + art, finding.Warn, "API_TOKEN"},
		{"through base64", "build:\n  script:\n    - echo \"$SSH_PRIVATE_KEY\" | base64 -d > id_rsa\n  artifacts:\n    untracked: true\n", finding.Warn, "id_rsa"},
		{"heredoc", "build:\n  script:\n    - |\n      cat <<EOF > out/registry.conf\n      //registry.npmjs.org/:_authToken=${NPM_TOKEN}\n      EOF\n  artifacts:\n    paths: [out/]\n", finding.Warn, "NPM_TOKEN"},
		{"sensitive name under a plain entry", "build:\n  script:\n    - echo \"$NPM_TOKEN\" > out/.npmrc\n  artifacts:\n    paths: [out/]\n", finding.Warn, "out/.npmrc"},
		{"directory glob", "build:\n  script:\n    - echo \"$API_TOKEN\" > out/conf/token\n  artifacts:\n    paths: [\"out/**\"]\n", finding.Warn, "out/conf/token"},
		{"default artifacts", "default:\n  artifacts:\n    paths: [app.conf]\nbuild:\n  script:\n    - echo \"$DB_PASSWORD\" > app.conf\n", finding.Warn, "artifacts upload"},
		{"cache", "build:\n  script:\n    - echo \"$API_TOKEN\" > .cache/session\n  cache:\n    key: x\n    paths: [.cache/]\n", finding.Warn, "cache stores"},
		{"cache list", "build:\n  script:\n    - echo \"$API_TOKEN\" > .cache/session\n  cache:\n    - key: a\n      paths: [vendor/]\n    - key: b\n      paths: [.cache/]\n", finding.Warn, "cache stores"},
		{"pages default dir", "pages:\n  script:\n    - echo \"$CARTO_API_KEY\" > public/carto.apikey\n  artifacts:\n    paths: [public]\n", finding.Error, "GitLab Pages publishes"},
		{"pages publish dir", "site:\n  pages:\n    publish: dist\n  script:\n    - echo \"$API_KEY\" > dist/key.txt\n", finding.Error, "GitLab Pages publishes"},
		{"access developer", "build:\n  script:\n    - echo \"$DB_PASSWORD\" > app.conf\n  artifacts:\n    access: developer\n    paths: [app.conf]\n", finding.Info, "artifacts:access"},
		{"deploy token", "build:\n  script:\n    - echo \"CI_DEPLOY_PASSWORD=$CI_DEPLOY_PASSWORD\" >> app.conf\n" + art, finding.Warn, "CI_DEPLOY_PASSWORD"},
		{"rm before the write", "build:\n  script:\n    - rm -f app.conf\n    - echo \"$DB_PASSWORD\" > app.conf\n" + art, finding.Warn, "artifacts upload"},
		{"id token", "build:\n  id_tokens:\n    GCP_ID_TOKEN:\n      aud: x\n  script:\n    - echo $GCP_ID_TOKEN > app.conf\n" + art, finding.Warn, "GCP_ID_TOKEN"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := gl014Run(t, c.src)
			if len(got) != 1 || got[0].Severity != c.want || !strings.Contains(got[0].Message, c.msg) {
				t.Fatalf("got %v, want one %s finding with %q", got, c.want, c.msg)
			}
		})
	}
}

func TestGL014_SecretWrittenToUploadedFile_Quiet(t *testing.T) {
	const art = "  artifacts:\n    paths: [app.conf]\n"
	cases := map[string]string{
		"outside the project":  "build:\n  script:\n    - echo \"$DB_PASSWORD\" > /tmp/app.conf\n    - echo \"$DB_PASSWORD\" > ~/.netrc\n    - echo \"$DB_PASSWORD\" > $HOME/.pgpass\n  artifacts:\n    untracked: true\n",
		"not uploaded":         "build:\n  script:\n    - echo \"$DB_PASSWORD\" > other.conf\n" + art,
		"excluded":             "build:\n  script:\n    - echo \"$DB_PASSWORD\" > out/app.conf\n  artifacts:\n    paths: [out/]\n    exclude: [out/app.conf]\n",
		"removed later":        "build:\n  script:\n    - echo \"$DB_PASSWORD\" > app.conf\n    - ./build.sh\n    - rm -f app.conf\n" + art,
		"removed same line":    "build:\n  script:\n    - echo \"$DB_PASSWORD\" > app.conf && ./build.sh; shred -u app.conf\n" + art,
		"removed after_script": "build:\n  script:\n    - echo \"$DB_PASSWORD\" > out/app.conf\n  after_script:\n    - rm -rf out\n  artifacts:\n    paths: [out/]\n",
		"access none":          "build:\n  script:\n    - echo \"$DB_PASSWORD\" > app.conf\n  artifacts:\n    access: none\n    paths: [app.conf]\n",
		"cache pull only":      "build:\n  script:\n    - echo \"$API_TOKEN\" > .cache/session\n  cache:\n    key: x\n    policy: pull\n    paths: [.cache/]\n",
		"single quotes":        "build:\n  script:\n    - echo 'password=$DB_PASSWORD' > app.conf\n" + art,
		"quoted heredoc":       "build:\n  script:\n    - |\n      cat <<'EOF' > app.conf\n      token=${NPM_TOKEN}\n      EOF\n" + art,
		"job token":            "build:\n  script:\n    - echo \"$CI_JOB_TOKEN\" > app.conf\n    - echo \"$CI_REGISTRY_PASSWORD\" >> app.conf\n" + art,
		"script's own value":   "build:\n  script:\n    - BUILD_KEY=$(sha256sum Dockerfile | cut -c1-16)\n    - echo \"BUILD_KEY=$BUILD_KEY\" > app.conf\n" + art,
		"loop variable":        "build:\n  script:\n    - for SERVICE_KEY in a b; do echo \"$SERVICE_KEY\" >> app.conf; done\n" + art,
		"part of the value":    "build:\n  script:\n    - printf '%s' \"$GCP_ID_TOKEN\" | cut -d. -f1,2 > app.conf\n" + art,
		"not a secret name":    "build:\n  script:\n    - echo \"$KEY_ID $TOKEN_URL $PUBLIC_API_KEY\" > app.conf\n" + art,
		"GL005 names the file": "build:\n  script:\n    - echo \"K=$ENCRYPTION_KEY\" >> .env.test\n  artifacts:\n    paths: [.env.test]\n",
		"stdout only":          "build:\n  script:\n    - echo \"$DB_PASSWORD\" > /dev/null\n  artifacts:\n    untracked: true\n",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if got := gl014Run(t, src); len(got) != 0 {
				t.Fatalf("want no finding, got %v", got)
			}
		})
	}
}

// A dotenv report keeps its own GL014 finding, not a second one.
func TestGL014_SecretWrittenToUploadedFile_DotenvStays(t *testing.T) {
	got := gl014Run(t, "build:\n  script:\n    - echo \"TOKEN=$API_TOKEN\" >> build.env\n  artifacts:\n    reports:\n      dotenv: build.env\n    paths: [build.env]\n")
	if len(got) != 1 || !strings.Contains(got[0].Message, "dotenv report") {
		t.Fatalf("got %v", got)
	}
}

func gl014Run(t *testing.T, src string) []finding.Finding {
	t.Helper()
	doc, err := parser.Parse([]byte(src), "test.yml")
	if err != nil {
		t.Fatal(err)
	}
	return Check(GL014, doc, "test.yml")
}
