// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"testing"

	"github.com/glsec/glsec/internal/parser"
)

func TestGL036(t *testing.T) {
	tests := []struct {
		name     string
		yaml     string
		wantHits int
	}{
		{ //nolint:gosec // G101: test case for detecting embedded credentials, not real secrets
			name: "postgres connection string with literal password",
			yaml: `variables:
  DATABASE_URL: "postgres://myapp:s3cr3t@postgres:5432/mydb"`,
			wantHits: 1,
		},
		{ //nolint:gosec // G101: test case for detecting embedded credentials, not real secrets
			name: "elastic URL with literal credentials",
			yaml: `variables:
  ELASTIC_URL: "http://elastic:changeme@elasticsearch:9200"`,
			wantHits: 1,
		},
		{ //nolint:gosec // G101: test case for detecting embedded credentials, not real secrets
			name: "redis URL with literal password",
			yaml: `variables:
  REDIS_URL: "redis://:mypassword@redis:6379/0"`,
			wantHits: 1,
		},
		{
			name: "connection string with variable password — safe",
			yaml: `variables:
  DATABASE_URL: "postgres://myapp:${DB_PASSWORD}@postgres:5432/mydb"`,
			wantHits: 0,
		},
		{ //nolint:gosec // G101: test case for detecting embedded credentials, not real secrets
			name: "connection string with $VAR password — safe",
			yaml: `variables:
  DATABASE_URL: "postgres://myapp:$DB_PASSWORD@postgres:5432/mydb"`,
			wantHits: 0,
		},
		{ //nolint:gosec // G101: test case for detecting embedded credentials, not real secrets
			name: "job-level variable with embedded credentials",
			yaml: `test:
  variables:
    DATABASE_URL: "postgres://ci:password@localhost/testdb"
  script:
    - ./run-tests.sh`,
			wantHits: 1,
		},
		{ //nolint:gosec // G101: test case for detecting embedded credentials, not real secrets
			name: "multiple credential URLs",
			yaml: `variables:
  DATABASE_URL: "postgres://app:secret@db:5432/prod"
  ELASTIC_URL: "http://elastic:changeme@es:9200"`,
			wantHits: 2,
		},
		{
			name: "plain variable without URL — safe",
			yaml: `variables:
  APP_ENV: production
  LOG_LEVEL: debug`,
			wantHits: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc, err := parser.Parse([]byte(tt.yaml), "test.yml")
			if err != nil {
				t.Fatalf("parse error: %v", err)
			}
			findings := GL036.Check(doc.Root, "test.yml")
			if len(findings) != tt.wantHits {
				t.Errorf("got %d findings, want %d", len(findings), tt.wantHits)
				for _, f := range findings {
					t.Logf("  finding: %s", f.Message)
				}
			}
		})
	}
}

// A literal credential in a URL query parameter of a variables: value is an
// error; references, placeholders and service hosts are not reported (#1603).
func TestGL036_QueryCredential(t *testing.T) {
	for _, tc := range []struct {
		yaml string
		want string // severity, "" for no finding
	}{
		{"variables:\n  TRIGGER_URL: http://jenkins.acme.net/job/app/buildWithParameters?token=11603f2e1d0c9b8a7f6e5d4c3b2a1f0e&branch=$CI_COMMIT_REF_NAME", "error"},
		{"deploy:\n  variables:\n    HOOK: \"https://forge.acme.io/deploy/http?token=yj4fK2l9q0w7e6r5t4y3u2i1o0p9a8s7d6f5g4h3\"\n  script: [curl \"$HOOK\"]", "error"},
		{"workflow:\n  rules:\n    - variables:\n        HOOK: https://api.acme.io/run?private_token=FjCQx8k2L9q0W7e6R5t4", "error"},
		{"variables:\n  TRIGGER_URL: https://jenkins.acme.net/job/app/build?token=$TRIGGER_TOKEN", ""},
		{"variables:\n  TRIGGER_URL: https://jenkins.acme.net/job/app/build?token=${TRIGGER_TOKEN}", ""},
		{"variables:\n  API: https://api.acme.io/items?job_token=$CI_JOB_TOKEN", ""},
		{"variables:\n  API: https://maps.acme.io/api?key=YOUR_API_KEY", ""},
		{"variables:\n  API: https://api.acme.io/run?token=<token>", ""},
		{"variables:\n  API: https://api.acme.io/run?token={GITLAB_KEY}", ""},
		{"variables:\n  SONAR: https://sonarcloud.io/api/measures?projectKey=acme_app2024", ""},
		{"variables:\n  API: https://api.acme.io/items?pageToken=a8f3k2l9q0w7e6r5t4", ""},
		{"variables:\n  API: http://localhost:8080/run?token=a8f3k2l9q0w7e6r5t4", ""},
		{"test:\n  services:\n    - name: postgres:16\n      alias: db\n  variables:\n    DATABASE_URL: jdbc:postgresql://db:5432/app?user=app&password=S3cr3tPassw0rd\n  script: [./gradlew test]", ""},
		{"variables:\n  DATABASE_URL: jdbc:postgresql://db:5432/app?user=app&password=S3cr3tPassw0rd\ntest:\n  services:\n    - name: postgres:16\n      alias: db\n  script: [./gradlew test]", ""},
		{"variables:\n  DATABASE_URL: jdbc:postgresql://db.acme.io:5432/app?user=app&password=S3cr3tPassw0rd\ntest:\n  services:\n    - name: postgres:16\n      alias: db\n  script: [./gradlew test]", "error"},
		{"variables:\n  DATABASE_URL: \"postgres://myapp:s3cr3t@postgres:5432/mydb\"", "warn"},
	} {
		t.Run(tc.yaml, func(t *testing.T) {
			doc, err := parser.Parse([]byte(tc.yaml), "test.yml")
			if err != nil {
				t.Fatal(err)
			}
			got := GL036.Check(doc.Root, "test.yml")
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("expected no finding, got %v", got)
				}
				return
			}
			if len(got) != 1 || string(got[0].Severity) != tc.want {
				t.Fatalf("expected one %s finding, got %v", tc.want, got)
			}
		})
	}
}
