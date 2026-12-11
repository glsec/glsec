// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"

	"github.com/glsec/glsec/internal/finding"
)

func TestGL018_ServiceReexport(t *testing.T) {
	const job = "test:\n  script: [./test.sh]\n"
	cases := []struct {
		name, src, want string
	}{
		{"issue example", job + "  services:\n    - registry.example.com/some/sidecar:latest\n  variables:\n    GITLAB_TOKEN: $GITLAB_PERSONAL_ACCESS_TOKEN\n", "GITLAB_TOKEN"},
		{"self-reference", job + "  services: [registry.example.com/sidecar:1]\n  variables:\n    API_TOKEN: $API_TOKEN\n", "API_TOKEN"},
		{"braces, extended form", job + "  services: [sidecar:1]\n  variables:\n    API_TOKEN:\n      value: ${SOURCE_TOKEN}\n", "SOURCE_TOKEN"},
		{"service mapping", job + "  services:\n    - name: ghcr.io/acme/api-mock:2\n      alias: api\n  variables:\n    CLIENT_SECRET: $OAUTH_CLIENT_SECRET\n", "ghcr.io/acme/api-mock:2"},
		{"one unknown among known", job + "  services: [postgres:16, acme/sidecar:1]\n  variables:\n    VAULT_TOKEN: $TEST_VAULT_TOKEN\n", "acme/sidecar:1"},
		{"default services", "default:\n  services: [acme/sidecar:1]\n" + job + "  variables:\n    API_TOKEN: $SOURCE_TOKEN\n", "API_TOKEN"},
		{"from extends", ".base:\n  services: [acme/sidecar:1]\n  variables:\n    API_TOKEN: $SOURCE_TOKEN\n" + job + "  extends: .base\n", "API_TOKEN"},
		{"rules variables", job + "  services: [acme/sidecar:1]\n  rules:\n    - if: $CI_COMMIT_BRANCH\n      variables:\n        API_TOKEN: $SOURCE_TOKEN\n", "API_TOKEN"},
		{"image in an unknown variable", job + "  services: [$DOCKER_SNAPSHOT_IMAGE]\n  variables:\n    VAULT_TOKEN: $TEST_VAULT_TOKEN\n", "$DOCKER_SNAPSHOT_IMAGE"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := findings018(t, c.src)
			if len(got) != 1 || got[0].Severity != finding.Info || !strings.Contains(got[0].Message, c.want) || !strings.Contains(got[0].Message, "service") {
				t.Fatalf("got %v, want one info finding with %q", got, c.want)
			}
		})
	}
}

func TestGL018_ServiceReexport_Quiet(t *testing.T) {
	const job = "test:\n  script: [./test.sh]\n"
	cases := map[string]string{
		"no services":           job + "  variables:\n    API_TOKEN: $SOURCE_TOKEN\n",
		"database":              job + "  services: [postgres:16]\n  variables:\n    POSTGRES_PASSWORD: $DB_PASSWORD\n",
		"database, other token": job + "  services: [mariadb:latest]\n  variables:\n    CROWDIN_API_TOKEN: $CROWDIN_API_TOKEN\n",
		"several known":         job + "  services: [postgis/postgis:16-3.4, redis:latest, docker:27-dind]\n  variables:\n    ORS_TOKEN: $ORS_TOKEN\n",
		"dind":                  job + "  services: [docker:dind]\n  variables:\n    REGISTRY_PASSWORD: $DEPLOY_PASSWORD\n",
		"dind by variable":      job + "  services: [\"${MIRROR}/library/docker:${DOCKER_VERSION}-dind\"]\n  variables:\n    GITHUB_TOKEN: $BOT_TOKEN\n",
		"database by variable":  job + "  services: [$POSTGRES_IMAGE]\n  variables:\n    TEST_AUTH_PRIVATE_KEY: $TEST_AUTH_PRIVATE_KEY\n",
		"own registry":          job + "  services: [\"$CI_REGISTRY_IMAGE/e2e-runner:$CI_COMMIT_REF_SLUG\", \"$CI_REGISTRY/$CI_PROJECT_NAMESPACE/$CI_PROJECT_NAME/db:1\", \"${CI_REGISTRY}/${CI_PROJECT_PATH}/api:1\"]\n  variables:\n    DB_PASSWORD: $QA_PASSWORD\n",
		"vault":                 job + "  services: [hashicorp/vault:1.14]\n  variables:\n    VAULT_CERT_KEY: $CI_VAULT_CERT_KEY_SRC\n",
		"predefined":            job + "  services: [acme/sidecar:1]\n  variables:\n    REGISTRY_PASSWORD: $CI_REGISTRY_PASSWORD\n    JOB_TOKEN: $CI_JOB_TOKEN\n",
		"top-level variable":    "variables:\n  SHARED_TOKEN: abc\n" + job + "  services: [acme/sidecar:1]\n  variables:\n    API_TOKEN: $SHARED_TOKEN\n",
		"literal":               job + "  services: [acme/sidecar:1]\n  variables:\n    API_TOKEN: test-token\n",
		"composite":             job + "  services: [acme/sidecar:1]\n  variables:\n    API_TOKEN: \"Bearer $SOURCE_TOKEN\"\n",
		"non-secret name":       job + "  services: [acme/sidecar:1]\n  variables:\n    API_URL: $SOURCE_URL\n",
		"per-service variables": job + "  services:\n    - name: acme/sidecar:1\n      variables:\n        API_TOKEN: $SOURCE_TOKEN\n",
		"hidden template only":  ".base:\n  services: [acme/sidecar:1]\n  variables:\n    API_TOKEN: $SOURCE_TOKEN\n",
		"unreadable services":   job + "  services: !reference [.svc, services]\n  variables:\n    API_TOKEN: $SOURCE_TOKEN\n",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if got := findings018(t, src); len(got) != 0 {
				t.Fatalf("want no finding, got %v", got)
			}
		})
	}
}

// A template several jobs extend is reported once, at its variables: entry.
func TestGL018_ServiceReexport_TemplateOnce(t *testing.T) {
	src := ".base:\n  services: [acme/sidecar:1]\n  variables:\n    API_TOKEN: $SOURCE_TOKEN\na:\n  extends: .base\n  script: [x]\nb:\n  extends: .base\n  script: [x]\n"
	if got := findings018(t, src); len(got) != 1 || got[0].Line != 4 {
		t.Fatalf("got %v", got)
	}
}
