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

// knownServiceRe matches the images of databases, brokers, test doubles and
// Docker-in-Docker that jobs commonly run as services (#1588): well-known
// images that don't read an extra variable they weren't written for. A name
// given by a variable counts by the variable's name ($POSTGRES_IMAGE,
// docker:${DOCKER_VERSION}-dind).
var knownServiceRe = mustCompilePrefiltered(`(?i)(?:^|[/_${:-])(?:postgres|postgis|timescale|mysql|mariadb|percona|mongo|redis|valkey|keydb|memcached|rabbitmq|activemq|kafka|redpanda|zookeeper|nats|elasticsearch|opensearch|solr|meilisearch|typesense|mssql|sqlserver|oracle|db2|cassandra|scylla|clickhouse|cockroach|couchdb|couchbase|neo4j|influxdb|questdb|etcd|consul|minio|localstack|azurite|selenium|mailhog|mailpit|wiremock|openldap|keycloak|vault|dind)|-dind\b`)

// ownRegistryRe matches an image in the project's own container registry,
// which the project builds itself: the same code the job runs.
var ownRegistryRe = mustCompilePrefiltered(`^\$\{?CI_REGISTRY_IMAGE\b|^\$\{?CI_REGISTRY\}?/\$\{?CI_PROJECT_(?:PATH\b|NAMESPACE\}?/\$\{?CI_PROJECT_NAME\b)`)

// serviceImages returns the image names of a services: list, or ok false when
// one can't be read (!reference, an entry without name:).
func serviceImages(services *yaml.Node) (images []string, ok bool) {
	if services == nil || services.Kind != yaml.SequenceNode || parser.IsReference(services) {
		return nil, false
	}
	for _, s := range services.Content {
		switch {
		case s.Kind == yaml.ScalarNode && !parser.IsReference(s):
			images = append(images, s.Value)
		case s.Kind == yaml.MappingNode:
			n := parser.FindKey(s, "name")
			if n == nil || n.Kind != yaml.ScalarNode || parser.IsReference(n) {
				return nil, false
			}
			images = append(images, n.Value)
		default:
			return nil, false
		}
	}
	return images, len(images) > 0
}

// unknownServices returns the images of services that are neither
// well-known (knownServiceRe) nor in the project's own registry.
func unknownServices(images []string) []string {
	var out []string
	for _, img := range images {
		if !knownServiceRe.MatchString(img) && !ownRegistryRe.MatchString(img) {
			out = append(out, img)
		}
	}
	return out
}

// checkServiceReexports reports a job-level variables: entry that copies a
// CI/CD settings secret ($X, also X: $X) in a job with services: (#1588).
// GitLab passes the variables of .gitlab-ci.yml to every service container,
// but not the project's settings variables: the copy hands the secret to the
// service images. Services that are all well-known images or the project's
// own registry images, a predefined
// variable, and a variable the top-level variables: already define (which
// every service gets anyway) are not reported.
func checkServiceReexports(doc *yaml.Node, file string) []finding.Finding {
	mapping := parser.Unwrap(doc)
	if mapping.Kind != yaml.MappingNode {
		return nil
	}
	topVars := map[string]bool{}
	if top := parser.FindKey(mapping, "variables"); top != nil && top.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(top.Content); i += 2 {
			topVars[top.Content[i].Value] = true
		}
	}
	var defServices *yaml.Node
	if def := parser.FindKey(mapping, "default"); def != nil {
		defServices = parser.FindKey(def, "services")
	}
	in := NewInheritance(doc)
	seen := map[*yaml.Node]bool{}
	var findings []finding.Finding
	parser.EachJob(doc, func(name, job *yaml.Node) {
		if strings.HasPrefix(name.Value, ".") {
			return
		}
		eff := in.Effective(job)
		services := parser.FindKey(eff, "services")
		if services == nil {
			services = defServices
		}
		images, ok := serviceImages(services)
		if !ok {
			return
		}
		unknown := unknownServices(images)
		if len(unknown) == 0 {
			return
		}
		blocks := []*yaml.Node{parser.FindKey(eff, "variables")}
		eachRuleVariables(eff, func(vars, _ *yaml.Node) { blocks = append(blocks, vars) })
		for _, vars := range blocks {
			if vars == nil || vars.Kind != yaml.MappingNode {
				continue
			}
			for i := 0; i+1 < len(vars.Content); i += 2 {
				key, val := vars.Content[i], vars.Content[i+1]
				if seen[key] || !hasSecretSuffix(key.Value) {
					continue
				}
				scalar := resolveScalar(val)
				if scalar == nil {
					continue
				}
				m := varRefRe.FindStringSubmatch(strings.TrimSpace(scalar.Value))
				if m == nil || isPredefinedVar(m[1]) || topVars[m[1]] {
					continue
				}
				seen[key] = true
				findings = append(findings, finding.Finding{
					RuleID:   "GL018",
					Severity: finding.Info,
					Job:      name.Value,
					Message: fmt.Sprintf(
						"job %q copies secret variable %s into its variables: from %s — GitLab passes .gitlab-ci.yml variables to every service container, so the service image %s receives the secret, which the settings variable alone wouldn't reach; assign it in the script instead (export %s=\"%s\")",
						name.Value, key.Value, scalar.Value, strings.Join(unknown, ", "), key.Value, scalar.Value,
					),
					File: file,
					Line: key.Line,
					Col:  key.Column,
				})
			}
		}
	})
	return findings
}
