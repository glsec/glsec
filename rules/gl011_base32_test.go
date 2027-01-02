// Copyright The glsec Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import "testing"

// Base32 payloads and decode-to-file-then-execute correlation (#1346).
func TestGL011_Base32AndExecChain(t *testing.T) {
	b := "OBZGS3TUMYQGQZLMNRXSA53POJWGIIDUNBUXGIDJOMQGCIDIMFZG23DFONZSA43ZNZ2GQZLUNFRSA4DBPFWG6YLEEBTG64RAORSXG5DTEBXW43DZ"
	for name, tc := range map[string]struct {
		yaml string
		want map[int]string // line -> severity ("" = no finding on that line)
	}{
		"base32 into shell": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d | sh\n",
			map[int]string{3: "error"},
		},
		"base32 into file": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > .cfg\n",
			map[int]string{3: "warn"},
		},
		"base32 file then exec": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > .p.sh\n    - sh .p.sh\n",
			map[int]string{3: "error"},
		},
		"data files vs executed script": {
			"job:\n  script:\n" +
				"    - printf %s " + b + " | base32 -d > .patterns\n" +
				"    - printf %s " + b + " | base32 -d > .sweep\n" +
				"    - '{ timeout 5 sh .sweep \"\" .patterns; }'\n",
			map[int]string{3: "warn", 4: "error"},
		},
		"base64 file then exec": {
			"job:\n  script:\n    - printf %s " + b + "aa | base64 -d > .b.sh\n    - bash .b.sh\n",
			map[int]string{3: "error"},
		},
		"executed file is a different file": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > .cfg\n    - sh other.sh\n",
			map[int]string{3: "warn"},
		},
		"bash -e runs decoded file": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - bash -e p.sh\n",
			map[int]string{3: "error"},
		},
		"bash -p runs decoded file": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - bash -p p.sh\n",
			map[int]string{3: "error"},
		},
		"python3 -E runs decoded file": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - python3 -E p.sh\n",
			map[int]string{3: "error"},
		},
		"bash -o pipefail skips option arg": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - bash -o pipefail p.sh\n",
			map[int]string{3: "error"},
		},
		"bash -eo pipefail skips bundled option arg": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - bash -eo pipefail p.sh\n",
			map[int]string{3: "error"},
		},
		"bash +o pipefail and -O extglob skip option args": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - bash +o pipefail -O extglob --posix p.sh\n",
			map[int]string{3: "error"},
		},
		"sh -ex runs decoded file": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - sh -ex p.sh\n",
			map[int]string{3: "error"},
		},
		"source runs decoded file": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - source p.sh\n",
			map[int]string{3: "error"},
		},
		"dot runs decoded file": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - . p.sh\n",
			map[int]string{3: "error"},
		},
		"bash -x single-char file": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p\n    - bash -x p\n",
			map[int]string{3: "error"},
		},
		"bash -- end of options": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - bash -- p.sh\n",
			map[int]string{3: "error"},
		},
		"node long flag before script": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.js\n    - node --no-warnings p.js\n",
			map[int]string{3: "error"},
		},
		"sh -c inline command stays warn": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - sh -c 'cat p.sh'\n",
			map[int]string{3: "warn"},
		},
		"sh -xc inline command stays warn": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - sh -xc 'wc -l p.sh'\n",
			map[int]string{3: "warn"},
		},
		"ruby -e inline command stays warn": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - ruby -e p.sh\n",
			map[int]string{3: "warn"},
		},
		"perl -E inline command stays warn": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - perl -E p.sh\n",
			map[int]string{3: "warn"},
		},
		"node -e and --eval and --print= stay warn": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - node -e p.sh\n    - node --eval p.sh\n    - node --print=p.sh\n",
			map[int]string{3: "warn"},
		},
		"python3 -c and -m stay warn": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - python3 -c p.sh\n    - python3 -m p.sh\n",
			map[int]string{3: "warn"},
		},
		"ruby -c syntax check stays warn": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - ruby -c p.sh\n",
			map[int]string{3: "warn"},
		},
		"perl -c syntax check stays warn": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - perl -c p.sh\n",
			map[int]string{3: "warn"},
		},
		"node -c and --check syntax checks stay warn": {
			"job:\n  script:\n    - printf %s " + b + " | base32 -d > p.sh\n    - node -c p.sh\n    - node --check p.sh\n",
			map[int]string{3: "warn"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := map[int]string{}
			for _, f := range findings011(t, tc.yaml) {
				got[f.Line] = string(f.Severity)
			}
			for line, sev := range tc.want {
				if got[line] != sev {
					t.Errorf("line %d: got %q, want %q (all: %v)", line, got[line], sev, got)
				}
			}
			if len(got) != len(tc.want) {
				t.Errorf("got %d findings, want %d: %v", len(got), len(tc.want), got)
			}
		})
	}
}
