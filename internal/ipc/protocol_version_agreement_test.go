package ipc

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The C bridge declares its own copy of the protocol version, because a #define
// cannot be imported from Go. Two copies of a constant is two chances to bump one
// and forget the other, and the failure is quiet in the worst way: the module
// refuses every reply the broker sends, so every login on the host fails with a
// "broker speaks protocol version N" line and nothing else looks wrong.
//
// This test is plain text parsing on purpose. It has no build tag and does not
// need cgo, PAM headers, or Linux, so it runs on the developer's macOS machine
// where the C half cannot even be compiled — which is precisely where the two
// constants are most likely to drift apart.
func TestCBridgeProtocolVersionAgrees(t *testing.T) {
	header := filepath.Join("..", "..", "cmd", "pam-module", "cgo_bridge.h")
	src, err := os.ReadFile(header)
	if err != nil {
		t.Fatalf("read %s: %v", header, err)
	}

	// A #define, not a comment mentioning one: anchored to the start of a line.
	re := regexp.MustCompile(`(?m)^#define[ \t]+PROTOCOL_VERSION[ \t]+(\d+)`)
	m := re.FindSubmatch(src)
	if m == nil {
		t.Fatalf("no `#define PROTOCOL_VERSION <n>` in %s; if the C bridge stopped "+
			"declaring a version, this test is what tells you the contract lost an end", header)
	}

	got, err := strconv.Atoi(string(m[1]))
	if err != nil {
		t.Fatalf("PROTOCOL_VERSION %q in %s is not a number: %v", m[1], header, err)
	}
	if got != ProtocolVersion {
		t.Errorf("PROTOCOL_VERSION is %d in %s but internal/ipc.ProtocolVersion is %d.\n"+
			"Bump both together, and update docs/wire-protocol.md: the module would "+
			"refuse every reply from this broker.", got, header, ProtocolVersion)
	}
}

// The spec is part of the contract, not commentary on it, so a version bump that
// leaves the document behind is a bug the same way a stale comment is. This only
// checks that the document exists and names the current version — it cannot check
// that the prose is right.
func TestWireProtocolSpecNamesTheCurrentVersion(t *testing.T) {
	spec := filepath.Join("..", "..", "docs", "wire-protocol.md")
	src, err := os.ReadFile(spec)
	if err != nil {
		t.Fatalf("read %s: %v", spec, err)
	}

	want := "version " + strconv.Itoa(ProtocolVersion)
	re := regexp.MustCompile(`(?i)\bversion[ \t]+` + strconv.Itoa(ProtocolVersion) + `\b`)
	if !re.Match(src) {
		t.Errorf("%s never mentions %q, but internal/ipc.ProtocolVersion is %d; "+
			"the spec is the contract two implementations share, so a version bump "+
			"has to reach it", spec, want, ProtocolVersion)
	}
}

// errorCodeLiteral matches the shape every wire error code has: upper case, with
// at least one underscore. Almost nothing else in the scanned files is spelled that
// way, so a new literal of this shape is a new code until shown otherwise, and
// notErrorCodes is where it is shown otherwise.
var errorCodeLiteral = regexp.MustCompile(`"([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)"`)

// notErrorCodes are the literals of that shape that never go on the wire, each with
// the reason. Every entry must still be found by the scan, so one cannot outlive the
// literal it excuses and later hide a code of the same name.
var notErrorCodes = map[string]string{
	"OAUTH2_PAM_SESSION_ID": "the PAM environment variable the module carries the session id in (#161)",
}

// TestEveryErrorCodeOnTheWireIsRegistered is #149's check. AUTHENTICATION_DENIED
// went out on every denial from v0.2.0 on and was never in the spec's registry,
// which a second implementation found by reading both; nothing here would have,
// because the registry is prose and the codes are string literals in three
// directories. This reads both and requires the literals to be a subset of the
// registry.
//
// It scans the broker (pkg/auth), the IPC server (internal/ipc), and the C module
// (cmd/pam-module), which between them are every place a code is sent or read in
// this repository. Test files are skipped: they spell codes they expect not to
// receive.
func TestEveryErrorCodeOnTheWireIsRegistered(t *testing.T) {
	root := filepath.Join("..", "..")
	registered := registeredErrorCodes(t, filepath.Join(root, "docs", "wire-protocol.md"))

	dirs := []string{
		filepath.Join(root, "pkg", "auth"),
		filepath.Join(root, "internal", "ipc"),
		filepath.Join(root, "cmd", "pam-module"),
	}
	seen := 0
	exempted := map[string]bool{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, e := range entries {
			name := e.Name()
			ext := filepath.Ext(name)
			if e.IsDir() || strings.HasSuffix(name, "_test.go") || (ext != ".go" && ext != ".c" && ext != ".h") {
				continue
			}
			path := filepath.Join(dir, name)
			src, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			for _, m := range errorCodeLiteral.FindAllSubmatch(src, -1) {
				seen++
				code := string(m[1])
				if _, ok := notErrorCodes[code]; ok {
					exempted[code] = true
					continue
				}
				if !registered[code] {
					t.Errorf("%s uses error code %s, which docs/wire-protocol.md does not register; "+
						"add a row to the registry (and say its status and retryability) or stop sending it",
						path, code)
				}
			}
		}
	}
	for literal, why := range notErrorCodes {
		if !exempted[literal] {
			t.Errorf("notErrorCodes exempts %s (%s), which no scanned file uses any more; "+
				"remove the entry", literal, why)
		}
	}
	// A scan that finds nothing passes whatever the spec says, so make sure it
	// found the codes it is known to find.
	if seen == 0 || !registered["RATE_LIMITED"] || !registered["SESSION_EXPIRED"] {
		t.Fatalf("scanned %d literals and read %d registered codes; the scan or the registry "+
			"parse has stopped working and this test is checking nothing", seen, len(registered))
	}
}

// registeredErrorCodes reads the "Error codes and retryability" section of the
// spec: the first cell of each registry table row, and the codes the section's
// bullets introduce in bold (RATE_LIMITED, UNSUPPORTED_PROTOCOL), which have
// prose of their own rather than a row.
func registeredErrorCodes(t *testing.T, spec string) map[string]bool {
	t.Helper()
	src, err := os.ReadFile(spec)
	if err != nil {
		t.Fatalf("read %s: %v", spec, err)
	}
	text := string(src)
	start := strings.Index(text, "### Error codes and retryability")
	if start < 0 {
		t.Fatalf("%s has no \"### Error codes and retryability\" section", spec)
	}
	section := text[start:]
	if end := strings.Index(section[1:], "\n## "); end >= 0 {
		section = section[:end+1]
	}

	code := regexp.MustCompile("`([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)`")
	bullet := regexp.MustCompile("(?m)^- \\*\\*`([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)`")
	registered := map[string]bool{}
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		firstCell := strings.SplitN(line[1:], "|", 2)[0]
		for _, m := range code.FindAllStringSubmatch(firstCell, -1) {
			registered[m[1]] = true
		}
	}
	for _, m := range bullet.FindAllStringSubmatch(section, -1) {
		registered[m[1]] = true
	}
	return registered
}
