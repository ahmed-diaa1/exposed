package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeBundle(t *testing.T, files map[string]string) string {
	t.Helper()

	type fileEntry struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sortStrings(paths)

	var entries []fileEntry
	for _, p := range paths {
		body := []byte(files[p])
		h := sha256.Sum256(body)
		entries = append(entries, fileEntry{Path: p, SHA256: hex.EncodeToString(h[:]), Size: int64(len(body))})
	}
	m := map[string]any{
		"format_version": 1,
		"tool":           "boxtriage",
		"version":        "0.1.0",
		"started":        time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC),
		"finished":       time.Date(2026, 12, 17, 9, 0, 2, 0, time.UTC),
		"host":           map[string]any{"hostname": "testhost"},
		"checks":         []any{},
		"files":          entries,
	}
	blob, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(blob)

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(n string, body []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range paths {
		add(p, []byte(files[p]))
	}
	add("manifest.json", blob)
	add("manifest.sha256", []byte(hex.EncodeToString(h[:])+"  manifest.json\n"))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "case.tar.gz")
	if err := os.WriteFile(out, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func socketsBody(lines ...string) string {
	return "# command: ss -tulpn\n# exit: 0\nNetid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
		strings.Join(lines, "\n") + "\n"
}

func mustBuild(t *testing.T, files map[string]string) Report {
	t.Helper()
	b, err := open(writeBundle(t, files))
	if err != nil {
		t.Fatal(err)
	}
	return build(b)
}

func TestSocketLinesAreReadWithTheirProcess(t *testing.T) {
	rep := mustBuild(t, map[string]string{
		"raw/sockets/ss-tulpn.txt": socketsBody(
			`tcp   LISTEN 0      4096         0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=812,fd=3))`,
		),
	})
	if len(rep.Sockets) != 1 {
		t.Fatalf("%d sockets, want 1: %+v", len(rep.Sockets), rep.Sockets)
	}
	s := rep.Sockets[0]
	if s.Proto != "tcp" || s.Address != "0.0.0.0" || s.Port != 22 {
		t.Errorf("socket = %+v", s)
	}
	if s.Process != "sshd" || s.PID != 812 {
		t.Errorf("process = %q pid %d", s.Process, s.PID)
	}
	if s.Scope != ScopeEveryInterface {
		t.Errorf("scope = %q", s.Scope)
	}
	if s.Line != 4 {
		t.Errorf("line = %d, want 4: the header lines are not sockets", s.Line)
	}
}

func TestUDPIsASocketToo(t *testing.T) {
	rep := mustBuild(t, map[string]string{
		"raw/sockets/ss-tulpn.txt": socketsBody(
			`udp   UNCONN 0      0            0.0.0.0:68         0.0.0.0:*    users:(("dhclient",pid=700,fd=6))`,
		),
	})
	if len(rep.Sockets) != 1 || rep.Sockets[0].Proto != "udp" {
		t.Fatalf("a udp socket was dropped: %+v", rep.Sockets)
	}
}

func TestAddressScope(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want string
	}{
		{"0.0.0.0", ScopeEveryInterface},
		{"*", ScopeEveryInterface},
		{"::", ScopeEveryInterface},
		{"127.0.0.1", ScopeLoopback},
		{"127.0.0.53", ScopeLoopback},
		{"::1", ScopeLoopback},
		{"10.0.0.5", ScopeAddress},
		{"192.168.1.20", ScopeAddress},
	} {
		if got := scopeOf(tc.addr); got != tc.want {
			t.Errorf("scopeOf(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}

func TestIPv6SocketsParse(t *testing.T) {
	rep := mustBuild(t, map[string]string{
		"raw/sockets/ss-tulpn.txt": socketsBody(
			`tcp   LISTEN 0      4096               [::]:22               [::]:*    users:(("sshd",pid=812,fd=4))`,
			`tcp   LISTEN 0      4096              [::1]:631              [::]:*    users:(("cupsd",pid=901,fd=7))`,
		),
	})
	if len(rep.Sockets) != 2 {
		t.Fatalf("%d sockets, want 2: %+v", len(rep.Sockets), rep.Sockets)
	}
	byScope := map[string]Socket{}
	for _, s := range rep.Sockets {
		byScope[s.Scope] = s
	}
	if s, ok := byScope[ScopeEveryInterface]; !ok || s.Address != "::" {
		t.Errorf("the [::] socket was not read as every interface: %+v", rep.Sockets)
	}
	if s, ok := byScope[ScopeLoopback]; !ok || s.Address != "::1" {
		t.Errorf("the [::1] socket was not read as loopback: %+v", rep.Sockets)
	}
}

func TestSocketWithoutProcessColumnStillCounts(t *testing.T) {
	// The collector falls back to ss -tuln when it cannot see processes, and a
	// socket list without pids is still a socket list.
	rep := mustBuild(t, map[string]string{
		"raw/sockets/ss-tuln.txt": "# command: ss -tuln\n# exit: 0\n" +
			"tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n",
	})
	if len(rep.Sockets) != 1 {
		t.Fatalf("%d sockets, want 1", len(rep.Sockets))
	}
	if rep.Sockets[0].Process != "" {
		t.Errorf("a process was invented: %q", rep.Sockets[0].Process)
	}
}

func TestFirewallDefaultDropIsCarriedToTheSocket(t *testing.T) {
	rep := mustBuild(t, map[string]string{
		"raw/sockets/ss-tulpn.txt": socketsBody(
			`tcp   LISTEN 0      4096         0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=812,fd=3))`,
		),
		"raw/firewall/iptables.txt": "# command: iptables -S\n# exit: 0\n-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n",
	})
	if !rep.Firewall.Read || rep.Firewall.DefaultIn != "drop" {
		t.Fatalf("firewall = %+v", rep.Firewall)
	}
	if !strings.Contains(rep.Sockets[0].Firewall, "default input is drop") {
		t.Errorf("the socket note does not carry the default policy: %q", rep.Sockets[0].Firewall)
	}
}

func TestAllowRuleForAPortIsFound(t *testing.T) {
	rep := mustBuild(t, map[string]string{
		"raw/sockets/ss-tulpn.txt": socketsBody(
			`tcp   LISTEN 0      4096         0.0.0.0:443        0.0.0.0:*    users:(("nginx",pid=900,fd=6))`,
		),
		"raw/firewall/iptables.txt": "# command: iptables -S\n-P INPUT DROP\n" +
			"-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT\n",
	})
	if len(rep.Firewall.PortsAllowed) != 1 || rep.Firewall.PortsAllowed[0] != 443 {
		t.Fatalf("allowed ports = %v", rep.Firewall.PortsAllowed)
	}
	if !strings.Contains(rep.Sockets[0].Firewall, "allow rule naming this port") {
		t.Errorf("the note does not mention the allow rule: %q", rep.Sockets[0].Firewall)
	}
}

func TestUFWDefaultIsRead(t *testing.T) {
	rep := mustBuild(t, map[string]string{
		"raw/sockets/ss-tulpn.txt": socketsBody(`tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*`),
		"raw/firewall/ufw.txt":     "# command: ufw status\n# exit: 0\nStatus: active\nDefault: deny (incoming), allow (outgoing)\n",
	})
	if rep.Firewall.DefaultIn != "deny" {
		t.Fatalf("default = %q, want deny: %+v", rep.Firewall.DefaultIn, rep.Firewall)
	}
}

func TestLoopbackSocketSaysTheFirewallDoesNotMatter(t *testing.T) {
	rep := mustBuild(t, map[string]string{
		"raw/sockets/ss-tulpn.txt": socketsBody(
			`tcp   LISTEN 0      4096       127.0.0.1:5432       0.0.0.0:*    users:(("postgres",pid=901,fd=4))`,
		),
	})
	if !strings.Contains(rep.Sockets[0].Firewall, "not reachable off the host") {
		t.Errorf("note = %q", rep.Sockets[0].Firewall)
	}
}

func TestNoFirewallEvidenceSaysSo(t *testing.T) {
	rep := mustBuild(t, map[string]string{
		"raw/sockets/ss-tulpn.txt": socketsBody(`tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*`),
	})
	if rep.Firewall.Read {
		t.Error("a bundle with no firewall artifact was read as having one")
	}
	if !strings.Contains(rep.Firewall.Note, "no readable firewall") {
		t.Errorf("note = %q", rep.Firewall.Note)
	}
	if !strings.Contains(rep.Sockets[0].Firewall, "no firewall evidence") {
		t.Errorf("socket note = %q", rep.Sockets[0].Firewall)
	}
}

func TestSocketsAreSortedByWhatTheyExpose(t *testing.T) {
	rep := mustBuild(t, map[string]string{
		"raw/sockets/ss-tulpn.txt": socketsBody(
			`tcp LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*`,
			`tcp LISTEN 0 4096 10.0.0.5:25 0.0.0.0:*`,
			`tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*`,
		),
	})
	var got []string
	for _, s := range rep.Sockets {
		got = append(got, s.Scope)
	}
	want := []string{ScopeEveryInterface, ScopeAddress, ScopeLoopback}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("order = %v, want %v", got, want)
	}
}

func TestFiltersAndJSON(t *testing.T) {
	path := writeBundle(t, map[string]string{
		"raw/sockets/ss-tulpn.txt": socketsBody(
			`tcp LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*`,
			`tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*`,
			`tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*`,
		),
	})

	var out, errw bytes.Buffer
	if code := run([]string{"-external-only", path}, &out, &errw); code != exitOK {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
	if strings.Contains(out.String(), "5432") {
		t.Errorf("-external-only kept a loopback socket:\n%s", out.String())
	}

	out.Reset()
	if code := run([]string{"-port", "443", "-json", path}, &out, &errw); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	var rep Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("the JSON does not parse: %v\n%s", err, out.String())
	}
	if len(rep.Sockets) != 1 || rep.Sockets[0].Port != 443 {
		t.Fatalf("the port filter kept %+v", rep.Sockets)
	}
	if rep.Tool != "exposed" || rep.Counts[ScopeEveryInterface] != 1 {
		t.Errorf("report = %+v", rep)
	}
	if rep.Sockets[0].Where == "" || rep.Sockets[0].Line == 0 {
		t.Errorf("the socket cannot be traced back to its line: %+v", rep.Sockets[0])
	}
}

func TestRefusesWhatItCannotRead(t *testing.T) {
	path := writeBundle(t, map[string]string{"raw/sockets/ss-tulpn.txt": socketsBody(`tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*`)})
	plain := filepath.Join(t.TempDir(), "notes.tar.gz")
	if err := os.WriteFile(plain, []byte("not a bundle\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"no bundle", nil},
		{"not a bundle", []string{plain}},
		{"two bundles", []string{path, path}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errw bytes.Buffer
			if code := run(tc.args, &out, &errw); code != exitProblem {
				t.Errorf("exit %d, want %d", code, exitProblem)
			}
		})
	}
}

func TestRefusesABundleEditedAfterCollection(t *testing.T) {
	path := writeBundle(t, map[string]string{"raw/sockets/ss-tulpn.txt": socketsBody(`tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*`)})

	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	gzIn, err := gzip.NewReader(in)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gzIn)
	var buf bytes.Buffer
	gzOut := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzOut)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		body := new(bytes.Buffer)
		body.ReadFrom(tr)
		if strings.HasSuffix(hdr.Name, "ss-tulpn.txt") {
			body.Reset()
			body.WriteString(socketsBody(`tcp LISTEN 0 4096 127.0.0.1:22 0.0.0.0:*`))
			hdr.Size = int64(body.Len())
		}
		tw.WriteHeader(hdr)
		tw.Write(body.Bytes())
	}
	tw.Close()
	gzOut.Close()
	in.Close()

	edited := filepath.Join(t.TempDir(), "edited.tar.gz")
	if err := os.WriteFile(edited, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := open(edited); err == nil {
		t.Fatal("a bundle edited after collection was accepted")
	}
}
