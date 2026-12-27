// Command exposed says which listening sockets in a boxtriage bundle are
// reachable from off the host, and which are only for the host itself.
//
// A socket list is a wall of lines where `127.0.0.1:5432` and `0.0.0.0:5432`
// differ by eight characters and mean completely different things. The first is
// a database only this machine can reach. The second is a database that every
// network the machine is on can reach, unless something in front of it says
// otherwise.
//
// exposed sorts the sockets by what they expose, pairs each one with whatever
// firewall evidence the bundle holds, and says in every row what it cannot
// know: binding to every interface is not the same as being reachable from the
// internet, and only the network in front of the host can settle that.
package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const version = "0.1.0"

const (
	exitOK      = 0
	exitProblem = 2
)

// ---------------------------------------------------------------- bundle

type fileEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type manifest struct {
	FormatVersion int       `json:"format_version"`
	Started       time.Time `json:"started"`
	Host          struct {
		Hostname string `json:"hostname"`
	} `json:"host"`
	Files []fileEntry `json:"files"`
}

type bundle struct {
	Path     string
	Manifest manifest
	Files    map[string][]byte
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// open reads a bundle and refuses one that is not intact: a list of what a host
// exposes, built from a bundle somebody edited, can be made to hide a port.
func open(p string) (*bundle, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("%s is not a boxtriage bundle: %v", p, err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s is not a readable bundle: %v", p, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		files[hdr.Name] = body
	}

	raw, ok := files["manifest.json"]
	if !ok {
		return nil, fmt.Errorf("%s has no manifest.json", p)
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%s has a manifest that is not JSON: %v", p, err)
	}
	if m.FormatVersion != 1 {
		return nil, fmt.Errorf("%s is manifest format %d, and this reads format 1", p, m.FormatVersion)
	}
	recorded, ok := files["manifest.sha256"]
	if !ok {
		return nil, fmt.Errorf("%s has no manifest.sha256, so the manifest itself cannot be checked", p)
	}
	if f := strings.Fields(string(recorded)); len(f) == 0 || f[0] != sum(raw) {
		return nil, fmt.Errorf("%s is not intact: manifest.json does not match the hash recorded beside it", p)
	}
	for _, fe := range m.Files {
		body, ok := files[fe.Path]
		if !ok {
			return nil, fmt.Errorf("%s is not intact: %s is listed in the manifest but missing from the bundle", p, fe.Path)
		}
		if sum(body) != fe.SHA256 {
			return nil, fmt.Errorf("%s is not intact: %s was changed after collection", p, fe.Path)
		}
	}
	return &bundle{Path: p, Manifest: m, Files: files}, nil
}

// content is the captured output of one artifact, with the collector's header
// separated from the lines that came from the host.
func content(body []byte) []line {
	text := strings.TrimSuffix(string(body), "\n")
	if text == "" {
		return nil
	}
	raw := strings.Split(text, "\n")
	start := 0
	for i, l := range raw {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "# command:") || strings.HasPrefix(t, "# file:") ||
			strings.HasPrefix(t, "# exit:") || strings.HasPrefix(t, "# error:") {
			start = i + 1
			continue
		}
		break
	}
	out := make([]line, 0, len(raw)-start)
	for i := start; i < len(raw); i++ {
		if strings.TrimSpace(raw[i]) == "" {
			continue
		}
		out = append(out, line{n: i + 1, text: raw[i]})
	}
	return out
}

type line struct {
	n    int
	text string
}

// ---------------------------------------------------------------- sockets

// Socket is one listening socket as ss reported it.
type Socket struct {
	Proto    string `json:"proto"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Scope    string `json:"scope"`
	Process  string `json:"process,omitempty"`
	PID      int    `json:"pid,omitempty"`
	Where    string `json:"where"`
	Line     int    `json:"line"`
	Firewall string `json:"firewall,omitempty"`
}

const (
	// ScopeEveryInterface is a socket on 0.0.0.0 or ::, which is every network
	// the host is on, subject to whatever filters in front of it.
	ScopeEveryInterface = "every interface"
	// ScopeAddress is a socket bound to one address the host holds.
	ScopeAddress = "one address"
	// ScopeLoopback is a socket only this host can reach.
	ScopeLoopback = "loopback only"
)

var procRe = regexp.MustCompile(`\(\("([^"]+)",pid=([0-9]+)`)

// parseSocket reads one ss line. ss prints a header line first, which is
// skipped by requiring a known protocol in the first column.
func parseSocket(text string) (Socket, bool) {
	f := strings.Fields(text)
	if len(f) < 5 {
		return Socket{}, false
	}
	proto := strings.ToLower(f[0])
	switch proto {
	case "tcp", "udp", "tcp6", "udp6", "raw", "raw6":
	default:
		return Socket{}, false
	}
	// ss -tulpn prints LISTEN for tcp and UNCONN for udp, which is still a
	// socket waiting for packets.
	state := strings.ToUpper(f[1])
	if state != "LISTEN" && state != "UNCONN" {
		return Socket{}, false
	}
	addr, port, ok := splitAddr(f[4])
	if !ok {
		return Socket{}, false
	}
	s := Socket{Proto: proto, Address: addr, Port: port, Scope: scopeOf(addr)}
	if m := procRe.FindStringSubmatch(text); m != nil {
		s.Process = m[1]
		s.PID, _ = strconv.Atoi(m[2])
	}
	return s, true
}

// splitAddr turns "0.0.0.0:22", "*:22" or "[::]:22" into an address and a port.
func splitAddr(s string) (string, int, bool) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return "", 0, false
	}
	host := strings.Trim(s[:i], "[]")
	port, err := strconv.Atoi(s[i+1:])
	if err != nil {
		return "", 0, false
	}
	return host, port, true
}

func scopeOf(addr string) string {
	switch addr {
	case "0.0.0.0", "*", "::", "":
		return ScopeEveryInterface
	case "127.0.0.1", "::1", "localhost":
		return ScopeLoopback
	}
	if strings.HasPrefix(addr, "127.") {
		return ScopeLoopback
	}
	return ScopeAddress
}

// ---------------------------------------------------------------- firewall

// Firewall is what the bundle's firewall artifacts can actually settle.
type Firewall struct {
	Read         bool   `json:"read"`
	DefaultIn    string `json:"default_in,omitempty"`
	Source       string `json:"source,omitempty"`
	Note         string `json:"note,omitempty"`
	PortsAllowed []int  `json:"ports_allowed,omitempty"`
}

var (
	iptablesPolicy = regexp.MustCompile(`^-P\s+INPUT\s+(ACCEPT|DROP|REJECT)`)
	nftPolicy      = regexp.MustCompile(`policy\s+(accept|drop|reject)`)
	ufwDefault     = regexp.MustCompile(`(?i)^Default:\s+(allow|deny|reject)\s+\(incoming\)`)
	allowRule      = regexp.MustCompile(`(?i)(ACCEPT|allow|accept)`)
	portInRule     = regexp.MustCompile(`(?i)(?:dport|dpt:|-p\s+tcp\s+--dport|to any port)\s*=?\s*([0-9]{1,5})`)
)

// readFirewall reads whatever firewall evidence the bundle holds. It reports
// the default policy and the ports an allow rule names, and nothing more: a
// ruleset is a program, and guessing at what it does from a grep is how a
// report ends up wrong in the confident direction.
func readFirewall(b *bundle) Firewall {
	fw := Firewall{}
	for _, p := range []string{"raw/firewall/iptables.txt", "raw/firewall/nft.txt", "raw/firewall/ufw.txt"} {
		body, ok := b.Files[p]
		if !ok {
			continue
		}
		lines := content(body)
		if len(lines) == 0 {
			continue
		}
		fw.Read = true
		if fw.Source == "" {
			fw.Source = p
		}
		for _, l := range lines {
			t := strings.TrimSpace(l.text)
			if m := iptablesPolicy.FindStringSubmatch(t); m != nil && fw.DefaultIn == "" {
				fw.DefaultIn = strings.ToLower(m[1])
				fw.Source = p
			}
			if m := ufwDefault.FindStringSubmatch(t); m != nil && fw.DefaultIn == "" {
				fw.DefaultIn = strings.ToLower(m[1])
				fw.Source = p
			}
			if strings.Contains(strings.ToLower(t), "policy") && fw.DefaultIn == "" {
				if m := nftPolicy.FindStringSubmatch(t); m != nil {
					fw.DefaultIn = strings.ToLower(m[1])
					fw.Source = p
				}
			}
			if allowRule.MatchString(t) {
				if m := portInRule.FindStringSubmatch(t); m != nil {
					if port, err := strconv.Atoi(m[1]); err == nil {
						fw.PortsAllowed = append(fw.PortsAllowed, port)
					}
				}
			}
		}
	}
	if !fw.Read {
		fw.Note = "this bundle holds no readable firewall ruleset, so nothing here says whether a socket is filtered"
	} else if fw.DefaultIn == "" {
		fw.Note = "a ruleset was readable but its default input policy could not be found, so filtering is unknown"
	}
	sort.Ints(fw.PortsAllowed)
	return fw
}

// ---------------------------------------------------------------- report

// Report is the whole answer.
type Report struct {
	Tool     string         `json:"tool"`
	Version  string         `json:"version"`
	Bundle   string         `json:"bundle"`
	Host     string         `json:"host"`
	Firewall Firewall       `json:"firewall"`
	Sockets  []Socket       `json:"sockets"`
	Counts   map[string]int `json:"counts"`
	Note     string         `json:"note,omitempty"`
}

func build(b *bundle) Report {
	rep := Report{
		Tool:     "exposed",
		Version:  version,
		Bundle:   b.Path,
		Host:     b.Manifest.Host.Hostname,
		Firewall: readFirewall(b),
		Counts:   map[string]int{},
	}

	// ss -tulpn keeps the process column only when it is allowed to; the
	// collector falls back to ss -tuln, which is still a socket list.
	for _, p := range []string{"raw/sockets/ss-tulpn.txt", "raw/sockets/ss-tuln.txt"} {
		body, ok := b.Files[p]
		if !ok {
			continue
		}
		for _, l := range content(body) {
			s, ok := parseSocket(l.text)
			if !ok {
				continue
			}
			s.Where, s.Line = p, l.n
			s.Firewall = firewallNote(rep.Firewall, s)
			rep.Sockets = append(rep.Sockets, s)
		}
	}

	sort.SliceStable(rep.Sockets, func(i, j int) bool {
		ri, rj := scopeRank(rep.Sockets[i].Scope), scopeRank(rep.Sockets[j].Scope)
		if ri != rj {
			return ri < rj
		}
		if rep.Sockets[i].Port != rep.Sockets[j].Port {
			return rep.Sockets[i].Port < rep.Sockets[j].Port
		}
		return rep.Sockets[i].Proto < rep.Sockets[j].Proto
	})
	for _, s := range rep.Sockets {
		rep.Counts[s.Scope]++
	}
	if len(rep.Sockets) == 0 {
		rep.Note = "the bundle holds no listening socket list, so this says nothing about what the host exposes"
	}
	return rep
}

func scopeRank(scope string) int {
	switch scope {
	case ScopeEveryInterface:
		return 0
	case ScopeAddress:
		return 1
	default:
		return 2
	}
}

// firewallNote says what the firewall evidence adds for one socket, and never
// more than that.
func firewallNote(fw Firewall, s Socket) string {
	if s.Scope == ScopeLoopback {
		return "not reachable off the host, whatever the firewall says"
	}
	if !fw.Read {
		return "no firewall evidence in this bundle"
	}
	if fw.DefaultIn == "" {
		return "firewall read, default input policy unknown"
	}
	for _, port := range fw.PortsAllowed {
		if port == s.Port {
			return "the ruleset has an allow rule naming this port"
		}
	}
	switch fw.DefaultIn {
	case "drop", "deny", "reject":
		return "the ruleset's default input is " + fw.DefaultIn + " and no allow rule names this port"
	default:
		return "the ruleset's default input is " + fw.DefaultIn
	}
}

// ---------------------------------------------------------------- cli

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("exposed", flag.ContinueOnError)
	fs.SetOutput(errw)
	fs.Usage = func() {
		fmt.Fprint(errw, `exposed `+version+`

Says which listening sockets in a boxtriage bundle are reachable from off the
host, and which are only for the host itself.

  exposed [-json] [-external-only] [-port N] bundle.tar.gz

  -json            machine readable report
  -external-only   only the sockets that are not loopback only
  -port N          only this port, repeatable
`)
	}
	asJSON := fs.Bool("json", false, "machine readable report")
	externalOnly := fs.Bool("external-only", false, "only sockets that are not loopback only")
	var ports intList
	fs.Var(&ports, "port", "only this port, repeatable")

	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		fmt.Fprintln(out, "exposed "+version)
		return exitOK
	}
	if err := fs.Parse(reorder(args, map[string]bool{"-port": true, "--port": true})); err != nil {
		return exitProblem
	}
	if fs.NArg() != 1 {
		fs.Usage()
		fmt.Fprintln(errw, "exposed: one bundle is needed")
		return exitProblem
	}

	b, err := open(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(errw, "exposed: %v\n", err)
		return exitProblem
	}
	rep := build(b)

	var kept []Socket
	for _, s := range rep.Sockets {
		if *externalOnly && s.Scope == ScopeLoopback {
			continue
		}
		if len(ports) > 0 && !ports.has(s.Port) {
			continue
		}
		kept = append(kept, s)
	}
	rep.Sockets = kept
	rep.Counts = map[string]int{}
	for _, s := range kept {
		rep.Counts[s.Scope]++
	}

	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return exitProblem
		}
		return exitOK
	}
	printReport(out, rep)
	return exitOK
}

func printReport(w io.Writer, rep Report) {
	fmt.Fprintf(w, "exposed %s\n", version)
	fmt.Fprintf(w, "bundle  %s  host %s\n", rep.Bundle, orDefault(rep.Host, "unknown"))
	if rep.Firewall.Read {
		fmt.Fprintf(w, "firewall  %s  default input %s\n", rep.Firewall.Source, orDefault(rep.Firewall.DefaultIn, "unknown"))
	} else {
		fmt.Fprintf(w, "firewall  nothing readable in this bundle\n")
	}

	if rep.Note != "" {
		fmt.Fprintf(w, "\n%s\n", rep.Note)
		return
	}
	fmt.Fprintf(w, "sockets   %d  %d on every interface, %d on one address, %d loopback only\n",
		len(rep.Sockets), rep.Counts[ScopeEveryInterface], rep.Counts[ScopeAddress], rep.Counts[ScopeLoopback])

	last := ""
	for _, s := range rep.Sockets {
		if s.Scope != last {
			fmt.Fprintf(w, "\n%s\n", s.Scope)
			last = s.Scope
		}
		who := s.Process
		if who == "" {
			who = "process unknown"
		}
		fmt.Fprintf(w, "  %-5s %-24s %-18s %s\n", s.Proto, net(s.Address, s.Port), trim(who, 18), s.Firewall)
		fmt.Fprintf(w, "        %s:%d\n", s.Where, s.Line)
	}
	fmt.Fprintf(w, "\nA socket on every interface is reachable from every network the host is on,\n"+
		"unless something in front of it filters it. This bundle cannot see that\n"+
		"something: routing, NAT and the network's own firewall are not in it.\n")
}

func net(addr string, port int) string {
	if strings.Contains(addr, ":") {
		return "[" + addr + "]:" + strconv.Itoa(port)
	}
	return addr + ":" + strconv.Itoa(port)
}

func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

type intList []int

func (l *intList) String() string {
	parts := make([]string, 0, len(*l))
	for _, v := range *l {
		parts = append(parts, strconv.Itoa(v))
	}
	return strings.Join(parts, ",")
}

func (l *intList) Set(v string) error {
	n, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("%q is not a port number", v)
	}
	*l = append(*l, n)
	return nil
}

func (l intList) has(port int) bool {
	for _, v := range l {
		if v == port {
			return true
		}
	}
	return false
}

// reorder moves flags to the front so they may follow the bundle argument.
func reorder(args []string, withValue map[string]bool) []string {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if withValue[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		rest = append(rest, a)
	}
	return append(flags, rest...)
}

func trim(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
