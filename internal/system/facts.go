// Package system inspects the machine the installer runs on: operating
// system, CPU architecture, memory, disk space, IPv6 addresses, SSH ports and
// the firewall manager. It also builds the firewall commands that open the
// Tor ORPort and offers small read-only network checks.
//
// Everything that reads files or runs programs goes through a host.Host, so
// tests use host.Fake. The few probes that cannot (network interfaces and
// statfs) are side-effect-free library calls behind package variables.
package system

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/ljkx/tor-relay-setup/internal/host"
)

// probeTimeout bounds every read-only command Detect runs, so one hanging
// program (a stuck nft, an sshd waiting on DNS) cannot stall the installer.
const probeTimeout = 2 * time.Second

// Facts describes the target machine.
type Facts struct {
	OSID, VersionID, Codename, PrettyName string

	// Arch is the dpkg architecture (amd64, arm64, armhf, ...), from
	// `dpkg --print-architecture` with a runtime.GOARCH fallback.
	Arch string

	Hostname    string
	MemTotalMiB int // 0 when /proc/meminfo is unreadable
	DiskFreeMiB int // free space for /var as seen by unprivileged users; 0 if unknown
	Systemd     bool

	// IPv6 lists global unicast IPv6 addresses of up, non-loopback
	// interfaces (link-local, ULA fc00::/7 and loopback excluded).
	IPv6 []string
	// IPv4 lists public IPv4 addresses of up, non-loopback interfaces
	// (private, shared 100.64.0.0/10 and link-local ranges excluded); empty
	// behind NAT.
	IPv4 []string

	// SSHPorts is the sorted, de-duplicated union of `sshd -T` ports, the
	// ports an active ssh.socket listens on, the server port of
	// $SSH_CONNECTION, and Port and ListenAddress lines in sshd_config (and
	// sshd_config.d/*.conf). It defaults to [22] when nothing is found.
	SSHPorts []int

	Firewall Firewall
	EUID     int
}

// Package variables for the probes that do not go through host.Host;
// tests replace them.
var (
	interfaceAddrs = defaultInterfaceAddrs
	diskFree       = DiskFree
	osHostname     = os.Hostname
	parentPID      = os.Getppid
)

// Detect gathers Facts, running independent probes concurrently. Optional
// probes that fail leave their field at its zero value (or a documented
// fallback); only a missing os-release file is an error. env looks up
// environment variables and defaults to os.Getenv.
func Detect(ctx context.Context, h host.Host, env func(string) string) (Facts, error) {
	if env == nil {
		env = os.Getenv
	}
	f := Facts{EUID: os.Geteuid()}

	// Each goroutine writes only its own fields of f.
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error { return f.detectOS(gctx, h) })
	g.Go(func() error {
		if data, err := h.ReadFile("/proc/meminfo"); err == nil {
			f.MemTotalMiB = ParseMemTotalMiB(data)
		}
		return nil
	})
	g.Go(func() error {
		info, err := h.Stat("/run/systemd/system")
		f.Systemd = err == nil && info.IsDir()
		return nil
	})
	g.Go(func() error { f.Arch = detectArch(gctx, h); return nil })
	g.Go(func() error { f.Hostname = detectHostname(h); return nil })
	g.Go(func() error {
		if mib, _, err := diskFree("/var"); err == nil {
			f.DiskFreeMiB = mib
		}
		return nil
	})
	g.Go(func() error { f.IPv4, f.IPv6 = localIPs(); return nil })
	g.Go(func() error { f.SSHPorts = detectSSHPorts(gctx, h, env); return nil })
	g.Go(func() error { f.Firewall = DetectFirewall(gctx, h); return nil })
	if err := g.Wait(); err != nil {
		return Facts{}, err
	}
	return f, nil
}

// detectOS fills the os-release fields. /usr/lib/os-release is the
// documented fallback when /etc/os-release is absent.
func (f *Facts) detectOS(ctx context.Context, h host.Host) error {
	data, err := h.ReadFile("/etc/os-release")
	if err != nil {
		var ferr error
		if data, ferr = h.ReadFile("/usr/lib/os-release"); ferr != nil {
			return fmt.Errorf("cannot read /etc/os-release; unsupported system: %w", err)
		}
	}
	kv := ParseOSRelease(data)
	f.OSID = kv["ID"]
	f.VersionID = kv["VERSION_ID"]
	f.Codename = kv["VERSION_CODENAME"]
	if f.Codename == "" {
		f.Codename = kv["UBUNTU_CODENAME"]
	}
	f.PrettyName = kv["PRETTY_NAME"]
	if f.PrettyName == "" {
		f.PrettyName = strings.TrimSpace(f.OSID + " " + f.VersionID)
	}
	if f.Codename == "" {
		if _, err := h.LookPath("lsb_release"); err == nil {
			if out, err := probe(ctx, h, "lsb_release", "-cs"); err == nil {
				f.Codename = firstField(out)
			}
		}
	}
	return nil
}

// probe runs a read-only command with probeTimeout, untranslated (ufw
// localises "Status: active", for example).
func probe(ctx context.Context, h host.Host, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	res, err := h.Run(ctx, host.Command{Name: name, Args: args, Env: []string{"LC_ALL=C"}})
	return res.Output, err
}

func firstField(s string) string {
	if fields := strings.Fields(s); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// goarchToDpkg maps Go architecture names to Debian ones where they differ.
var goarchToDpkg = map[string]string{
	"386":      "i386",
	"arm":      "armhf",
	"ppc64le":  "ppc64el",
	"mips64le": "mips64el",
	"mipsle":   "mipsel",
}

func detectArch(ctx context.Context, h host.Host) string {
	if out, err := probe(ctx, h, "dpkg", "--print-architecture"); err == nil {
		if arch := firstField(out); arch != "" {
			return arch
		}
	}
	if arch, ok := goarchToDpkg[runtime.GOARCH]; ok {
		return arch
	}
	return runtime.GOARCH
}

func detectHostname(h host.Host) string {
	for _, p := range []string{"/proc/sys/kernel/hostname", "/etc/hostname"} {
		if data, err := h.ReadFile(p); err == nil {
			if name := firstField(string(data)); name != "" {
				return name
			}
		}
	}
	name, _ := osHostname()
	return name
}

// ParseOSRelease parses os-release(5) content: KEY=value lines with shell
// quoting. Blank lines, comments and malformed lines are skipped; single
// quotes are literal, double quotes honour \" \\ \$ and \` escapes, and an
// unquoted value ends at whitespace.
func ParseOSRelease(data []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		key, raw, ok := strings.Cut(line, "=")
		if !ok || !validEnvKey(key) {
			continue
		}
		out[key] = shellValue(raw)
	}
	return out
}

func validEnvKey(k string) bool {
	if k == "" {
		return false
	}
	for i, r := range k {
		switch {
		case r == '_', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// shellValue decodes one shell word as os-release uses it.
func shellValue(s string) string {
	var b strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch quote {
		case '\'':
			if c == '\'' {
				quote = 0
			} else {
				b.WriteByte(c)
			}
		case '"':
			switch {
			case c == '"':
				quote = 0
			case c == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\", s[i+1]) >= 0:
				i++
				b.WriteByte(s[i])
			default:
				b.WriteByte(c)
			}
		default:
			switch {
			case c == '\'' || c == '"':
				quote = c
			case c == '\\' && i+1 < len(s):
				i++
				b.WriteByte(s[i])
			case c == ' ' || c == '\t':
				return b.String()
			default:
				b.WriteByte(c)
			}
		}
	}
	return b.String()
}

// ParseMemTotalMiB returns MemTotal from /proc/meminfo in MiB, or 0.
func ParseMemTotalMiB(meminfo []byte) int {
	for _, line := range strings.Split(string(meminfo), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "MemTotal:" {
			continue
		}
		kib, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || kib < 0 {
			return 0
		}
		if len(fields) > 2 && !strings.EqualFold(fields[2], "kB") {
			return 0
		}
		return int(kib / 1024)
	}
	return 0
}

// detectSSHPorts collects the ports sshd listens on; see Facts.SSHPorts.
func detectSSHPorts(ctx context.Context, h host.Host, env func(string) string) []int {
	var ports []int

	sshd := "sshd"
	if _, err := h.LookPath(sshd); err != nil {
		sshd = ""
		if _, err := h.Stat("/usr/sbin/sshd"); err == nil {
			sshd = "/usr/sbin/sshd"
		}
	}
	if sshd != "" {
		if out, err := probe(ctx, h, sshd, "-T"); err == nil {
			ports = append(ports, ParseSSHPorts([]byte(out))...)
		}
	}

	// Ubuntu starts sshd from ssh.socket, whose ports sshd does not know.
	if out, err := probe(ctx, h, "systemctl", "show", "ssh.socket", "sshd.socket", "--property=ActiveState,Listen"); err == nil {
		ports = append(ports, ParseSocketPorts([]byte(out))...)
	}

	// SSH_CONNECTION: client-ip client-port server-ip server-port
	conn := env("SSH_CONNECTION")
	if conn == "" {
		conn = ancestorSSHConnection(h)
	}
	if fields := strings.Fields(conn); len(fields) == 4 {
		if p, ok := parsePort(fields[3]); ok {
			ports = append(ports, p)
		}
	}

	configs := []string{"/etc/ssh/sshd_config"}
	if more, err := h.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		configs = append(configs, more...)
	}
	for _, path := range configs {
		if data, err := h.ReadFile(path); err == nil {
			ports = append(ports, ParseSSHPorts(data)...)
		}
	}

	if len(ports) == 0 {
		return []int{22}
	}
	slices.Sort(ports)
	return slices.Compact(ports)
}

// ancestorSSHConnection returns SSH_CONNECTION from the closest parent process
// that has it: sudo does not pass it on, but the login shell above sudo (or
// the tmux server) still carries it.
func ancestorSSHConnection(h host.Host) string {
	pid := parentPID()
	for range 32 {
		if pid <= 1 {
			break
		}
		dir := "/proc/" + strconv.Itoa(pid)
		if data, err := h.ReadFile(dir + "/environ"); err == nil {
			for kv := range strings.SplitSeq(string(data), "\x00") {
				if v, ok := strings.CutPrefix(kv, "SSH_CONNECTION="); ok {
					return v
				}
			}
		}
		// stat is "pid (comm) state ppid ..."; comm may hold spaces and ')'.
		stat, err := h.ReadFile(dir + "/stat")
		if err != nil {
			break
		}
		fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
		if len(fields) < 2 {
			break
		}
		pid, _ = strconv.Atoi(fields[1])
	}
	return ""
}

// ParseSocketPorts extracts the TCP ports of active units from `systemctl
// show --property=ActiveState,Listen` output, which has one block per unit
// with lines like "Listen=[::]:22 (Stream)".
func ParseSocketPorts(show []byte) []int {
	var ports []int
	for unit := range strings.SplitSeq(string(show), "\n\n") {
		if !slices.Contains(strings.Fields(unit), "ActiveState=active") {
			continue
		}
		for line := range strings.Lines(unit) {
			if v, ok := strings.CutPrefix(line, "Listen="); ok {
				if p, ok := addrPort(firstField(v)); ok {
					ports = append(ports, p)
				}
			}
		}
	}
	return ports
}

// addrPort returns the port of "host:port" or "[ipv6]:port".
func addrPort(s string) (int, bool) {
	_, port, err := net.SplitHostPort(s)
	if err != nil {
		return 0, false
	}
	return parsePort(port)
}

// ParseSSHPorts extracts the ports from sshd_config syntax or `sshd -T`
// output: Port values ("port 22") and ListenAddress values that carry their
// own port ("listenaddress 0.0.0.0:2222"), which override Port. Keywords are
// case-insensitive, "Port=22" is accepted, comments and invalid ports are
// ignored. sshd listens on every such line, so all of them are returned.
func ParseSSHPorts(config []byte) []int {
	var ports []int
	for _, line := range strings.Split(string(config), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		key, value, ok := cutKeyword(line)
		if !ok {
			continue
		}
		var p int
		switch strings.ToLower(key) {
		case "port":
			p, ok = parsePort(firstField(value))
		case "listenaddress":
			p, ok = addrPort(firstField(value))
		default:
			continue
		}
		if ok {
			ports = append(ports, p)
		}
	}
	return ports
}

// cutKeyword splits "Keyword value" or "Keyword=value".
func cutKeyword(line string) (key, value string, ok bool) {
	i := strings.IndexAny(line, " \t=")
	if i <= 0 {
		return "", "", false
	}
	key = line[:i]
	value = strings.TrimLeft(line[i:], " \t")
	value = strings.TrimPrefix(value, "=")
	return key, strings.TrimSpace(value), true
}

func parsePort(s string) (int, bool) {
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

// RequiredRAMMiB is the memory Tor recommends for the relay type.
func RequiredRAMMiB(exit bool) int {
	if exit {
		return 1536
	}
	return 512
}

// Problems lists the reasons the installer cannot target this machine; it is
// empty when the system is supported (Linux is assumed): Debian or Ubuntu
// with a known codename on amd64 or arm64, running systemd.
func (f Facts) Problems() []string {
	var out []string
	name := f.PrettyName
	if name == "" {
		name = strings.TrimSpace(f.OSID + " " + f.VersionID)
	}
	if name == "" {
		name = "unknown"
	}
	switch f.OSID {
	case "debian", "ubuntu":
		if f.Codename == "" {
			out = append(out, fmt.Sprintf("could not detect the Debian/Ubuntu release codename for %s", name))
		}
	default:
		out = append(out, fmt.Sprintf("unsupported OS %s: only Debian and Ubuntu releases with a Tor Project apt suite are supported", name))
	}
	switch f.Arch {
	case "amd64", "arm64":
	default:
		arch := f.Arch
		if arch == "" {
			arch = "unknown"
		}
		out = append(out, fmt.Sprintf("unsupported CPU architecture %q: the Tor Project apt repository offers amd64 and arm64 packages", arch))
	}
	if !f.Systemd {
		out = append(out, "systemd is not running (/run/systemd/system is missing); it is required to manage the tor service")
	}
	return out
}

// defaultInterfaceAddrs returns the addresses of up, non-loopback interfaces.
func defaultInterfaceAddrs() ([]net.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []net.Addr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		out = append(out, addrs...)
	}
	return out, nil
}

// localIPs returns the public IPv4 and global IPv6 interface addresses.
func localIPs() (v4, v6 []string) {
	addrs, err := interfaceAddrs()
	if err != nil {
		return nil, nil
	}
	add := func(out []string, ip net.IP) []string {
		if s := ip.String(); !slices.Contains(out, s) {
			return append(out, s)
		}
		return out
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		switch {
		case IsGlobalIPv6(ip):
			v6 = add(v6, ip)
		case IsPublicIPv4(ip):
			v4 = add(v4, ip.To4())
		}
	}
	return v4, v6
}

// sharedIPv4 is the carrier-grade NAT range (RFC 6598).
var sharedIPv4 = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// IsPublicIPv4 reports whether ip is an IPv4 address reachable from the
// internet: global unicast, not private (RFC 1918), not shared address
// space (RFC 6598), not loopback or link-local.
func IsPublicIPv4(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4.IsGlobalUnicast() && !v4.IsPrivate() && !sharedIPv4.Contains(v4)
}

// IsGlobalIPv6 reports whether ip is a global unicast IPv6 address suitable
// for an IPv6 ORPort: not IPv4 (or IPv4-mapped), loopback, link-local,
// multicast, unspecified or unique-local (fc00::/7).
func IsGlobalIPv6(ip net.IP) bool {
	return len(ip) == net.IPv6len && ip.To4() == nil && ip.IsGlobalUnicast() && !ip.IsPrivate()
}
