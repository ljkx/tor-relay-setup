package relay

import (
	"regexp"
	"strings"
)

// SelfTest summarises Tor's ORPort reachability self-test notices.
type SelfTest struct {
	IPv4   bool // the IPv4 ORPort (or an unaddressed legacy notice) was confirmed
	IPv6   bool // the bracketed IPv6 ORPort was confirmed
	Failed bool // Tor could not confirm an ORPort, so it publishes no descriptor
	// FailedFamily is "IPv4" or "IPv6" when only that one failed.
	FailedFamily string
	// Address is the IPv4 address of the last success notice that named
	// one: the relay's public address as the network sees it.
	Address string
}

var (
	// Tor 0.4.5+ includes the tested address, e.g. "Self-testing indicates
	// your ORPort 203.0.113.5:9001 is reachable from the outside. Excellent."
	// (src/feature/relay/selftest.c). Older releases omit the address.
	selfTestOKRe = regexp.MustCompile(`Self-testing indicates your ORPort (\S+ )?is reachable from the outside\. Excellent\.`)
	// Current wording lives in src/feature/relay/relay_periodic.c; the older
	// "confirm that its ORPort is reachable" wording is kept for old relays,
	// which also printed the address as "Your server (addr:port) has not...".
	selfTestFailRe = regexp.MustCompile(`Your server (\([^)]*\) )?has not managed to confirm (reachability for its ORPort|that its ORPort is reachable)`)
	// The addresses a failure notice names, e.g. "... for its ORPort(s) at
	// 203.0.113.5:9001. Relays do not publish descriptors until ...".
	addrV4Re = regexp.MustCompile(`\b\d+\.\d+\.\d+\.\d+:`)
	addrV6Re = regexp.MustCompile(`\[[0-9a-fA-F]*:`)
)

// ParseSelfTest scans a Tor log for ORPort self-test results. A success
// notice whose address is bracketed ([addr]:port) counts as IPv6; any other
// success notice, including the legacy form without an address, as IPv4.
// The latest notice of an address family wins, and a new tor process tests
// again, so an earlier failure no longer counts.
func ParseSelfTest(log string) SelfTest {
	var st SelfTest
	var fail4, fail6 bool
	for line := range strings.Lines(log) {
		if m := selfTestOKRe.FindStringSubmatch(line); m != nil {
			if strings.HasPrefix(m[1], "[") {
				st.IPv6, fail6 = true, false
			} else {
				st.IPv4, fail4 = true, false
				if host, _, ok := strings.Cut(strings.TrimSpace(m[1]), ":"); ok {
					st.Address = host
				}
			}
		}
		if at := selfTestFailRe.FindStringIndex(line); at != nil {
			v4, v6 := addrV4Re.MatchString(line[at[0]:]), addrV6Re.MatchString(line[at[0]:])
			if v6 {
				st.IPv6, fail6 = false, true
			}
			if v4 || !v6 {
				st.IPv4, fail4 = false, true
			}
		}
		if strings.Contains(line, "Bootstrapped 0%") {
			fail4, fail6 = false, false
		}
	}
	st.Failed = fail4 || fail6
	switch {
	case fail4 && !fail6:
		st.FailedFamily = "IPv4"
	case fail6 && !fail4:
		st.FailedFamily = "IPv6"
	}
	return st
}
