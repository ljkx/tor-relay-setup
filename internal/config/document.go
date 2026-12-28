package config

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/ljkx/tor-relay-setup/internal/metrics"
	"github.com/ljkx/tor-relay-setup/internal/relay"
)

// FromDocument derives setup answers from an existing torrc so that
// reconfiguring a relay starts from what it runs today. Existing FamilyIds
// are kept, and bandwidth limits are reproduced to the KByte.
func FromDocument(doc *relay.Document) Setup {
	s := Default()
	s.Relay.Nickname, _ = doc.Get("Nickname")
	if c, ok := doc.Get("ContactInfo"); ok {
		s.Relay.Contact = relay.Unquote(c)
	}
	if p := doc.FirstORPort(); p > 0 {
		s.Relay.ORPort = p
	}
	for _, p := range doc.ORPorts() {
		if open := strings.Index(p, "["); open >= 0 {
			if end := strings.Index(p, "]"); end > open {
				s.Relay.IPv6 = p[open+1 : end]
			}
		}
	}
	if doc.ActsAsExit() {
		s.Relay.Mode = string(relay.ModeExit)
		s.Exit.ProviderPermission = true // an exit is already running
		policy, rules := doc.ExitPolicySettings()
		s.Exit.Policy = string(policy)
		if policy == relay.PolicyCustom {
			s.Exit.CustomPolicy = rules
		} else {
			s.Exit.ExtraRules = rules
		}
		s.Exit.IPv6Exit = flag(doc, "IPv6Exit")
		s.Exit.Notice = doc.ExitNotice() != ""
	}
	// Tor's default is Sandbox 0, and Render omits the line when it is off.
	s.Relay.Sandbox = flag(doc, "Sandbox")
	_, s.Relay.MetricsPort = doc.Get("MetricsPort")
	s.Relay.OfflineMasterKey = doc.OfflineMasterKey()
	s.Family.Keep = doc.FamilyIDs()
	if b, ok := doc.BridgeSettings(); ok {
		s.Relay.Mode = string(relay.ModeBridge)
		s.Bridge = Bridge{Transport: string(b.Transport), Distribution: b.Distribution}
		switch b.Transport {
		case relay.TransportWebTunnel:
			s.Bridge.Domain, s.Bridge.Path, _ = relay.SplitWebTunnelURL(b.URL)
			if b.Port != relay.DefaultWebTunnelPort {
				s.Bridge.LocalPort = b.Port
			}
			// The web server is not in torrc: plan.ReadWebServer fills it in.
			s.Bridge.WebServer = WebServerManual
		default:
			s.Bridge.Obfs4Port = b.Port
		}
		s.Family.Keep = nil // a bridge never joins a family
	}

	s.Bandwidth = bandwidthFrom(doc)
	return s
}

func flag(doc *relay.Document, key string) bool {
	v, ok := doc.Get(key)
	return ok && v == "1"
}

// bandwidthFrom maps the torrc limits onto the friendliest mode that means
// the same, falling back to custom.
func bandwidthFrom(doc *relay.Document) BandwidthPlan {
	b := BandwidthPlan{Mode: string(relay.BandwidthNone), HeadroomPercent: 10, Billing: string(relay.RuleSum)}
	rate, hasRate := doc.Get("RelayBandwidthRate")
	burst, hasBurst := doc.Get("RelayBandwidthBurst")
	if !hasRate { // older guides limit the whole process instead
		rate, hasRate = doc.Get("BandwidthRate")
		burst, hasBurst = doc.Get("BandwidthBurst")
	}
	if v, ok := doc.Get("AccountingStart"); ok {
		if start, err := metrics.ParseAccountingStart(v); err != nil || start != (metrics.AccountingStart{Unit: "month", Day: 1}) {
			b.AccountingStart = v
		}
	}
	if rule, ok := doc.Get("AccountingRule"); ok {
		b.Billing = strings.ToLower(rule)
	} else {
		b.Billing = string(relay.RuleMax) // Tor's default
	}
	accounting := 0
	if v, ok := doc.Get("AccountingMax"); ok {
		accounting, _ = gbytes(v)
	}
	// The quota modes know only calendar months and the offered rules.
	quota := accounting > 0 && b.AccountingStart == "" && b.Billing != string(relay.RuleIn)

	if rk, _ := kbytes(rate); !hasRate || rk == 0 { // unset, or 0 = no limit
		if accounting > 0 && !quota {
			b.Mode, b.AccountingGBytes = BandwidthCustom, accounting
			return b
		}
		if accounting > 0 {
			b.Mode = string(relay.BandwidthAccounting)
			b.MonthlyQuota = fmt.Sprintf("%dGiB", accounting)
			b.HeadroomPercent = 0
		}
		return b
	}

	// Rate and burst both in MBits: manual mode reproduces them exactly.
	if r, ok := mbits(rate); ok {
		if br, ok := mbits(burst); ok || !hasBurst {
			b.Mode = string(relay.BandwidthManual)
			b.RateMbit, b.BurstMbit = r, br
			if !hasBurst {
				b.BurstMbit = r
			}
			b.AccountingGBytes = accounting
			return b
		}
	}

	rk, rateOK := kbytes(rate)
	bk, burstOK := kbytes(burst)
	if !hasBurst {
		bk, burstOK = rk, true
	}
	if !rateOK || !burstOK {
		return b // tor would not start with these
	}
	// A steady budget with 0% headroom over AccountingMax gives back the same
	// numbers when the relay was set up with this tool; use it if it does.
	if quota {
		if p, err := relay.Steady(accounting, 0, relay.BillingRule(b.Billing)); err == nil &&
			p.Bandwidth.RateKBytes == rk && p.Bandwidth.BurstKBytes == bk {
			b.Mode = string(relay.BandwidthSteady)
			b.MonthlyQuota = fmt.Sprintf("%dGiB", accounting)
			b.HeadroomPercent = 0
			return b
		}
	}
	b.Mode = BandwidthCustom
	b.RateKBytes, b.BurstKBytes, b.AccountingGBytes = rk, bk, accounting
	return b
}

// amount splits "1640 KBytes" into its number and unit.
func amount(v string) (int, string, bool) {
	f := strings.Fields(v)
	if len(f) == 0 {
		return 0, "", false
	}
	n, err := strconv.Atoi(f[0])
	if err != nil || n < 0 {
		return 0, "", false
	}
	unit := ""
	if len(f) > 1 {
		unit = strings.ToLower(f[1])
	}
	return n, unit, true
}

// kbytes converts a torrc byte-rate value to whole KBytes, rounding down so
// the limit never grows.
func kbytes(v string) (int, bool) {
	n, err := metrics.ParseBytes(v)
	return int(n >> 10), err == nil && n >= 1<<10
}

func mbits(v string) (int, bool) {
	n, unit, ok := amount(v)
	if !ok || (unit != "mbits" && unit != "mbit") {
		return 0, false
	}
	return n, true
}

// gbytes converts an AccountingMax value to whole GBytes, rounding down but
// never to 0, which would remove the cap.
func gbytes(v string) (int, bool) {
	n, err := metrics.ParseBytes(v)
	return int(max(n>>30, 1)), err == nil && n > 0
}
