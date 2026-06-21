package policy

import (
	"context"
	"net"
	"strings"

	"github.com/wzhongyou/carrel/types"
)

// BuiltinNetworkPolicy returns a policy with secure network defaults.
func BuiltinNetworkPolicy(allowDomains []string) *BasePolicy {
	p := NewBasePolicy("network", "builtin")

	p.AddRule(PolicyRule{
		ID:     "net-deny-private-ip",
		Effect: types.Deny,
		Reason: "network access to private IP ranges is forbidden",
		MatchFn: func(ctx context.Context, a types.Action) bool {
			if a.Kind != types.ActionNetwork || a.Network == nil {
				return false
			}
			ip := a.Network.ResolvedIP
			if ip == "" {
				return false
			}
			return isPrivateOrLocalIP(ip)
		},
	})

	p.AddRule(PolicyRule{
		ID:     "net-deny-metadata",
		Effect: types.Deny,
		Reason: "cloud metadata service access is forbidden",
		MatchFn: func(ctx context.Context, a types.Action) bool {
			if a.Kind != types.ActionNetwork || a.Network == nil {
				return false
			}
			return a.Network.ResolvedIP == "169.254.169.254" ||
				a.Network.Host == "169.254.169.254" ||
				strings.Contains(a.Network.URL, "169.254.169.254")
		},
	})

	p.AddRule(PolicyRule{
		ID:     "net-deny-listen",
		Effect: types.Deny,
		Reason: "listening on network ports is forbidden",
		MatchFn: func(ctx context.Context, a types.Action) bool {
			if a.Kind != types.ActionNetwork || a.Network == nil {
				return false
			}
			return a.Network.Op == "listen"
		},
	})

	p.AddRule(PolicyRule{
		ID:     "net-deny-unix-socket",
		Effect: types.Deny,
		Reason: "Unix socket connections are forbidden",
		MatchFn: func(ctx context.Context, a types.Action) bool {
			if a.Kind != types.ActionNetwork || a.Network == nil {
				return false
			}
			return a.Network.Scheme == "unix" || strings.HasPrefix(a.Network.Host, "/")
		},
	})

	for _, domain := range allowDomains {
		domain := domain
		p.AddRule(PolicyRule{
			ID:     "net-allow-domain-" + sanitizeDomainID(domain),
			Effect: types.Allow,
			Reason: "domain in allowlist: " + domain,
			MatchFn: func(ctx context.Context, a types.Action) bool {
				if a.Kind != types.ActionNetwork || a.Network == nil {
					return false
				}
				return matchesDomain(a.Network.Host, domain) ||
					matchesDomain(extractHostFromURL(a.Network.URL), domain)
			},
		})
	}

	p.AddRule(PolicyRule{
		ID:     "net-default-ask",
		Effect: types.Ask,
		Reason: "network access requires explicit approval",
		MatchFn: func(ctx context.Context, a types.Action) bool {
			if a.Kind != types.ActionNetwork || a.Network == nil {
				return false
			}
			return a.Network.Host != "" || a.Network.URL != ""
		},
	})

	return p
}

func isPrivateOrLocalIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsPrivate() || ip.IsUnspecified()
}

func matchesDomain(host, allowed string) bool {
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == allowed {
		return true
	}
	if strings.HasPrefix(allowed, "*.") {
		suffix := allowed[1:]
		return strings.HasSuffix(host, suffix)
	}
	return false
}

func extractHostFromURL(urlStr string) string {
	if urlStr == "" {
		return ""
	}
	urlStr = strings.TrimSpace(urlStr)
	if idx := strings.Index(urlStr, "://"); idx >= 0 {
		urlStr = urlStr[idx+3:]
	}
	if idx := strings.Index(urlStr, "/"); idx >= 0 {
		urlStr = urlStr[:idx]
	}
	if h, _, err := net.SplitHostPort(urlStr); err == nil {
		return h
	}
	return urlStr
}

func sanitizeDomainID(domain string) string {
	id := strings.ReplaceAll(domain, ".", "-")
	id = strings.ReplaceAll(id, "*", "star")
	return strings.Trim(id, "-")
}
