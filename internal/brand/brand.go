// Package brand is the single place that defines how the product names and
// presents itself. To rebrand, change the constants below and replace the two
// images in assets/.
package brand

import _ "embed"

const (
	Name    = "SENOPATI WAF"
	Slug    = "senopati"
	Tagline = "Web Application Firewall"
	URL     = "https://waf.senopati.id"

	// EnvPrefix is prepended to every environment variable the program reads.
	EnvPrefix = "SENOPATI_"
	// PathPrefix is reserved on protected sites for challenge traffic and assets.
	PathPrefix = "/.senopati/"
	// PassCookie holds the signed proof that a visitor solved a challenge.
	PassCookie = "senopati_pass"
	// AdminCookie holds the dashboard session.
	AdminCookie = "senopati_admin"
	// RayHeader identifies a request in responses, upstream requests and events.
	RayHeader = "X-Senopati-Ray"
	// MitigatedHeader tells API clients which action answered their request.
	MitigatedHeader = "X-Senopati-Mitigated"
	// ProtectedHeader announces the product on every response.
	ProtectedHeader = "X-Protected-By"
	// ScoreHeader passes the bot score to the upstream application.
	ScoreHeader = "X-Senopati-Bot-Score"
)

// Version is overridden at build time with -ldflags "-X senopati/internal/brand.Version=...".
var Version = "dev"

//go:embed assets/logo.png
var Logo []byte

//go:embed assets/favicon.png
var Favicon []byte
