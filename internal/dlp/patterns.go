package dlp

import "regexp"

// Marker replaces every redacted secret. It contains no characters that could
// break JSON strings, and it is ignored by the scanners so it is never
// redacted twice.
const Marker = "[REDACTED_BY_AIRLOCK]"

// rule is one named pattern. group selects the capture group to redact;
// 0 redacts the whole match. Context-keeping rules (for example "API_KEY=")
// use a group so the key name stays readable in the output.
type rule struct {
	name  string
	re    *regexp.Regexp
	group int
}

// rules run in order. More specific patterns come first so that, for example,
// an Anthropic key is labelled as such rather than as a generic OpenAI key.
var rules = []rule{
	{
		name:  "private_key",
		re:    regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)`),
		group: 0,
	},
	{
		name:  "anthropic_api_key",
		re:    regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}`),
		group: 0,
	},
	{
		name:  "openai_api_key",
		re:    regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}`),
		group: 0,
	},
	{
		name:  "aws_access_key_id",
		re:    regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[0-9A-Z]{16}\b`),
		group: 0,
	},
	{
		name:  "aws_secret_access_key",
		re:    regexp.MustCompile(`(?i)aws_?secret(?:_?access)?_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})`),
		group: 1,
	},
	{
		name:  "github_token",
		re:    regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`),
		group: 0,
	},
	{
		name:  "stripe_key",
		re:    regexp.MustCompile(`\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}\b`),
		group: 0,
	},
	{
		name:  "stripe_webhook_secret",
		re:    regexp.MustCompile(`\bwhsec_[A-Za-z0-9]{16,}\b`),
		group: 0,
	},
	{
		name:  "slack_token",
		re:    regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{10,}`),
		group: 0,
	},
	{
		name:  "google_api_key",
		re:    regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`),
		group: 0,
	},
	{
		name:  "bearer_token",
		re:    regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/=\-]{16,})`),
		group: 1,
	},
	{
		// Slack incoming webhook. The path segments are the credential, so the whole URL is redacted.
		name:  "slack_webhook",
		re:    regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+`),
		group: 0,
	},
	{
		// Discord webhook (discord.com, discordapp.com and the canary/ptb hosts). The token ends the URL.
		name:  "discord_webhook",
		re:    regexp.MustCompile(`https://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/[A-Za-z0-9_\-]+`),
		group: 0,
	},
	{
		// Authorization: Basic <base64(user:password)>. Only the credential is redacted,
		// so the header name stays readable. Case-insensitive, with quotes optional (JSON or plain text).
		name:  "basic_auth",
		re:    regexp.MustCompile(`(?i)\bauthorization["']?\s*[:=]\s*["']?basic\s+([A-Za-z0-9+/=]{8,})`),
		group: 1,
	},
	{
		// scheme://user:PASSWORD@host — redacts only the password. The user may be
		// empty (redis://:password@host).
		name:  "url_password",
		re:    regexp.MustCompile(`\b[a-z][a-z0-9+.\-]*://[^\s:/@"']*:([^\s@/"']+)@`),
		group: 1,
	},
	{
		// KEY=value, "key": "value", key: value. Matches secret-like key names
		// (SECRET, PASSWORD, API_KEY, ...) and redacts only the value. "token" counts
		// only as the end of the key (access_token, auth.token), so benign keys such as
		// tokenizer, token_count and token_type are left alone. RE2 has no lookahead,
		// so the suffix form is what keeps them out. The value excludes '[' so an
		// already-redacted Marker is never re-matched.
		name:  "named_secret",
		re:    regexp.MustCompile(`(?i)\b([A-Za-z0-9_.\-]*(?:secret|password|passwd|pwd|api[_\-]?key|private[_\-]?key|access[_\-]?key)[A-Za-z0-9_.\-]*|[A-Za-z0-9_.\-]*token)["']?\s*[:=]\s*["']?([^\s"',;{}\[\]()]{6,})`),
		group: 2,
	},
}
