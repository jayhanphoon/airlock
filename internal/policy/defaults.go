package policy

// DefaultRules are the built-in safety rules. They apply to any tool whose
// string arguments match, so they work without per-tool configuration. They are
// appended after the user's rules unless include_defaults is false.
//
// Order matters: the first match wins, so the root-delete block comes before the
// general destructive-shell ask.
func DefaultRules() []RuleSpec {
	return []RuleSpec{
		{
			Name:   "block-recursive-root-delete",
			Action: string(Block),
			Reason: "recursive delete of the root or home directory is never allowed",
			Args: []ArgSpec{{
				Path: "*",
				// rm -rf / , rm -rf ~ , rm -fr $HOME, with an optional trailing slash or
				// glob, optional single or double quotes around the target, and
				// --no-preserve-root as an extra flag.
				Regex: `(?i)\brm\s+(-[a-z]*r[a-z]*|-[a-z]*f[a-z]*\s+-[a-z]*r[a-z]*|--recursive)\s+(-[a-z]+\s+|--no-preserve-root\s+)*["']?(/\*?|~/?|\$HOME/?)["']?(\s|$|;|&|\|)`,
			}},
		},
		{
			Name:   "ask-destructive-shell",
			Action: string(Ask),
			Reason: "destructive shell command (rm -r/-f, sudo, chmod, chown, mkfs, dd, shutdown, reboot)",
			Args: []ArgSpec{{
				Path:  "*",
				Regex: `(?i)(\brm\s+(-[a-z]*[rf][a-z]*\b|--recursive|--force)|\bsudo\b|\bchmod\b|\bchown\b|\bmkfs(\.\w+)?\b|\bdd\s+if=|\bshutdown\b|\breboot\b)`,
			}},
		},
		{
			Name:   "ask-destructive-sql",
			Action: string(Ask),
			Reason: "destructive SQL (DROP, TRUNCATE, or DELETE FROM)",
			Args: []ArgSpec{{
				Path:  "*",
				Regex: `(?i)\b(drop\s+(table|database|schema|index|view)\b|truncate\s+(table\s+)?\w+|delete\s+from\b)`,
			}},
		},
		{
			Name:   "ask-git-force-push",
			Action: string(Ask),
			Reason: "git push --force rewrites remote history",
			Args: []ArgSpec{{
				Path:  "*",
				Regex: `(?i)\bgit\s+push\b[^|;&\n]*\s(--force(-with-lease)?|-f)(\s|$)`,
			}},
		},
	}
}
