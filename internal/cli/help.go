package cli

import (
	"flag"
	"io"
	"strings"
)

// Help text. Each option is described once, in options, and every page that
// lists it uses that one description, so two pages can never disagree.

const overview = `ssotrace diagnoses failed SSO logins from a HAR file and redacts it so it is safe to share.

Usage:
  ssotrace <file.har>             same as: ssotrace diagnose <file.har>
  ssotrace diagnose <file.har>    explain why the login failed
  ssotrace redact   <file.har>    write a copy that is safe to share
  ssotrace scan     <file.har>    list the secrets in a capture
  ssotrace version                print the version
  ssotrace help [command]         show help, for one command if named

Run 'ssotrace <command> --help' to see that command's options and examples.

Exit codes:
  0  no FAIL findings (scan: no secrets)
  1  at least one FAIL finding (scan: secrets found)
  2  usage or input error
`

var options = map[string]string{
	"-o": `  -o FILE                  where to write; the default is <name>.redacted.har next
                           to the input. An existing file is replaced only with --force
`,
	"--force": `  --force                  replace the output file if it already exists (never the input)
`,
	"--keep-bodies": `  --keep-bodies            keep response bodies; the leak scan still runs, and any
                           secret it finds stops the write
`,
	"--format-diagnose": `  --format FORMAT          text (default), json for scripts, or markdown for tickets
`,
	"--format-scan": `  --format FORMAT          text (default) or json for scripts
`,
	"--no-color": `  --no-color               plain text output; colors are only used on a terminal,
                           and NO_COLOR=1 also turns them off
`,
	"--max-size": `  --max-size SIZE          largest HAR file to read, e.g. 512MiB or 1GiB (default 256MiB)
`,
	"--clock-skew": `  --clock-skew DURATION    how far apart IdP and SP clocks may be before a time
                           check fails, e.g. 90s or 5m (default 3m)
`,
	"--idp-cert": `  --idp-cert FILE          PEM file with the IdP signing certificate(s) you trust;
                           without it, signatures prove integrity, not who signed
`,
	"--sp-entity-id": `  --sp-entity-id ID        the SP's entity ID, used to check the audience when the
                           capture has no AuthnRequest (IdP-initiated logins)
`,
	"--jwks": `  --jwks FILE              JWK Set file with the IdP's public token signing keys,
                           used to verify OIDC token signatures
`,
	"--fetch-jwks": `  --fetch-jwks URL         download the JWK Set from URL (the IdP's jwks_uri);
                           the only network call ssotrace makes, and only when asked
`,
}

// page is one command's help.
type page struct {
	usage, summary string
	options        []string // keys into options, in display order
	examples       string
}

var pages = map[string]page{
	"diagnose": {
		usage:   "ssotrace diagnose <file.har> [options]\n  ssotrace <file.har> [options]",
		summary: "Explains why the SAML or OIDC login in the capture failed. Exits 1 if anything fails.",
		options: []string{"--format-diagnose", "--no-color", "--clock-skew", "--idp-cert", "--sp-entity-id", "--jwks", "--fetch-jwks", "--max-size"},
		examples: `  ssotrace login.har
  ssotrace login.har --format markdown       paste the result into a ticket
  ssotrace login.har --idp-cert idp.pem      also check who signed the SAML response
`,
	},
	"redact": {
		usage:   "ssotrace redact <file.har> [options]",
		summary: "Writes a copy that is safe to share and still diagnoses the same way. Nothing is written if the copy still holds a secret.",
		options: []string{"-o", "--force", "--keep-bodies", "--max-size"},
		examples: `  ssotrace redact login.har                  writes login.redacted.har
  ssotrace redact login.har -o ticket.har
`,
	},
	"scan": {
		usage:   "ssotrace scan <file.har> [options]",
		summary: "Lists the secrets in a capture without changing it. Exits 1 if it finds any.",
		options: []string{"--format-scan", "--no-color", "--max-size"},
		examples: `  ssotrace scan login.har
  ssotrace scan login.redacted.har           check a copy before you share it
`,
	},
}

// writeHelp writes the help for cmd, or the overview when cmd has no page.
func writeHelp(w io.Writer, cmd string) {
	p, ok := pages[cmd]
	if !ok {
		_, _ = io.WriteString(w, overview)
		return
	}
	var b strings.Builder
	b.WriteString("Usage:\n  " + p.usage + "\n\n" + p.summary + "\n\nOptions:\n")
	for _, o := range p.options {
		b.WriteString(options[o])
	}
	b.WriteString("\nExamples:\n" + p.examples)
	_, _ = io.WriteString(w, b.String())
}

// acceptedFlags lists the flags cmd's FlagSet defines, as "-o" or
// "--format". Tests use it to check the help pages against the code.
func acceptedFlags(cmd string) []string {
	fs := newFlagSet(cmd)
	switch cmd {
	case "diagnose":
		defineDiagnoseFlags(fs)
	case "redact":
		defineRedactFlags(fs)
	case "scan":
		defineScanFlags(fs)
	}
	var out []string
	fs.VisitAll(func(f *flag.Flag) {
		prefix := "--"
		if len(f.Name) == 1 {
			prefix = "-"
		}
		out = append(out, prefix+f.Name)
	})
	return out
}
