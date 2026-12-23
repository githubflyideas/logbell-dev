package notify

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// mailBin is the local mail command; tests swap in a fake script.
var mailBin = "mail"

const maxRecipients = 20

// Recipients may only be plain mailboxes or local usernames. They must not start with - (taken as an option), and |, /, whitespace, quotes,
// backticks, ~, and similar characters are not allowed: the mail command would run "|cmd" as a command and treat "/path" as a file to write (Icinga 2's mail script
// had command injection exactly here; see the 2.16.7 / 2.15.8 security advisories).
var rcptRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}(@[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)?$`)

// Recipients splits "a@x.com, b@y.com" and validates each part.
func Recipients(s string) ([]string, error) {
	f := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
	if len(f) == 0 {
		return nil, fmt.Errorf("no recipient given")
	}
	if len(f) > maxRecipients {
		return nil, fmt.Errorf("at most %d recipients", maxRecipients)
	}
	for _, r := range f {
		if !rcptRE.MatchString(r) {
			return nil, fmt.Errorf("invalid recipient %q: only an email address or a local user name (letters, digits and . _ + -)", r)
		}
	}
	return f, nil
}

// subjectOf takes the message's first line as the subject, stripping control characters and capping the length.
func subjectOf(text string) string {
	line, _, _ := strings.Cut(text, "\n")
	line = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, line)
	if rs := []rune(strings.TrimSpace(line)); len(rs) > 120 {
		return string(rs[:120]) + "…"
	}
	return strings.TrimSpace(line)
}

// mailBody keeps body lines from starting with ~: mail in non-interactive mode usually ignores tilde commands, but implementations differ and a leading space costs nothing.
func mailBody(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "~") {
			lines[i] = " " + l
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// sendMail runs the local mail command directly, with no shell: mail -s subject -- recipient..., body on standard input.
func sendMail(t Target, text string) error {
	rcpt, err := Recipients(t.URL)
	if err != nil {
		return err
	}
	bin, err := exec.LookPath(mailBin)
	if err != nil {
		return fmt.Errorf("the %s command was not found on this host; install mailutils or mailx and configure an MTA", mailBin)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := append([]string{"-s", subjectOf(text), "--"}, rcpt...)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(mailBody(text))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("the mail command failed: %v %s", err, msg)
	}
	return nil
}
