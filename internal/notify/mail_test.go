package notify

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/githubflyideas/logbell/internal/rules"
)

// fakeMail writes a fake mail command that records its arguments and standard input to a file.
func fakeMail(t *testing.T, exit int) (args, stdin string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the local mail command is a Unix thing and the fake script is sh, so this does not run on Windows")
	}
	dir := t.TempDir()
	args, stdin = filepath.Join(dir, "args"), filepath.Join(dir, "stdin")
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > " + args + "\ncat > " + stdin + "\n"
	if exit != 0 {
		script += "echo send failed >&2\nexit " + string(rune('0'+exit)) + "\n"
	}
	bin := filepath.Join(dir, "mail")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	old := mailBin
	mailBin = bin
	t.Cleanup(func() { mailBin = old })
	return args, stdin
}

func TestRecipientsRefuseWhatMailWouldExecute(t *testing.T) {
	good := map[string][]string{
		"ops@example.com":                 {"ops@example.com"},
		"a.b+tag@x-y.example.com, oncall": {"a.b+tag@x-y.example.com", "oncall"},
		"u1;u2\nu3":                       {"u1", "u2", "u3"},
	}
	for in, want := range good {
		got, err := Recipients(in)
		if err != nil || strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	// mail would run |cmd as a command and treat /path as a file to write; -x would be taken as an option; all of these must be rejected
	for _, bad := range []string{"", "  ", "|id", "x@y.com|id", "/etc/passwd", "-s", "-E", "a@b.com`id`", "a$(id)@b.com",
		"~/x", "b@c.com\x00", "a@-b.com", "a@b.com.", "\"x\"@y.com", "a@b..c", "a@", "@b.com", "a@b@c.com", "x\x1b@y.com"} {
		if got, err := Recipients(bad); err == nil {
			t.Errorf("%q must be refused, got %v", bad, got)
		}
	}
	long := strings.Repeat("u ", maxRecipients+1)
	if _, err := Recipients(long); err == nil {
		t.Error("too many recipients")
	}
}

func TestMailChannelValidateAndSend(t *testing.T) {
	if err := Validate([]Target{{Name: "m", Type: "mail", URL: "ops@example.com"}}); err != nil {
		t.Fatal(err)
	}
	if err := Validate([]Target{{Name: "m", Type: "mail", URL: "|touch /tmp/x"}}); err == nil {
		t.Fatal("pipe recipient accepted")
	}
	args, stdin := fakeMail(t, 0)
	a := rules.Alert{Rule: "test\ninjected: Bcc: x@evil.com", Key: "sw1", Level: "warning", Count: 3, Window: "5 minutes", Message: "~! echo hi\nline2"}
	text := Text(a)
	if err := send(Target{Type: "mail", URL: "ops@example.com oncall"}, text, a); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(args)
	lines := strings.Split(strings.TrimSpace(string(got)), "\n")
	// -s subject -- recipient...: the subject is one line and recipients come after --
	if len(lines) != 5 || lines[0] != "-s" || lines[2] != "--" || lines[3] != "ops@example.com" || lines[4] != "oncall" {
		t.Fatalf("argv: %q", lines)
	}
	body, _ := os.ReadFile(stdin)
	if !strings.Contains(string(body), "line2") || strings.Contains(string(body), "\n~! echo") {
		t.Fatalf("body: %q", body)
	}
}

func TestMailFailureAndMissingCommand(t *testing.T) {
	fakeMail(t, 3)
	err := send(Target{Type: "mail", URL: "ops@example.com"}, "x", rules.Alert{})
	if err == nil || !strings.Contains(err.Error(), "the mail command failed") {
		t.Fatalf("exit status lost: %v", err)
	}
	mailBin = "logbell-no-such-mail-command"
	err = send(Target{Type: "mail", URL: "ops@example.com"}, "x", rules.Alert{})
	if err == nil || !strings.Contains(err.Error(), "was not found") {
		t.Fatalf("missing command: %v", err)
	}
	if err := send(Target{Type: "mail", URL: "-x"}, "x", rules.Alert{}); err == nil {
		t.Fatal("send must re-validate recipients")
	}
}

func TestSubjectHasNoControlCharsAndIsShort(t *testing.T) {
	s := subjectOf("[Logbell alert] a\r\nBcc: x@evil.com\nbody")
	if strings.ContainsAny(s, "\r\n") {
		t.Fatalf("subject: %q", s)
	}
	if got := subjectOf("T\x1b[31m" + strings.Repeat("x", 300)); strings.ContainsRune(got, 0x1b) || len([]rune(got)) > 121 {
		t.Fatalf("subject: %q", got)
	}
}
