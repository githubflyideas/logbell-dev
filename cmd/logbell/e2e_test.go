package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

type e2e struct {
	addr   string
	st     *store.Store
	smart  *correlate.Correlator
	hookMu sync.Mutex
	hooked []string
}

func (e *e2e) hooks() []string {
	e.hookMu.Lock()
	defer e.hookMu.Unlock()
	return append([]string(nil), e.hooked...)
}

// start wires the same chain main() does, over a real UDP socket and a real HTTP webhook receiver.
func start(t *testing.T) *e2e {
	t.Helper()
	e := &e2e{}
	var err error
	if e.st, err = store.Open(t.TempDir(), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.st.Close() })
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.hookMu.Lock()
		e.hooked = append(e.hooked, string(b))
		e.hookMu.Unlock()
	}))
	t.Cleanup(func() { notify.Default.Wait(); hook.Close() }) // a delivery cut off here would be tried again for minutes, and later tests wait for it
	targets := []notify.Target{{Enabled: true, Name: "ops", Type: "webhook", URL: hook.URL}}

	eng := rules.NewEngine()
	if err := eng.Load(settings.DefaultRules()); err != nil {
		t.Fatal(err)
	}
	e.smart = correlate.New(func(a rules.Alert) {
		e.st.AddAlert(a)
		notify.Send(targets, a) // incident marks never suppress a notification
	})
	pipe := syslog.NewPipeline(newHandler(e.st, nil, eng, e.smart))
	t.Cleanup(pipe.Close)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { <-ctx.Done(); pc.Close() }()
	go syslog.ServeUDP(pc, pipe)
	e.addr = pc.LocalAddr().String()
	return e
}

func (e *e2e) send(t *testing.T, lines ...string) {
	t.Helper()
	c, err := net.Dial("udp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, l := range lines {
		if _, err := c.Write([]byte(l)); err != nil {
			t.Fatal(err)
		}
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// A device reboots; the line travels UDP → parser → store → rules → correlator → webhook.
func TestSyslogToWebhookEndToEnd(t *testing.T) {
	e := start(t)
	e.send(t, "<187>Dec  4 10:00:00 core1 %SYS-5-RESTART: System restarted --")
	waitFor(t, "stored log", func() bool { e.st.Flush(); return len(e.st.Recent("", 7, "core1", 5)) == 1 })
	waitFor(t, "webhook", func() bool { return len(e.hooks()) >= 1 })
	if body := e.hooks()[0]; !strings.Contains(body, "core1") || !strings.Contains(body, "restart") {
		t.Fatalf("webhook body lacks device or rule: %s", body)
	}
	waitFor(t, "alert history", func() bool { e.st.Flush(); return len(e.st.Alerts()) >= 1 })
}

// Noise never becomes a notification, however much of it arrives.
func TestNoiseNeverNotifies(t *testing.T) {
	e := start(t)
	var lines []string
	for i := 0; i < 200; i++ {
		lines = append(lines, "<190>Dec  4 10:00:00 sw1 routine housekeeping tick")
	}
	e.send(t, lines...)
	waitFor(t, "all logs stored", func() bool { e.st.Flush(); return len(e.st.Recent("", 7, "sw1", 500)) >= 150 })
	notify.Default.Wait()
	if h := e.hooks(); len(h) != 0 {
		t.Fatalf("%d notifications for noise: %v", len(h), h[0])
	}
}

// A storm of the same fault yields one notification per cooldown, not one per line.
// The default-enabled built-in rules carry no cooldown: every hit notifies, repeats included.
func TestRepeatedFaultNotifiesEveryTime(t *testing.T) {
	e := start(t)
	var lines []string
	for i := 0; i < 50; i++ {
		lines = append(lines, "<187>Dec  4 10:00:00 core1 %SYS-5-RESTART: System restarted --")
	}
	e.send(t, lines...)
	waitFor(t, "logs stored", func() bool { e.st.Flush(); return len(e.st.Recent("", 7, "core1", 100)) >= 40 })
	waitFor(t, "every fault notifies", func() bool { return len(e.hooks()) >= 40 })
	notify.Default.Wait()
	if n := len(e.hooks()); n < 40 {
		t.Fatalf("50 identical faults produced %d notifications, want every hit (no built-in cooldown)", n)
	}
}

// Garbage on the wire is stored or dropped, never crashes the receiver, and the next good line still works.
func TestReceiverSurvivesGarbage(t *testing.T) {
	e := start(t)
	e.send(t, "", "\x00\x00\x00", strings.Repeat("A", 60000), "<999>", "<<<>>>", "\xff\xfe\xfd", "%%%%%")
	e.send(t, "<187>Dec  4 10:00:00 core2 %SYS-5-RESTART: System restarted --")
	waitFor(t, "good line after garbage", func() bool { return len(e.hooks()) >= 1 })
}
