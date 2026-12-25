// Logbell: lightweight switch Syslog monitoring and alerting. Rules and notification channels are configured in the web console.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/githubflyideas/logbell/internal/archive"
	"github.com/githubflyideas/logbell/internal/audit"
	"github.com/githubflyideas/logbell/internal/auth"
	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/portmon"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
	"github.com/githubflyideas/logbell/internal/web"
)

var version = "dev"

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// ShutdownTimeout caps how long to wait for connections to finish after a stop signal; the whole exit (including draining the log queue and closing the database) should complete within 10 seconds.
const ShutdownTimeout = 5 * time.Second

func main() {
	applyMemLimit()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, nil); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		log.Fatal(err)
	}
}

// usage is the -h output: first how to start with no flags, then flags grouped. The defaults suffice on their own;
// flags are only an escape hatch for cases like a taken port or a different data directory.
func usage(fs *flag.FlagSet, out io.Writer) {
	fmt.Fprint(out, `Logbell: switch syslog monitoring and alerting (a single binary, configured entirely in the web console)

It starts without any option:
  ./logbell
The first start creates the administrator admin and prints a temporary password. Console: https://localhost:8080,
syslog receiver :514 (UDP and TCP). Port 514 is privileged; as an ordinary user, first run
  sudo setcap cap_net_bind_service=+ep ./logbell
or use a high port: ./logbell -syslog :5514 (set 5514 on the switches as well).

Common options (usually left unchanged):
`)
	for _, n := range []string{"web", "syslog", "data", "retention"} {
		printFlag(fs, out, n)
	}
	fmt.Fprint(out, "\nAdvanced options (needed only for an issued certificate or structured logs):\n")
	for _, n := range []string{"tls", "http", "cert", "key", "user", "password", "log-format", "version"} {
		printFlag(fs, out, n)
	}
	fmt.Fprint(out, `
Every option has a matching environment variable (LOGBELL_WEB, LOGBELL_SYSLOG, LOGBELL_DATA, LOGBELL_RETENTION,
LOGBELL_TLS, LOGBELL_CERT, LOGBELL_KEY, LOGBELL_USER, LOGBELL_PASSWORD, LOGBELL_LOG_FORMAT);
options take precedence over environment variables. Rules and notification channels are configured in the console.
`)
}

func printFlag(fs *flag.FlagSet, out io.Writer, name string) {
	f := fs.Lookup(name)
	if f == nil {
		return
	}
	def := ""
	if f.DefValue != "" && f.DefValue != "false" {
		def = fmt.Sprintf(" (default %s)", f.DefValue)
	}
	fmt.Fprintf(out, "  -%-11s %s%s\n", f.Name, f.Usage, def)
}

// checkAddr validates the listen address form (host:port); the port must be 0-65535 or a known service name.
// Reject mistyped addresses before actually listening, so the error is not misread as a permission problem.
func checkAddr(flagName, addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return fmt.Errorf("-%s address %q is malformed; expected a form such as :514 or 127.0.0.1:5514", flagName, addr)
	}
	if n, err := strconv.Atoi(port); err == nil {
		if n < 0 || n > 65535 {
			return fmt.Errorf("-%s port %d is out of range; expected 1-65535, for example :514", flagName, n)
		}
		return nil
	}
	if _, err := net.LookupPort("tcp", port); err != nil {
		return fmt.Errorf("-%s port %q is invalid; expected a number from 1 to 65535, for example :514", flagName, port)
	}
	return nil
}

// listenErr turns a listen failure into a next step the user can follow: privileged port, port taken, other.
func listenErr(what, addr string, err error) error {
	_, port, _ := net.SplitHostPort(addr) // no port only drops the privileged-port hint
	n, _ := strconv.Atoi(port)            // a non-numeric port gives 0, which also skips that hint
	switch {
	case errors.Is(err, syscall.EACCES) && n > 0 && n < 1024:
		return fmt.Errorf("cannot listen on %s %s: %d is a privileged port that ordinary users cannot bind. Run with sudo; or first run sudo setcap cap_net_bind_service=+ep ./logbell; or use a high port (for example -syslog :5514, and set 5514 on the senders). Cause: %w", what, addr, n, err)
	case addrInUse(err) && runtime.GOOS != "windows" && strings.Contains(what, "Syslog") && (n == 514 || n == 6514):
		return fmt.Errorf("cannot listen on %s %s: the port is in use, most likely by rsyslog or syslog-ng receiving remote logs on this host (run sudo ss -lunp 'sport = :%d' to check). "+
			"To let Logbell collect centrally instead, comment out the imudp and imtcp module/input lines in /etc/rsyslog.conf and /etc/rsyslog.d/ "+
			"(this disables remote reception only; local logging continues), run sudo systemctl restart rsyslog, then start Logbell. "+
			"To keep both, give Logbell another port (for example -syslog :5514, and set 5514 on the switches). Cause: %w", what, addr, n, err)
	case addrInUse(err):
		return fmt.Errorf("cannot listen on %s %s: the port is in use. Stop the process holding it, or choose another port (for example -syslog :5514 / -web :18080). Cause: %w", what, addr, err)
	default:
		return fmt.Errorf("cannot listen on %s %s: %w", what, addr, err)
	}
}

// validateOptions rejects bad flag combinations before opening the data directory or creating accounts,
// so it does not print a temporary password and look started, only to fail later with an opaque error.
func validateOptions(tlsMode, certFile, keyFile string, retention int) error {
	switch tlsMode {
	case "auto", "off", "cert":
	default:
		return fmt.Errorf("-tls accepts only auto (default, self-signed certificate generated), off (HTTP only) or cert (your own certificate), got %q; the option is usually unnecessary", tlsMode)
	}
	if retention < 0 {
		return fmt.Errorf("-retention must not be negative, got %d; the database keeps 90 days by default and 0 disables pruning", retention)
	}
	if tlsMode == "cert" && (certFile == "" || keyFile == "") {
		return fmt.Errorf("-tls cert requires both -cert and -key; without an issued certificate omit -tls, and a self-signed certificate is generated")
	}
	if tlsMode == "auto" && (certFile == "") != (keyFile == "") {
		return fmt.Errorf("-cert and -key must be given together; one alone cannot enable HTTPS. Without an issued certificate omit both")
	}
	for _, f := range []struct{ name, path string }{{"cert", certFile}, {"key", keyFile}} {
		if f.path != "" {
			if _, err := os.Stat(f.path); err != nil {
				return fmt.Errorf("-%s file %q cannot be opened: %w", f.name, f.path, err)
			}
		}
	}
	return nil
}

// options holds the command-line flags after parsing and validation.
type options struct {
	listen, httpAddr, dataDir  string
	retention                  int
	user, password             string
	tlsMode, certFile, keyFile string
	showVersion                bool
	explicit                   map[string]bool // flags given on the command line
}

// parseOptions parses and checks the flags, and applies -log-format. When
// -version is given it returns right after parsing with showVersion set.
func parseOptions(args []string, out io.Writer) (options, error) {
	fs := flag.NewFlagSet("logbell", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Usage = func() { usage(fs, out) }
	listen := fs.String("syslog", env("LOGBELL_SYSLOG", ":514"), "syslog listen address (UDP and TCP)")
	httpAddr := fs.String("web", env("LOGBELL_WEB", ":8080"), "web console address")
	dataDir := fs.String("data", env("LOGBELL_DATA", "./data"), "data directory (accounts, configuration and logs)")
	retentionDef, retentionErr := 90, error(nil)
	if v := os.Getenv("LOGBELL_RETENTION"); v != "" {
		if n, err := strconv.Atoi(v); err != nil {
			retentionErr = fmt.Errorf("environment variable LOGBELL_RETENTION=%q is not a number of days; expected an integer such as 90, where 0 disables pruning", v)
		} else {
			retentionDef = n
		}
	}
	retention := fs.Int("retention", retentionDef, "days of logs kept in the searchable database (0 disables pruning; the per-device raw archive is kept independently)")
	user := fs.String("user", env("LOGBELL_USER", "admin"), "initial administrator user name (used only on first start, while no account exists)")
	password := fs.String("password", os.Getenv("LOGBELL_PASSWORD"), "initial administrator password (first start only; if omitted, one is generated and printed, and must be changed at first sign-in)")
	tlsMode := fs.String("tls", env("LOGBELL_TLS", "auto"), "web HTTPS: auto (default, self-signed certificate generated) / cert (with -cert and -key) / off (HTTP only, not recommended); normally set on the System page, and setting the option locks it")
	httpOnly := fs.Bool("http", false, "HTTP only (same as -tls off, locks the web HTTPS setting; not recommended, passwords are sent in clear text)")
	certFile := fs.String("cert", env("LOGBELL_CERT", ""), "HTTPS certificate file (PEM, paired with -key)")
	keyFile := fs.String("key", env("LOGBELL_KEY", ""), "HTTPS private key file (PEM, paired with -cert)")
	showVer := fs.Bool("version", false, "print the version and the source commit of the build")
	logFmt := fs.String("log-format", env("LOGBELL_LOG_FORMAT", "text"), "log format: text (default) / json (structured, for Loki, ELK and similar collectors)")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if *showVer {
		return options{showVersion: true}, nil
	}
	if fs.NArg() > 0 {
		return options{}, fmt.Errorf("positional arguments are not accepted, got %q; options must come first, for example ./logbell -web :18080. Run ./logbell -h for all options", strings.Join(fs.Args(), " "))
	}
	if retentionErr != nil {
		return options{}, retentionErr
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if *httpOnly {
		if explicit["tls"] && *tlsMode != "off" {
			return options{}, fmt.Errorf("-http conflicts with -tls %s: -http means HTTP only, choose one", *tlsMode)
		}
		*tlsMode = "off"
	}
	if err := validateOptions(*tlsMode, *certFile, *keyFile, *retention); err != nil {
		return options{}, err
	}
	if err := checkAddr("web", *httpAddr); err != nil {
		return options{}, err
	}
	if err := checkAddr("syslog", *listen); err != nil {
		return options{}, err
	}
	switch *logFmt {
	case "text":
	case "json":
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil))) // standard library log output also becomes JSON through it
	default:
		return options{}, fmt.Errorf("-log-format accepts only text (default) or json, got %q", *logFmt)
	}
	if *tlsMode == "off" && (*certFile != "" || *keyFile != "") {
		log.Printf("Note: with -tls off, -cert and -key have no effect and the web console serves HTTP only")
	}
	return options{listen: *listen, httpAddr: *httpAddr, dataDir: *dataDir, retention: *retention,
		user: *user, password: *password, tlsMode: *tlsMode, certFile: *certFile, keyFile: *keyFile,
		explicit: explicit}, nil
}

// setupTLS builds the web HTTPS manager and picks the certificate that
// Syslog TLS reception uses. An explicit startup flag or environment
// variable locks web HTTPS (web UI read-only); otherwise the setting saved
// in the web UI applies, and if it was never set (including old-version
// data directories) the old behavior stays: self-signed by default.
func setupTLS(o options, cfg *settings.Store) (webTLS *web.WebTLSManager, syslogCert, syslogKey string, err error) {
	e := o.explicit
	cliTLS := e["tls"] || e["cert"] || e["key"] || e["http"] ||
		os.Getenv("LOGBELL_TLS") != "" || os.Getenv("LOGBELL_CERT") != "" || os.Getenv("LOGBELL_KEY") != ""
	syslogCert, syslogKey = o.certFile, o.keyFile
	if cliTLS {
		switch {
		case o.tlsMode == "off":
			webTLS, err = web.NewLockedWebTLSManager(o.dataDir, "off", nil, nil, "-tls off / -http")
		case o.certFile != "":
			var cp, kp []byte
			if cp, err = os.ReadFile(o.certFile); err == nil {
				kp, err = os.ReadFile(o.keyFile)
			}
			if err == nil {
				webTLS, err = web.NewLockedWebTLSManager(o.dataDir, "upload", cp, kp, "-cert/-key")
			}
		default:
			webTLS, err = web.NewLockedWebTLSManager(o.dataDir, "self", nil, nil, "-tls auto")
		}
		if err != nil {
			return nil, "", "", fmt.Errorf("invalid HTTPS setting in the start options: %w", err)
		}
	} else if webTLS, err = web.NewWebTLSManager(o.dataDir, cfg.Get().WebTLS, false, ""); err != nil {
		return nil, "", "", fmt.Errorf("cannot initialize console HTTPS: %w", err)
	}
	if syslogCert == "" { // Syslog TLS reception reuses the self-signed certificate (generated even when web HTTPS is off)
		_, statErr := os.Stat(filepath.Join(o.dataDir, "tls.crt"))
		if syslogCert, syslogKey, err = web.SelfSigned(o.dataDir); err != nil {
			return nil, "", "", fmt.Errorf("cannot generate a self-signed certificate: %w", err)
		}
		if os.IsNotExist(statErr) && webTLS.Current().Mode == "self" { // only warn on first generation
			log.Printf("Generated self-signed certificate %s; browsers will report it as untrusted. An issued certificate can be uploaded, or requested from Let's Encrypt, on the System page", syslogCert)
		}
	}
	return webTLS, syslogCert, syslogKey, nil
}

// bootstrapAdmin creates the first administrator when there is no account
// yet and logs its temporary password once.
func bootstrapAdmin(o options, users *auth.Store, aud *audit.Log) error {
	pw, err := users.Bootstrap(o.user, o.password)
	switch {
	case err != nil:
		return fmt.Errorf("cannot create the initial administrator: %w (three of upper case, lower case, digits and symbols are required; or omit -password to have one generated)", err)
	case pw != "":
		aud.Add("system", "", "create initial administrator", o.user, "ok", "")
		if o.password == "" {
			log.Printf("Created initial administrator %s, temporary password: %s (shown once; it must be changed at first sign-in)", o.user, pw)
		} else {
			log.Printf("Created initial administrator %s", o.user)
		}
	case o.explicit["user"] || o.explicit["password"]:
		log.Printf("Note: accounts already exist, so -user and -password apply only on first start and are ignored; see the quickstart guide to recover a forgotten password")
	}
	return nil
}

// housekeeping is what the once-a-second loop works on.
type housekeeping struct {
	st    *store.Store
	arch  *archive.Writer
	aud   *audit.Log
	eng   *rules.Engine
	smart *correlate.Correlator
	users *auth.Store
	self  selfGuard
	udp   net.Addr // where UDP Syslog is received; nil when it is not
}

// run ticks once a second until ctx ends: it flushes the archive and the
// correlator every second and spreads the once-a-minute checks over the
// minute so they never run in the same tick.
func (h *housekeeping) run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			h.tick(i, now)
		}
	}
}

func (h *housekeeping) tick(i int, now time.Time) {
	h.smart.Tick(now)
	_ = h.arch.Flush() // Flush counts each failure in the archive stats shown on the health page
	switch i % 60 {
	case 0:
		h.users.GC()
	case 5: // incidents nothing will report the end of
		h.st.CloseQuiet(now)
	case 15: // "expected but absent" rules
		for _, al := range h.eng.CheckAbsent(now) {
			if al.Shadow {
				log.Printf("SHADOW [%s] %s: %s", al.Rule, al.Key, firstNonEmpty(al.Text, al.Message))
				h.st.AddAlert(al)
				continue
			}
			h.smart.Submit(al)
		}
	case 30: // source silence
		for _, a := range h.st.SilenceCheck(now) {
			h.smart.Submit(a)
		}
	case 45: // disk space
		guardDisk(h.arch, h.st, h.aud, h.smart, now)
	case 50: // Logbell itself losing logs or failing to write
		h.aud.Retry()
		syslog.UpdateKernelDrops(h.udp)
		if a := h.self.check(now, selfCounters{KernelDropped: syslog.Stats.KernelDropped.Load(), RecvDropped: syslog.Stats.Dropped.Load(), StoreDropped: h.st.Dropped(),
			StoreErrors: h.st.WriteErrors(), ArchiveErrors: h.arch.Errors()}); a != nil {
			h.smart.Submit(*a)
		}
	}
	if i%3600 == 0 {
		h.eng.GC(now)
	}
}

// logStarted prints where the console and Syslog listen, and on a first
// run what to do next.
func logStarted(o options, webTLS *web.WebTLSManager, firstRun bool) {
	absData, err := filepath.Abs(o.dataDir)
	if err != nil {
		absData = o.dataDir // only used in the startup log line
	}
	keep := fmt.Sprintf("logs kept for %d days", o.retention)
	if o.retention == 0 {
		keep = "logs are not pruned (all kept)"
	}
	lan := web.LANHosts()
	urls := consoleURLs(o.httpAddr, webTLS.HTTPS(), lan)
	log.Printf("Logbell %s started: console %s, syslog receiver %s (UDP and TCP), data directory %s, %s",
		version, urls[0], o.listen, absData, keep)
	if len(urls) > 1 {
		log.Printf("Console address for other hosts on the network: %s", strings.Join(urls[1:], "  "))
	}
	if firstRun {
		signIn := "sign in as " + o.user
		if o.password == "" { // generated and printed by bootstrapAdmin; one that was given is neither printed nor has to be changed
			signIn += " (the temporary password is above and must be changed)"
		}
		log.Printf("Next: open the console and %s; set the switches' syslog server to %s. The default rules are enabled. Alerts appear in the console only; to push them to DingTalk, Feishu or WeCom, add a channel under Monitoring > Notification channels.", signIn, syslogTarget(o.listen, lan))
	}
	if webTLS.Current().Mode == "off" {
		log.Printf("Warning: HTTPS is disabled for the web console; passwords and sessions travel in clear text. Use only on a trusted network or behind a reverse proxy")
	}
}

// run is the whole program: parse flags, open data, start each part, and exit in order when ctx ends. ready is called once the web listener is up (tests use it to get the actual port).
func run(ctx context.Context, args []string, out io.Writer, ready func(webAddr string)) (err error) {
	o, err := parseOptions(args, out)
	if err != nil {
		return err
	}
	if o.showVersion {
		fmt.Fprintln(out, "Logbell", version)
		if c := buildCommit(debug.ReadBuildInfo()); c != "" {
			fmt.Fprintln(out, c)
		}
		return nil
	}

	st, err := store.Open(o.dataDir, o.retention)
	if err != nil {
		return fmt.Errorf("cannot open the data directory: %w", err)
	}
	defer closeInto(&err, st)
	// Write verbatim per-device files (hosts/<IP>/<date>.log) as the long-term archive; the database keeps only -retention days for web queries.
	arch, err := archive.Open(o.dataDir, archive.Options{})
	if err != nil {
		return err
	}
	defer closeInto(&err, arch)
	cfg, err := settings.Open(o.dataDir)
	if err != nil {
		return fmt.Errorf("cannot read the configuration: %w", err)
	}
	// Listen address: startup flag or environment variable wins; otherwise the one saved in the web UI; if neither, :514
	if a := cfg.Get().SyslogAddr; !o.explicit["syslog"] && os.Getenv("LOGBELL_SYSLOG") == "" && a != "" {
		o.listen = a
	}
	if err := checkAddr("syslog", o.listen); err != nil {
		return err
	}
	eng := rules.NewEngine()
	eng.OnMatch = st.RecordMatch
	st.SyncRules(cfg.Get().Rules, time.Now())
	if err := eng.Load(cfg.Get().Rules); err != nil {
		return fmt.Errorf("invalid rule: %w", err)
	}
	if err := os.Chmod(o.dataDir, 0o700); err != nil {
		log.Printf("Warning: cannot set permissions on the data directory: %v", err)
	}
	// Bind both ports first, then create the admin and print the temporary password:
	// if a port cannot be bound, error out directly instead of first giving a false impression of a successful start.
	var syslogBusy string
	udpConn, tcpLn, err := syslog.Listen(o.listen)
	if err != nil {
		_, port, _ := net.SplitHostPort(o.listen) // checkAddr already validated it; a bad value only skips the hint
		if addrInUse(err) && port == "514" {
			syslogBusy = "port 514 is in use on this host (for example by rsyslogd); watch local files instead or choose another port"
			log.Printf("Note: %s; the web console has been started.", syslogBusy)
		} else {
			return listenErr("Syslog", o.listen, err)
		}
	}
	closeSyslog := func() {
		if udpConn != nil {
			_ = udpConn.Close() // shutdown or startup abort; nothing is buffered on the socket
		}
		if tcpLn != nil {
			_ = tcpLn.Close() // shutdown or startup abort; accepted connections close on their own
		}
	}
	webLn, err := net.Listen("tcp", o.httpAddr)
	if err != nil {
		closeSyslog()
		return listenErr("web console", o.httpAddr, err)
	}
	defer func() { _ = webLn.Close() }() // srv.Shutdown normally closes it first; this covers early returns
	webTLS, syslogCert, syslogKey, err := setupTLS(o, cfg)
	if err != nil {
		closeSyslog()
		return err
	}
	aud, err := audit.Open(o.dataDir)
	auditOK := err == nil
	if err != nil {
		if aud == nil {
			closeSyslog()
			return fmt.Errorf("cannot open the audit log: %w", err)
		}
		log.Printf("Critical: %v", err) // keep running, and record the verification failure itself in the audit log
		aud.Add("system", "", "audit log verification failed", "", "fail", err.Error())
	}
	defer closeInto(&err, aud)
	users, err := auth.Open(o.dataDir)
	if err != nil {
		closeSyslog()
		return fmt.Errorf("cannot read accounts: %w", err)
	}
	firstRun := users.Empty()
	if err := bootstrapAdmin(o, users, aud); err != nil {
		closeSyslog()
		return err
	}
	aud.Add("system", "", "service started", version, "ok", "")
	defer aud.Add("system", "", "service stopped", version, "ok", "")

	notify.Default.Record = st.AddAlert
	sent := &deliveries{st: st, out: notify.Default, targets: func() []notify.Target { return cfg.Get().Notify }}
	notify.Default.Journal = sent
	// correlate.Submit emits synchronously (every alert is emitted at once; there
	// is no hold/merge queue), so the emit outcome recorded here is already final
	// when Submit returns and the log handler can pop it into the rule match.
	// The alert time+count guard against popping an outcome recorded for a
	// different alert of the same rule+key (e.g. a housekeeping alert).
	type emitResult struct {
		status, detail string
		at             time.Time
		count          int
	}
	var emitMu sync.Mutex
	lastEmit := map[string]emitResult{}
	aggCfg := digestConfigFromSettings(cfg.Get().Digest)
	agg, err := correlate.NewDurableAggregator(aggCfg, st.DB(), func(d rules.Digest) {
		notify.Default.Deliver(cfg.Get().Notify, d)
	})
	if err != nil {
		closeSyslog()
		return err
	}
	agg.OnError = func(op string, err error) { log.Printf("Alert digest %s failed: %v", op, err) }
	agg.Hold = func(a *rules.Alert) bool { return st.Held(a, time.Now()) }
	sent.Resume(time.Now())
	agg.RecoverPending()
	smart := correlate.New(func(a rules.Alert) {
		status, detail := emitAlert(st, cfg.Get().Notify, agg, a)
		emitMu.Lock()
		if len(lastEmit) >= 8192 { // transient hand-off only; never grow without bound
			clear(lastEmit)
		}
		lastEmit[a.Rule+"\x00"+a.Key] = emitResult{status, detail, a.Time, a.Count}
		emitMu.Unlock()
	})

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() { // when an alert storm stops and no next log triggers close-out, emit the "N omitted" summary
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				alertLog.Flush()
			}
		}
	}()
	hk := &housekeeping{st: st, arch: arch, aud: aud, eng: eng, smart: smart, users: users}
	if udpConn != nil {
		hk.udp = udpConn.LocalAddr()
	}
	go hk.run(ctx)

	pipe := syslog.NewPipeline(newHandlerWithPush(st, arch, eng, smart, func(a rules.Alert) (string, string, bool) {
		emitMu.Lock()
		defer emitMu.Unlock()
		k := a.Rule + "\x00" + a.Key
		v, ok := lastEmit[k]
		if !ok {
			return "", "", false
		}
		delete(lastEmit, k)
		if !v.at.Equal(a.Time) || v.count != a.Count {
			return "", "", false
		}
		return v.status, v.detail, true
	}))
	pipe.Drop = eng.ShouldDrop
	defer notify.Default.Wait()  // wait for in-flight notification retries before exiting
	defer agg.Close()            // flush any pending alert digests before waiting for delivery
	defer pipe.Close()           // process queued logs before exiting
	fatal := make(chan error, 1) // fatal errors from background goroutines: record them and shut the whole program down in order
	if udpConn != nil && tcpLn != nil {
		go func() {
			if err := syslog.ServeListeners(ctx, o.listen, udpConn, tcpLn, pipe); err != nil && ctx.Err() == nil {
				fatal <- fmt.Errorf("reception interrupted (syslog): %w", err)
				cancel()
			}
		}()
	}
	inputs := &web.Inputs{}
	inputs.Add(web.Input{Name: "syslog", Addr: o.listen, Detail: syslogBusy})
	startSyslogTLS(ctx, cfg, o.dataDir, o.listen, syslogCert, syslogKey, pipe, inputs)
	ft := syslog.NewFileTailer(pipe, filepath.Join(o.dataDir, "file_offsets.json"))
	if fw := cfg.Get().FileWatch; fw != nil {
		ft.Reload(fw.Enabled, fw.Paths)
	}
	ftDone := make(chan struct{})
	defer func() {
		cancel()
		<-ftDone
	}()
	go func() {
		ft.Run(ctx)
		close(ftDone)
	}()

	pm := openPortMon(o.dataDir, time.Now())
	pm.OnAlert = snmpAlert(st, func() []notify.Target { return cfg.Get().Notify }, agg)
	pm.OnError = func(err error) { log.Printf("SNMP monitor: %v", err) }
	resumePortMon(pm, st)
	pm.Start(ctx)

	ws := &web.Server{Store: st, Engine: eng, Settings: cfg, Ctx: ctx, PortMon: pm,
		Auth: users, Audit: aud, AuditOK: auditOK, Version: version, DigestStats: func() any { return agg.Stats() }, Waiting: agg.Waiting, Resend: sent.Resend, DigestDefault: digestDefault(), OnDigestChange: func(d settings.DigestConfig) { agg.SetConfig(digestToAggregatorConfig(d)) }, TLS: webTLS.HTTPS(), WebTLS: webTLS, Pipeline: pipe, FileTailer: ft, Inputs: inputs, Archive: arch}
	srv := &http.Server{Addr: o.httpAddr, ReadHeaderTimeout: 10 * time.Second, Handler: ws.Handler()}
	go func() {
		<-ctx.Done()
		sctx, done := context.WithTimeout(context.Background(), ShutdownTimeout)
		defer done()
		if err := srv.Shutdown(sctx); err != nil {
			log.Printf("Web shutdown timed out; closing remaining connections: %v", err)
		}
	}()
	if ready != nil {
		ready(webLn.Addr().String())
	}
	logStarted(o, webTLS, firstRun)
	// Same-port hot switching: the listener splits TLS/plaintext by first byte, so web UI mode changes apply to new connections immediately
	err = srv.Serve(webTLS.Listener(webLn))
	select {
	case e := <-fatal:
		return e
	default:
	}
	if err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("cannot start the web console: %w", err)
	}
	return nil
}

// emitAlert is the alert outlet: apply alert handling (maintenance windows, explicit ack
// silence and permanent ack suppress notification only, not recording), store the alert,
// then decide from the handling result whether to notify. It returns the push outcome
// (status, detail) for the triggering log's rule match: "queued" when the alert waits for the
// next digest, "pushed" when it was sent at once. An incident mark (Merged) never suppresses,
// it only groups. Shadow alerts and no-notify info records (e.g. source silence) are recorded
// only, never pushed.
func emitAlert(st *store.Store, targets []notify.Target, agg *correlate.Aggregator, a rules.Alert) (string, string) {
	shouldNotify := st.PrepareAlert(&a)
	alertLog.Printf("ALERT [%s] %s: %s", a.Rule, a.Key, firstNonEmpty(a.Text, a.Message))
	a.StoreID = st.AddAlert(a)
	switch {
	case a.Shadow:
		return "shadow", "Shadow mode (recorded, not pushed)"
	case a.NoNotify:
		return "suppressed", "Informational (recorded, not pushed)"
	case a.Muted:
		return "muted", "Suppressed by a maintenance window (not pushed)"
	case a.AckedBy != "" && a.AckPermanent:
		return "acked", "Muted for this type (" + a.AckedBy + ", not pushed)"
	case a.AckedBy != "":
		return "acked", "Acknowledged and silenced (" + a.AckedBy + ", not pushed)"
	case !shouldNotify:
		return "suppressed", "Suppressed (not pushed)"
	}
	var chNames []string
	for _, t := range targets {
		if !t.Enabled {
			continue
		}
		label := t.Type
		switch label {
		case "mail", "smtp":
			label = "Email"
		case "dingtalk":
			label = "DingTalk"
		case "feishu":
			label = "Feishu"
		case "wecom":
			label = "WeCom"
		case "webhook":
			label = "Webhook"
		}
		if t.Name != "" {
			label += "(" + t.Name + ")"
		}
		chNames = append(chNames, label)
	}
	if len(chNames) == 0 {
		return "no_channel", "Alert raised, but no notification channel is enabled (shown in the console only)"
	}
	if agg != nil {
		if buffered := agg.Submit(a); buffered {
			return "queued", "Queued for digest to " + strings.Join(chNames, ", ")
		}
		return "pushed", "Pushed to " + strings.Join(chNames, ", ")
	}
	notify.Send(targets, a)
	return "pushed", "Pushed to " + strings.Join(chNames, ", ")
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func webURL(addr string, tls bool) string {
	scheme := "http://"
	if tls {
		scheme = "https://"
	}
	if len(addr) > 0 && addr[0] == ':' {
		return scheme + "localhost" + addr
	}
	return scheme + addr
}

// consoleURLs are the console addresses printed at startup: when listening on all interfaces, localhost for this machine first,
// then addresses other computers on the LAN can open.
func consoleURLs(addr string, tls bool, lan []string) []string {
	urls := []string{webURL(addr, tls)}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || (host != "" && host != "0.0.0.0" && host != "::") {
		return urls
	}
	if host != "" {
		urls[0] = webURL(":"+port, tls)
	}
	for _, ip := range lan {
		urls = append(urls, webURL(net.JoinHostPort(ip, port), tls))
	}
	return urls
}

// syslogTarget is the receiver address to tell users to enter on switches: when listening on all interfaces, use this machine's LAN IP;
// a switch pointing at localhost would never be received.
func syslogTarget(listen string, lan []string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		return listen
	}
	if len(lan) == 0 {
		return "port " + port + " of this host's IP"
	}
	return net.JoinHostPort(lan[0], port)
}

// newHandler returns the handling chain for each log: verbatim archive ->
// fault-correlation observation -> rules and push decision -> store (with the
// rule matches filled in). Concurrency-safe.
func newHandler(st *store.Store, arch *archive.Writer, eng *rules.Engine, smart *correlate.Correlator) func(syslog.Message) {
	return newHandlerWithPush(st, arch, eng, smart, nil)
}

// newHandlerWithPush is newHandler plus popPush, which returns the emit
// outcome recorded synchronously during smart.Submit (correlate.Submit emits
// before it returns, even when the digest then holds the message), so each match's push
// status is the real outcome, not a guess. A mutex serializes Submit+pop so
// concurrent handlers firing the same rule+key cannot pop each other's
// outcome; logs that fire no alert never take it. With popPush nil (tests
// whose Emit only collects alerts) a fired alert is reported as pushed.
func newHandlerWithPush(st *store.Store, arch *archive.Writer, eng *rules.Engine, smart *correlate.Correlator, popPush func(a rules.Alert) (string, string, bool)) func(syslog.Message) {
	var submitMu sync.Mutex
	return func(m syslog.Message) {
		if eng.ShouldDrop(m) {
			return
		}
		if arch != nil && m.Input != "file" { // files already written by an external rsyslog are not archived again
			arch.Write(m)
		}
		smart.Observe(&m)
		alerts, matches := eng.ProcessWithMatches(m)
		for _, a := range alerts {
			if a.Shadow { // shadow alerts are only recorded; they do not enter fault correlation or notification
				log.Printf("SHADOW [%s] %s: %s", a.Rule, a.Key, firstNonEmpty(a.Text, a.Message))
				st.AddAlert(a)
				continue
			}
			submitMu.Lock()
			smart.Submit(a)
			status, detail, ok := "", "", false
			if popPush != nil {
				status, detail, ok = popPush(a)
			}
			submitMu.Unlock()
			if !ok {
				status, detail = "pushed", "alert raised"
			}
			for i := range matches {
				if matches[i].Rule == a.Rule && matches[i].PushStatus == "pending" {
					matches[i].PushStatus, matches[i].PushDetail = status, detail
					break
				}
			}
		}
		back := m.Up()
		for i := range matches {
			if matches[i].Fault != "" {
				back = append(back, matches[i].Fault)
			}
		}
		for _, in := range st.Recover(back, m.Received) {
			if a, ok := eng.Recovery(in.Rule, in.Key, in.Host, in.Addr, in.FirstSeen, &m); ok && !in.Silenced {
				submitMu.Lock()
				smart.Submit(a)
				submitMu.Unlock()
			}
		}
		m.Matches = matches
		st.Add(m)
	}
}

// guardDisk checks archive space once a minute. Database cleanup requires
// critical space on the database volume as well. Each deletion is audited.
func guardDisk(arch *archive.Writer, st *store.Store, aud *audit.Log, smart *correlate.Correlator, now time.Time) {
	for _, e := range arch.Guard() {
		a := rules.Alert{Time: now, Rule: "disk space", Key: "this host", Count: 1, Window: "-", Source: "system"}
		left := fmt.Sprintf("%.1f%% free (%s)", e.FreePct, humanBytes(e.Free))
		switch e.Kind {
		case archive.LowSpace:
			a.Level, a.Severity = "warning", "warning"
			a.Text = "Low disk space on the archive disk: " + left + ". Below 5 percent the oldest log archives are deleted automatically; extend the disk or move the archives soon."
		case archive.SpaceRecovered:
			a.Level, a.Severity, a.Recovered = "info", "info", true
			a.Text = "Disk space on the archive disk has recovered: " + left
		case archive.DeletedDay:
			a.Level, a.Severity = "crit", "critical"
			a.Text = fmt.Sprintf("Disk nearly full (%s): deleted the log archive of %s (%d files) so that new logs can still be written. Log retention may now be under six months.", left, e.Day, e.Files)
			aud.Add("system", "", "disk nearly full, deleted the oldest log archive", e.Day, "ok", fmt.Sprintf(`{"day":%q,"files":%d}`, e.Day, e.Files))
		case archive.NothingToDelete:
			d, err := st.PurgeOldestDayIf(now, time.Local, arch.CriticalSpace)
			if err != nil || d == "" {
				continue
			}
			a.Level, a.Severity = "crit", "critical"
			a.Text = fmt.Sprintf("Disk nearly full (%s): no archive files remain to delete, so the logs of \"%s\" were deleted from the database.", left, d)
			aud.Add("system", "", "disk nearly full, deleted the oldest segment of database logs", d, "ok", fmt.Sprintf(`{"day":%q}`, d))
		}
		a.Message = a.Text
		smart.Submit(a)
	}
}

func humanBytes(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.0f MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d KiB", n>>10)
}

// startSyslogTLS starts Syslog over TLS reception (on by default, port 6514, zero flags).
// The certificate reuses the web one (self-signed or -cert/-key); with web HTTPS off, a self-signed one is still generated for TLS reception.
// If the port is taken or the certificate/CA has a problem, only this path degrades, stated plainly in the log/health check; UDP/TCP reception continues as usual.
func startSyslogTLS(ctx context.Context, cfg *settings.Store, dataDir, listen, certFile, keyFile string, pipe *syslog.Pipeline, inputs *web.Inputs) {
	set := settings.SyslogTLS{}
	if cfg.Get().SyslogTLS != nil {
		set = *cfg.Get().SyslogTLS
	}
	if set.Disabled {
		inputs.Add(web.Input{Name: "syslog-tls", Detail: "Disabled (can be re-enabled on the System page; effective after restart)"})
		return
	}
	addr := set.Addr
	if addr == "" {
		addr = syslog.TLSAddr(listen)
	}
	idx := inputs.Add(web.Input{Name: "syslog-tls", Addr: addr, MTLS: set.RequireClient})
	fail := func(err error) {
		log.Printf("Critical: syslog TLS receiver not started (%s): %v. UDP and TCP reception are unaffected; change the port or disable it on the System page and restart", addr, err)
		inputs.Fail(idx, "Not started: "+err.Error())
	}
	if certFile == "" || keyFile == "" {
		var err error
		if certFile, keyFile, err = web.SelfSigned(dataDir); err != nil {
			fail(err)
			return
		}
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		fail(err)
		return
	}
	tlsCfg, err := syslog.ServerTLSConfig(cert, set.ClientCA, set.RequireClient)
	if err != nil {
		fail(err)
		return
	}
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		fail(err)
		return
	}
	inputs.SetFingerprint(idx, syslog.CertFingerprint(cert))
	log.Printf("Syslog TLS receiver started: %s (certificate SHA-256 fingerprint %s%s)", addr, syslog.CertFingerprint(cert),
		map[bool]string{true: ", client certificate required", false: ""}[set.RequireClient])
	go func() {
		if err := syslog.ServeTLS(ctx, ln, pipe); err != nil {
			log.Printf("Syslog TLS receiver stopped: %v", err)
		}
	}()
}

// closeInto closes c and keeps its error in *err unless an earlier error is already there.
func closeInto(err *error, c io.Closer) {
	if cerr := c.Close(); cerr != nil && *err == nil {
		*err = cerr
	}
}

// openPortMon loads the SNMP probe configuration. A file it cannot read
// (corrupt, or sealed with another instance's secret.key) is moved aside
// rather than left for the next save to overwrite, and the probe starts
// empty; log alerting never depends on it.
func openPortMon(dataDir string, now time.Time) *portmon.Monitor {
	path := filepath.Join(dataDir, "portmon.json")
	pm := portmon.New(path)
	err := pm.Load()
	if err == nil {
		return pm
	}
	aside := path + ".unreadable-" + now.Format("20060102-150405")
	if rerr := os.Rename(path, aside); rerr != nil {
		log.Printf("Warning: cannot read the SNMP probe configuration (feature disabled; log alerting is unaffected) and cannot move the file aside: %v; %v", err, rerr)
	} else {
		log.Printf("Warning: cannot read the SNMP probe configuration (feature disabled; log alerting is unaffected); the file is kept as %s: %v", aside, err)
	}
	return portmon.New(path)
}

// resumePortMon hands the open incidents of the SNMP monitor back to it after a restart, and closes those
// about ports and devices it no longer watches, now and whenever the monitored ports change.
func resumePortMon(pm *portmon.Monitor, st *store.Store) {
	pm.OnEnd = func(ref portmon.Ref) { st.EndUnwatched(ref.Rule, ref.Key, time.Now()) }
	var open []portmon.Ref
	for _, rule := range portmon.Rules {
		for _, in := range st.OpenOf(rule) {
			open = append(open, portmon.Ref{Rule: rule, Key: in.Key})
		}
	}
	for _, ref := range pm.Resume(open) {
		pm.OnEnd(ref)
	}
}

func digestToAggregatorConfig(d settings.DigestConfig) correlate.AggregatorConfig {
	cfg := correlate.DefaultAggregatorConfig()
	if !d.Enabled {
		cfg.GroupWait = 0
	} else {
		cfg.GroupWait = time.Duration(d.WaitSec) * time.Second
	}
	if d.IntervalSec > 0 {
		cfg.GroupInterval = time.Duration(d.IntervalSec) * time.Second
	}
	return cfg
}

func digestConfigFromSettings(saved *settings.DigestConfig) correlate.AggregatorConfig {
	if saved != nil {
		return digestToAggregatorConfig(*saved)
	}
	return digestConfigFromEnv()
}

// digestDefault is what digestConfigFromEnv yields, in the form the page shows.
func digestDefault() settings.DigestConfig {
	cfg := digestConfigFromEnv()
	sec := func(d time.Duration) int { return int((d + time.Second - 1) / time.Second) }
	return settings.DigestConfig{Enabled: cfg.GroupWait > 0, WaitSec: sec(cfg.GroupWait), IntervalSec: sec(cfg.GroupInterval)}
}

func digestConfigFromEnv() correlate.AggregatorConfig {
	cfg := correlate.DefaultAggregatorConfig()
	if raw := strings.TrimSpace(os.Getenv("LOGBELL_DIGEST_WAIT")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d >= 0 {
			cfg.GroupWait = d
		}
	}
	if raw := strings.TrimSpace(os.Getenv("LOGBELL_DIGEST_INTERVAL")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			cfg.GroupInterval = d
		}
	}
	return cfg
}
