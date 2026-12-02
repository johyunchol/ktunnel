package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/fatedier/frp/client"
	cproxy "github.com/fatedier/frp/client/proxy"
	"github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/util/log"
	golog "github.com/fatedier/golib/log"
	"github.com/johyunchol/ktunnel/internal/store"
)

// Tunnel describes one exposed service.
type Tunnel struct {
	Name       string
	Type       string // "http" or "tcp"
	LocalIP    string
	LocalPort  int
	RemotePort int // tcp only
}

// PublicURL is what the user should open or connect to.
func (t Tunnel) PublicURL(cfg *Config) string {
	if t.Type == "tcp" {
		return fmt.Sprintf("%s:%d", cfg.ServerAddr, t.RemotePort)
	}
	return fmt.Sprintf("https://%s.%s", t.Name, cfg.Domain)
}

// heartbeatInterval is how often, in seconds, the relay gets to re-check the
// session. It bounds how long a revoked token or a closed tunnel stays up.
var heartbeatInterval int64 = 30

// terminalReasons are the relay's answers that mean "stop, do not reconnect".
var terminalReasons = []string{
	store.ReasonKilledByAdmin,
	store.ReasonKilledByOwner,
	store.ReasonKickCooldown,
	store.ReasonTokenRevoked,
	store.ReasonAccountDisabled,
}

// terminalReason extracts the relay's reason from an frp log line, or returns
// "" when the line is ordinary chatter.
func terminalReason(line string) string {
	for _, reason := range terminalReasons {
		if i := strings.Index(line, reason); i >= 0 {
			rest := line[i:]
			if end := strings.IndexAny(rest, "\r\n\x1b"); end >= 0 {
				rest = rest[:end]
			}
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// reasonWatcher sits in front of frp's log output. frp reports why the relay
// refused a heartbeat or a reconnect only by logging it, and then retries
// forever; this is the one place the reason can be picked up. Lines carrying
// a terminal reason are swallowed because Run reports them itself.
type reasonWatcher struct {
	out     io.Writer
	reasons chan string
}

func newReasonWatcher(out io.Writer) *reasonWatcher {
	return &reasonWatcher{out: out, reasons: make(chan string, 1)}
}

func (w *reasonWatcher) Write(p []byte) (int, error) {
	if reason := terminalReason(string(p)); reason != "" {
		select {
		case w.reasons <- reason:
		default: // the first reason is the one that matters
		}
		return len(p), nil
	}
	return w.out.Write(p)
}

// Run connects to frps and serves the tunnel until ctx is cancelled.
//
// frp is used as a library rather than shelled out to, so ktunnel ships as a
// single binary with no frpc or Docker on the target machine.
//
// Authentication is per user: the personal token travels in the login
// metadata and ktunneld (the frps plugin) decides. There is no shared frps
// secret for clients to hold.
func (t Tunnel) Run(ctx context.Context, cfg *Config, verbose bool, onReady func()) error {
	if cfg.TokenVersion != store.TokenVersionCurrent || cfg.TLSServerName == "" {
		return fmt.Errorf("verified relay TLS requires a kt2 token - sign in to the web portal and issue a new token")
	}
	caFile, removeCA, err := materializeRelayCA()
	if err != nil {
		return fmt.Errorf("prepare relay trust anchor: %w", err)
	}
	defer removeCA()

	enabled := true

	common := &v1.ClientCommonConfig{
		ServerAddr:    cfg.ServerAddr,
		ServerPort:    cfg.ServerPort,
		LoginFailExit: &enabled,
		Metadatas:     map[string]string{"token": cfg.Token},
		Transport: v1.ClientTransportConfig{
			TLS: v1.TLSClientConfig{
				Enable: &enabled,
				TLSConfig: v1.TLSConfig{
					TrustedCaFile: caFile,
					ServerName:    cfg.TLSServerName,
				},
			},
			// frp disables heartbeats when TCP multiplexing is on (the
			// default) and relies on yamux keepalives instead. We need the
			// Ping hook to fire so that revoked tokens are cut off promptly.
			HeartbeatInterval: heartbeatInterval,
			HeartbeatTimeout:  3 * heartbeatInterval,
		},
	}
	common.Log.Level = "warn"
	if verbose {
		common.Log.Level = "info"
	}
	if err := common.Complete(); err != nil {
		return fmt.Errorf("invalid client config: %w", err)
	}
	// frp logs at info level by default; without this the connection chatter
	// drowns out the one line the user actually wants (the URL).
	log.InitLogger(common.Log.To, common.Log.Level, int(common.Log.MaxDays), common.Log.DisablePrintColor)
	watcher := newReasonWatcher(os.Stdout)
	log.Logger = log.Logger.WithOptions(golog.WithOutput(
		golog.NewConsoleWriter(golog.ConsoleConfig{Colorful: !common.Log.DisablePrintColor}, watcher)))

	base := v1.ProxyBaseConfig{
		Name: t.Name,
		Type: t.Type,
		ProxyBackend: v1.ProxyBackend{
			LocalIP:   t.LocalIP,
			LocalPort: t.LocalPort,
		},
	}

	var proxy v1.ProxyConfigurer
	switch t.Type {
	case "http":
		p := &v1.HTTPProxyConfig{ProxyBaseConfig: base}
		p.SubDomain = t.Name
		proxy = p
	case "tcp":
		proxy = &v1.TCPProxyConfig{ProxyBaseConfig: base, RemotePort: t.RemotePort}
	default:
		return fmt.Errorf("unsupported tunnel type %q", t.Type)
	}
	proxy.Complete()

	cs := source.NewConfigSource()
	if err := cs.ReplaceAll([]v1.ProxyConfigurer{proxy}, nil); err != nil {
		return fmt.Errorf("failed to build config source: %w", err)
	}

	svc, err := client.NewService(client.ServiceOptions{
		Common:                 common,
		ConfigSourceAggregator: source.NewAggregator(cs),
	})
	if err != nil {
		return err
	}

	// When frps rejects the proxy (reserved subdomain, limit reached, ...)
	// frpc keeps the control connection open and quietly retries. Watch the
	// proxy status so the user gets the reason and their prompt back.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- svc.Run(runCtx) }()

	// Once live, frpc reconnects on its own after any drop and never gives
	// up - even when the relay is refusing it because the token was revoked
	// or the session was closed from the portal. When the relay says so, stop
	// at once with its reason. Otherwise a brief outage is tolerated; anything
	// longer than lostAfter means the session is gone.
	const lostAfter = 15 * time.Second

	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	announced := false
	var lastRunning time.Time
	for {
		select {
		case err := <-runErr:
			return err
		case reason := <-watcher.reasons:
			if !announced {
				continue // a refused first login is reported through runErr
			}
			cancel()
			<-runErr
			return fmt.Errorf("tunnel closed by the relay: %s", reason)
		case <-ticker.C:
			st, ok := svc.StatusExporter().GetProxyStatus(t.Name)
			running := ok && st.Phase == cproxy.ProxyPhaseRunning
			switch {
			case ok && st.Phase == cproxy.ProxyPhaseStartErr:
				cancel()
				<-runErr
				return fmt.Errorf("%s", strings.TrimPrefix(st.Err, "start proxy error: "))
			case running:
				lastRunning = time.Now()
				if !announced && onReady != nil {
					announced = true
					onReady()
				}
			case announced && time.Since(lastRunning) > lostAfter:
				cancel()
				<-runErr
				return fmt.Errorf("connection to the relay was lost - the relay may be down or unreachable")
			}
		}
	}
}
