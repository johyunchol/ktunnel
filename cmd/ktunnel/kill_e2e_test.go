//go:build !race

// These tests start and stop a real frp client inside the test process. frp
// v0.71.0 has data races of its own on that path (Service.stop against
// keepControllerWorking, and its process-wide logger being re-initialised
// while goroutines of an earlier client still log), so the race detector
// fails them regardless of this package's code. They run in the plain
// `go test ./...` pass.

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/server"
	"github.com/johyunchol/ktunnel/internal/plugin"
	"github.com/johyunchol/ktunnel/internal/store"
)

const frpsHelperEnv = "KTUNNEL_TEST_FRPS_CONFIG"

// TestMain lets the test binary double as the relay. frps runs in its own
// process, as in production, so its log output cannot reach the client's
// reason watcher through frp's process-wide logger.
func TestMain(m *testing.M) {
	if path := os.Getenv(frpsHelperEnv); path != "" {
		runHelperFRPS(path)
		return
	}
	os.Exit(m.Run())
}

func runHelperFRPS(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var cfg v1.ServerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		panic(err)
	}
	if err := cfg.Complete(); err != nil {
		panic(err)
	}
	svc, err := server.NewService(&cfg)
	if err != nil {
		panic(err)
	}
	svc.Run(context.Background())
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// relayFixture is a real frps wired to the real plugin handler and store.
type relayFixture struct {
	st   *store.Store
	user *store.User
	cfg  *Config
}

func startRelay(t *testing.T) *relayFixture {
	t.Helper()
	dir := t.TempDir()

	ca, caKey := makeTestCertificate(t, nil, nil, "test root", true, nil)
	leaf, leafKey := makeTestCertificate(t, ca, caKey, "relay.example.test", false, []string{"relay.example.test"})
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "relay.crt"), filepath.Join(dir, "relay.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	// The client only trusts its embedded roots; point it at the test CA.
	savedAnchors := relayTrustAnchors
	relayTrustAnchors = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	t.Cleanup(func() { relayTrustAnchors = savedAnchors })

	st, err := store.Open(filepath.Join(dir, "ktunnel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	bindPort := freePort(t)
	if err := st.SetServerInfo(store.ServerInfo{Addr: "127.0.0.1", Port: bindPort, Domain: "example.test"}); err != nil {
		t.Fatal(err)
	}
	user, err := st.CreateUser("alice", 5)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := st.IssueToken(user.ID, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	hook := httptest.NewServer(&plugin.Handler{Store: st})
	t.Cleanup(hook.Close)

	var frps v1.ServerConfig
	frps.BindAddr = "127.0.0.1"
	frps.BindPort = bindPort
	frps.VhostHTTPPort = freePort(t)
	frps.SubDomainHost = "example.test"
	frps.Transport.TLS.Force = true
	frps.Transport.TLS.CertFile = certPath
	frps.Transport.TLS.KeyFile = keyPath
	frps.Log.To = filepath.Join(dir, "frps.log")
	frps.Log.Level = "info"
	frps.HTTPPlugins = []v1.HTTPPluginOptions{{
		Name: "ktunneld", Addr: strings.TrimPrefix(hook.URL, "http://"), Path: "/",
		Ops: []string{"Login", "NewProxy", "Ping", "CloseProxy"},
	}}
	raw, err := json.Marshal(frps)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "frps.json")
	if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), frpsHelperEnv+"="+cfgPath)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(bindPort)), 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("frps did not start: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	saved := heartbeatInterval
	heartbeatInterval = 1
	t.Cleanup(func() { heartbeatInterval = saved })

	return &relayFixture{st: st, user: user, cfg: &Config{
		ServerAddr: "127.0.0.1", ServerPort: bindPort, Domain: "example.test",
		Token: token, TokenVersion: store.TokenVersionCurrent, TLSServerName: "relay.example.test",
	}}
}

// runTunnel starts a tunnel and waits until the relay reports it live.
func (f *relayFixture) runTunnel(t *testing.T, name string) (sessionID int64, done <-chan error, cancel context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ready := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- Tunnel{Name: name, Type: "http", LocalIP: "127.0.0.1", LocalPort: 9}.Run(ctx, f.cfg, false, func() { close(ready) })
	}()
	select {
	case <-ready:
	case err := <-result:
		t.Fatalf("tunnel %s never went live: %v", name, err)
	case <-time.After(20 * time.Second):
		t.Fatalf("tunnel %s never went live", name)
	}
	sess, err := f.st.SessionBySubdomain(name)
	if err != nil {
		t.Fatalf("no session for %s: %v", name, err)
	}
	return sess.ID, result, cancel
}

func waitClosed(t *testing.T, done <-chan error, within time.Duration) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(within):
		t.Fatalf("client still running %s after the tunnel was closed", within)
		return nil
	}
}

// Only one tunnel runs at a time here, as in the real client: frp's logger is
// process-wide, so two concurrent Runs would share one reason watcher. That a
// kill leaves the token's other processes alone is covered at the plugin
// level (TestOwnerKillStopsThatProcessOnly).
func TestClosingATunnelFromThePortalStopsTheClient(t *testing.T) {
	f := startRelay(t)
	id, done, _ := f.runTunnel(t, "closed")

	if err := f.st.KillSessionForUser(id, f.user.ID); err != nil {
		t.Fatal(err)
	}
	// Well under the 15s the client would otherwise wait out a lost relay.
	err := waitClosed(t, done, 8*time.Second)
	if err == nil || !strings.Contains(err.Error(), store.ReasonKilledByOwner) {
		t.Fatalf("client stopped with %v, want the reason %q", err, store.ReasonKilledByOwner)
	}

	// The device can open the same tunnel again right away: no cooldown.
	_, again, stop := f.runTunnel(t, "closed")
	select {
	case err := <-again:
		t.Fatalf("the reopened tunnel stopped: %v", err)
	case <-time.After(3 * time.Second): // several heartbeats
	}
	stop()
	<-again
}

func TestAdminKillStopsTheClientWithTheAdminReason(t *testing.T) {
	f := startRelay(t)
	id, done, _ := f.runTunnel(t, "kicked")
	if err := f.st.KillSession(id); err != nil {
		t.Fatal(err)
	}
	err := waitClosed(t, done, 8*time.Second)
	if err == nil || !strings.Contains(err.Error(), store.ReasonKilledByAdmin) {
		t.Fatalf("client stopped with %v, want the reason %q", err, store.ReasonKilledByAdmin)
	}
}
