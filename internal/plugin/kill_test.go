package plugin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/johyunchol/ktunnel/internal/store"
)

// killFixture drives the plugin the way frps does: a login, then a proxy and
// heartbeats that echo the session metadata the login stamped.
type killFixture struct {
	t     *testing.T
	h     *Handler
	user  *store.User
	token string
}

func newKillFixture(t *testing.T) *killFixture {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "plugin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.SetServerInfo(store.ServerInfo{Addr: "relay.example", Port: 7000, Domain: "example.test"}); err != nil {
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
	return &killFixture{t: t, h: &Handler{Store: st}, user: user, token: token}
}

func (f *killFixture) login(runID string) response {
	f.t.Helper()
	content := map[string]any{"hostname": "host", "metas": map[string]any{metaToken: f.token}}
	if runID != "" {
		content["run_id"] = runID
	}
	raw, err := json.Marshal(content)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.h.login(raw, httptest.NewRequest(http.MethodPost, "/", nil))
}

// open logs in as a fresh process and opens one tunnel, returning the session
// id and the identity frps would echo on later operations.
func (f *killFixture) open(runID, subdomain string) (int64, userInfo) {
	f.t.Helper()
	resp := f.login("")
	if resp.Reject {
		f.t.Fatalf("login rejected: %s", resp.RejectReason)
	}
	metas := resp.Content.(map[string]any)["metas"].(map[string]string)
	id, err := strconv.ParseInt(metas[metaSession], 10, 64)
	if err != nil {
		f.t.Fatal(err)
	}
	u := userInfo{User: f.user.Name, Metas: metas, RunID: runID}
	raw, _ := json.Marshal(newProxyContent{User: u, ProxyName: subdomain, ProxyType: "http", SubDomain: subdomain})
	if resp := f.h.newProxy(raw); resp.Reject {
		f.t.Fatalf("proxy rejected: %s", resp.RejectReason)
	}
	return id, u
}

func (f *killFixture) ping(u userInfo) response {
	raw, _ := json.Marshal(userOnlyContent{User: u})
	return f.h.ping(raw)
}

func TestOwnerKillStopsThatProcessOnly(t *testing.T) {
	f := newKillFixture(t)
	killedID, killed := f.open("run-killed", "one")
	_, other := f.open("run-other", "two")

	if err := f.h.Store.KillSessionForUser(killedID, f.user.ID); err != nil {
		t.Fatal(err)
	}

	if resp := f.ping(killed); !resp.Reject || resp.RejectReason != store.ReasonKilledByOwner {
		t.Fatalf("heartbeat of the killed session: %#v", resp)
	}
	// frpc reconnects with the run id it already has; that must not revive it.
	if resp := f.login("run-killed"); !resp.Reject || resp.RejectReason != store.ReasonKilledByOwner {
		t.Fatalf("reconnect of the killed process: %#v", resp)
	}
	if resp := f.ping(other); resp.Reject {
		t.Fatalf("another tunnel on the same token was cut: %s", resp.RejectReason)
	}
	if resp := f.login("run-other"); resp.Reject {
		t.Fatalf("another process on the same token cannot reconnect: %s", resp.RejectReason)
	}
	if resp := f.login(""); resp.Reject {
		t.Fatalf("the token cannot start a new tunnel: %s", resp.RejectReason)
	}
}

func TestAdminKillReasonAndCooldown(t *testing.T) {
	f := newKillFixture(t)
	id, u := f.open("run-1", "one")
	if err := f.h.Store.KillSession(id); err != nil {
		t.Fatal(err)
	}
	if resp := f.ping(u); !resp.Reject || resp.RejectReason != store.ReasonKilledByAdmin {
		t.Fatalf("heartbeat: %#v", resp)
	}
	for _, runID := range []string{"run-1", ""} {
		resp := f.login(runID)
		if !resp.Reject || len(resp.RejectReason) < len(store.ReasonKickCooldown) ||
			resp.RejectReason[:len(store.ReasonKickCooldown)] != store.ReasonKickCooldown {
			t.Fatalf("login with run id %q during the cooldown: %#v", runID, resp)
		}
	}
}

func TestRevokedTokenIsNotReportedAsAdminKill(t *testing.T) {
	f := newKillFixture(t)
	id, u := f.open("run-1", "one")
	sess, err := f.h.Store.Session(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.h.Store.RevokeToken(sess.TokenID); err != nil {
		t.Fatal(err)
	}
	if resp := f.ping(u); !resp.Reject || resp.RejectReason != store.ReasonTokenRevoked {
		t.Fatalf("heartbeat: %#v", resp)
	}
}

// A session that merely timed out must not be told it was terminated: the
// client gives up for good on that answer instead of logging in again.
func TestExpiredSessionIsAskedToReconnect(t *testing.T) {
	f := newKillFixture(t)
	id, u := f.open("run-1", "one")
	if err := f.h.Store.EndSession(id); err != nil {
		t.Fatal(err)
	}
	resp := f.ping(u)
	if !resp.Reject {
		t.Fatal("heartbeat of an ended session was accepted")
	}
	for _, terminal := range []string{store.ReasonKilledByAdmin, store.ReasonKilledByOwner, store.ReasonTokenRevoked, store.ReasonAccountDisabled, store.ReasonKickCooldown} {
		if resp.RejectReason == terminal {
			t.Fatalf("expired session got the terminal reason %q", terminal)
		}
	}
	if resp := f.login("run-1"); resp.Reject {
		t.Fatalf("expired process cannot reconnect: %s", resp.RejectReason)
	}
}
