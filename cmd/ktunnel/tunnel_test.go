package main

import (
	"bytes"
	"testing"

	"github.com/johyunchol/ktunnel/internal/store"
)

func TestTerminalReasonReadsFrpLogLines(t *testing.T) {
	for line, want := range map[string]string{
		// A rejected heartbeat, as frp's coloured console writer prints it.
		"\x1b[1;31m2026-12-02 10:00:00.000 [E] [client/control.go:194] [abc] pong message contains error: " + store.ReasonKilledByOwner + "\n\x1b[0m": store.ReasonKilledByOwner,
		"2026-12-02 10:00:00.000 [E] [client/control.go:194] pong message contains error: " + store.ReasonKilledByAdmin + "\n":                        store.ReasonKilledByAdmin,
		// A refused reconnect keeps the detail the relay added.
		"2026-12-02 10:00:01.000 [W] [client/service.go:323] connect to server error: " + store.ReasonKickCooldown + " - try again in 5 min\n": store.ReasonKickCooldown + " - try again in 5 min",
		"[W] connect to server error: " + store.ReasonTokenRevoked + "\n":                                                                      store.ReasonTokenRevoked,
		"[W] connect to server error: " + store.ReasonAccountDisabled + "\n":                                                                   store.ReasonAccountDisabled,
		// Outages and an expired session are not a reason to give up.
		"[W] connect to server error: dial tcp 203.0.113.1:7000: connect: connection refused\n": "",
		"[E] pong message contains error: session expired - reconnect\n":                        "",
		"[I] login to server success, get run id [abc]\n":                                       "",
	} {
		if got := terminalReason(line); got != want {
			t.Errorf("terminalReason(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestReasonWatcherReportsFirstReasonAndPassesOtherLines(t *testing.T) {
	var out bytes.Buffer
	w := newReasonWatcher(&out)

	ordinary := "[W] connect to server error: i/o timeout\n"
	if n, err := w.Write([]byte(ordinary)); n != len(ordinary) || err != nil {
		t.Fatalf("n=%d err=%v", n, err)
	}
	first := "[E] pong message contains error: " + store.ReasonKilledByOwner + "\n"
	if n, err := w.Write([]byte(first)); n != len(first) || err != nil {
		t.Fatalf("n=%d err=%v", n, err)
	}
	// The reconnect that follows must neither block nor replace the reason.
	if _, err := w.Write([]byte("[W] connect to server error: " + store.ReasonTokenRevoked + "\n")); err != nil {
		t.Fatal(err)
	}

	if out.String() != ordinary {
		t.Fatalf("passed through %q, want only the ordinary line", out.String())
	}
	select {
	case got := <-w.reasons:
		if got != store.ReasonKilledByOwner {
			t.Fatalf("reason=%q", got)
		}
	default:
		t.Fatal("no reason reported")
	}
}
