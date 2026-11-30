package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// shortDir is a directory whose socket paths fit the 108-byte limit.
func shortDir(t *testing.T) string {
	dir, err := os.MkdirTemp("", "hap")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// fakeRuntime is HAProxy's runtime API: it records each command and answers it with answer.
type fakeRuntime struct {
	mu       sync.Mutex
	commands []string
	answer   func(cmd string) string
}

func (f *fakeRuntime) serve(t *testing.T, socket string) {
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			r := bufio.NewReader(c)
			cmd, _ := r.ReadString('\n')
			cmd = strings.TrimSuffix(cmd, "\n")
			if strings.HasSuffix(cmd, "<<") {
				// The payload runs to the first empty line.
				for {
					l, err := r.ReadString('\n')
					if err != nil || l == "\n" {
						break
					}
					cmd += "\n" + strings.TrimSuffix(l, "\n")
				}
			}
			f.mu.Lock()
			f.commands = append(f.commands, cmd)
			f.mu.Unlock()
			io.WriteString(c, f.answer(cmd))
			c.Close()
		}
	}()
}

func (f *fakeRuntime) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.commands))
	for i, c := range f.commands {
		out[i], _, _ = strings.Cut(c, "\n")
	}
	return out
}

// haproxy answers as HAProxy 3.2 does.
func haproxy(refuseSet bool) func(string) string {
	return func(cmd string) string {
		switch {
		case strings.HasPrefix(cmd, "set ssl cert") && refuseSet:
			return "unable to load the content of '-----BEGIN' as a certificate\n\n"
		case strings.HasPrefix(cmd, "set ssl cert"):
			return "Transaction created for certificate " + strings.Fields(cmd)[3] + "!\n\n"
		case strings.HasPrefix(cmd, "commit ssl cert"):
			return "Committing " + strings.Fields(cmd)[3] + ".\nSuccess!\n\n"
		case strings.HasPrefix(cmd, "abort ssl cert"):
			return "Transaction aborted for certificate '" + strings.Fields(cmd)[3] + "'!\n\n"
		}
		return "Unknown command\n\n"
	}
}

func writePEM(t *testing.T, dir string) string {
	path := filepath.Join(dir, "site.pem")
	pem := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n\n-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"
	if err := os.WriteFile(path, []byte(pem), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSwapCertificate(t *testing.T) {
	dir := shortDir(t)
	rt := &fakeRuntime{answer: haproxy(false)}
	rt.serve(t, filepath.Join(dir, "rt.sock"))
	path := writePEM(t, dir)
	if err := swapCertificate(filepath.Join(dir, "rt.sock"), path); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rt.seen(), "|"); got != "set ssl cert "+path+" <<|commit ssl cert "+path {
		t.Errorf("commands %q", got)
	}
	// The payload ends at the first empty line, so the empty line between the PEM blocks is dropped.
	if payload := rt.commands[0]; !strings.HasSuffix(payload, "-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----") {
		t.Errorf("payload %q", payload)
	}
}

func TestSwapCertificateRefusedIsAborted(t *testing.T) {
	dir := shortDir(t)
	rt := &fakeRuntime{answer: haproxy(true)}
	rt.serve(t, filepath.Join(dir, "rt.sock"))
	path := writePEM(t, dir)
	err := swapCertificate(filepath.Join(dir, "rt.sock"), path)
	if err == nil || !strings.Contains(err.Error(), "unable to load") {
		t.Fatalf("error %v, want HAProxy's refusal", err)
	}
	if got := strings.Join(rt.seen(), "|"); got != "set ssl cert "+path+" <<|abort ssl cert "+path {
		t.Errorf("commands %q, want set then abort, no commit", got)
	}
}

// fakeBus speaks Andaru's bus protocol: it checks the hello, acknowledges the subscription and sends events.
func fakeBus(t *testing.T, socket, token string, events <-chan string) (subscribed chan string) {
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	subscribed = make(chan string, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			in := bufio.NewScanner(c)
			enc := json.NewEncoder(c)
			var hello, sub busFrame
			if !in.Scan() || json.Unmarshal(in.Bytes(), &hello) != nil || hello.Op != "hello" {
				c.Close()
				continue
			}
			if hello.User != "addon.haproxy" || hello.Token != token {
				enc.Encode(busFrame{Op: "error", ID: hello.ID, Message: "unknown client"})
				c.Close()
				continue
			}
			enc.Encode(busFrame{Op: "ok", ID: hello.ID})
			if !in.Scan() || json.Unmarshal(in.Bytes(), &sub) != nil || sub.Op != "subscribe" {
				c.Close()
				continue
			}
			enc.Encode(busFrame{Op: "ok", ID: sub.ID})
			subscribed <- sub.Filter
			for id := range events {
				if id == "" { // drop the connection
					break
				}
				payload, _ := json.Marshal(map[string]any{"id": "e1", "type": "certificate.renewed.v1", "source": "engine",
					"data": map[string]string{"certificateId": id, "name": "n"}})
				enc.Encode(busFrame{Op: "event", Topic: renewedTopic, Payload: payload})
			}
			c.Close()
		}
	}()
	return subscribed
}

func TestFollowRenewals(t *testing.T) {
	dir := shortDir(t)
	tokenFile := filepath.Join(dir, "token")
	os.WriteFile(tokenFile, []byte("secret\n"), 0o600)
	events := make(chan string)
	subscribed := fakeBus(t, filepath.Join(dir, "bus.sock"), "secret", events)
	swapped := make(chan string, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	certs := map[string][]string{"c1": {"/run/andaru/certs/a.pem", "/run/andaru/certs/b.pem"}, "c2": {"/run/andaru/certs/c.pem"}}
	go followRenewals(ctx, filepath.Join(dir, "bus.sock"), tokenFile, "addon.haproxy", certs, func(p string) error { swapped <- p; return nil })

	want := func(paths ...string) {
		t.Helper()
		got := map[string]bool{}
		for range paths {
			select {
			case p := <-swapped:
				got[p] = true
			case <-time.After(5 * time.Second):
				t.Fatalf("swapped %v, want %v", got, paths)
			}
		}
		for _, p := range paths {
			if !got[p] {
				t.Fatalf("swapped %v, want %v", got, paths)
			}
		}
		select {
		case p := <-swapped:
			t.Fatalf("also swapped %s", p)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if f := recv(t, subscribed, "the subscription"); f != "certificate/renewed" {
		t.Fatalf("subscribed to %q", f)
	}
	// Subscribing swaps every certificate, in case a renewal was missed.
	want("/run/andaru/certs/a.pem", "/run/andaru/certs/b.pem", "/run/andaru/certs/c.pem")
	send(t, events, "c1")
	want("/run/andaru/certs/a.pem", "/run/andaru/certs/b.pem")
	send(t, events, "other") // a certificate the settings do not name
	want()
	send(t, events, "") // the bus goes away; the follower reconnects and swaps all again
	recv(t, subscribed, "the second subscription")
	want("/run/andaru/certs/a.pem", "/run/andaru/certs/b.pem", "/run/andaru/certs/c.pem")
	close(events)
}

func recv[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
	panic("unreachable")
}

func send[T any](t *testing.T, ch chan<- T, v T) {
	t.Helper()
	select {
	case ch <- v:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out sending %v to the bus", v)
	}
}

func TestSubscribeHandshakeTimesOut(t *testing.T) {
	dir := shortDir(t)
	tokenFile := filepath.Join(dir, "token")
	os.WriteFile(tokenFile, []byte("secret"), 0o600)
	l, err := net.Listen("unix", filepath.Join(dir, "bus.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() { // accepts, then never answers
		c, err := l.Accept()
		if err == nil {
			defer c.Close()
			io.Copy(io.Discard, c)
		}
	}()
	defer func(d time.Duration) { handshakeTimeout = d }(handshakeTimeout)
	handshakeTimeout = 100 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		done <- subscribe(context.Background(), filepath.Join(dir, "bus.sock"), tokenFile, "addon.haproxy", func() {}, nil)
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("subscribed to a bus that never answered")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the handshake waited for ever")
	}
}

func TestFollowRenewalsRefusedToken(t *testing.T) {
	dir := shortDir(t)
	tokenFile := filepath.Join(dir, "token")
	os.WriteFile(tokenFile, []byte("wrong"), 0o600)
	fakeBus(t, filepath.Join(dir, "bus.sock"), "secret", make(chan string))
	err := subscribe(context.Background(), filepath.Join(dir, "bus.sock"), tokenFile, "addon.haproxy", func() { t.Error("subscribed") }, nil)
	if err == nil || !strings.Contains(err.Error(), "unknown client") {
		t.Errorf("error %v, want the bus's refusal", err)
	}
}

func TestCertificatePaths(t *testing.T) {
	s := base()
	s.Frontends = append(s.Frontends, Frontend{Name: "b", Type: "https", Shared: true, Primary: "site",
		Certificates: []Certificate{{Certificate: CertificateRef{ID: "c", Bundle: "/run/andaru/certs/c.pem"}}, {Certificate: CertificateRef{ID: "d", Bundle: "/run/andaru/certs/d.pem"}}}})
	got := certificatePaths(s)
	if len(got) != 2 || len(got["c"]) != 1 || got["d"][0] != "/run/andaru/certs/d.pem" {
		t.Errorf("certificatePaths = %v", got)
	}
}
