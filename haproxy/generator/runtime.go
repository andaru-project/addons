package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

// runtimeCommand sends one command to HAProxy's runtime API and returns its answer. The socket is in
// non-interactive mode: HAProxy closes the connection after answering.
func runtimeCommand(socket, cmd string) (string, error) {
	c, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, cmd+"\n"); err != nil {
		return "", err
	}
	out, err := io.ReadAll(c)
	return string(out), err
}

// swapCertificate hands HAProxy the new contents of a certificate file it serves: set, then commit, or abort when
// either fails, which leaves the old certificate in place. New handshakes get the new certificate; open
// connections are untouched.
func swapCertificate(socket, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	// An empty line ends the command's payload; PEM needs none.
	var pem strings.Builder
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(l) != "" {
			pem.WriteString(strings.TrimRight(l, "\r") + "\n")
		}
	}
	abort := func(cause error) error {
		out, err := runtimeCommand(socket, "abort ssl cert "+path)
		if ok := strings.Contains(out, "aborted") || strings.Contains(out, "No ongoing transaction"); err != nil || !ok {
			return fmt.Errorf("%w; abort: %s %v", cause, strings.TrimSpace(out), err)
		}
		return cause
	}
	out, err := runtimeCommand(socket, "set ssl cert "+path+" <<\n"+pem.String())
	if err != nil {
		return abort(err)
	}
	if !strings.Contains(out, "Transaction created") && !strings.Contains(out, "Transaction updated") {
		return abort(fmt.Errorf("set ssl cert %s: %s", path, strings.TrimSpace(out)))
	}
	out, err = runtimeCommand(socket, "commit ssl cert "+path)
	if err != nil {
		return abort(err)
	}
	if !strings.Contains(out, "Success!") {
		return abort(fmt.Errorf("commit ssl cert %s: %s", path, strings.TrimSpace(out)))
	}
	return nil
}

// certificatePaths are the certificate files the settings name, by certificate ID.
func certificatePaths(s Settings) map[string][]string {
	out := map[string][]string{}
	for _, f := range s.Frontends {
		if !terminatesTLS(f.Type) {
			continue
		}
		for _, c := range f.Certificates {
			id, path := c.Certificate.ID, c.Certificate.Bundle
			if !slices.Contains(out[id], path) {
				out[id] = append(out[id], path)
			}
		}
	}
	return out
}

// busFrame is a frame of Andaru's event bus protocol: JSON, one object per line each way.
type busFrame struct {
	Op      string          `json:"op"`
	ID      int64           `json:"id,omitempty"`
	User    string          `json:"user,omitempty"`
	Token   string          `json:"token,omitempty"`
	Filter  string          `json:"filter,omitempty"`
	Topic   string          `json:"topic,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
	Message string          `json:"message,omitempty"`
}

const renewedTopic = "certificate/renewed"

// followRenewals subscribes to certificate/renewed and swaps each certificate the settings name when it is renewed.
// Each time the subscription is made, it swaps them all, so a renewal missed while it was not connected still takes
// effect. It reconnects until ctx ends.
func followRenewals(ctx context.Context, socket, tokenFile, user string, certs map[string][]string, swap func(path string) error) {
	swapAll := func(id string) {
		for _, p := range certs[id] {
			if err := swap(p); err != nil {
				slog.Error("certificate not swapped; the old one stays", "certificate", id, "file", p, "error", err)
			} else {
				slog.Info("certificate swapped", "certificate", id, "file", p)
			}
		}
	}
	delay := time.Second
	for ctx.Err() == nil {
		err := subscribe(ctx, socket, tokenFile, user, func() {
			delay = time.Second
			for id := range certs {
				swapAll(id)
			}
		}, func(id string) {
			if certs[id] != nil {
				swapAll(id)
			}
		})
		if ctx.Err() != nil {
			return
		}
		slog.Warn("event bus connection lost; retrying", "error", err, "in", delay)
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
		delay = min(delay*2, time.Minute)
	}
}

// handshakeTimeout bounds the hello and the subscription, so a bus that stops answering is dialled again.
var handshakeTimeout = 10 * time.Second

func subscribe(ctx context.Context, socket, tokenFile, user string, subscribed func(), renewed func(id string)) error {
	token, err := os.ReadFile(tokenFile)
	if err != nil {
		return err
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	enc := json.NewEncoder(c)
	in := bufio.NewScanner(c)
	in.Buffer(make([]byte, 4096), 1<<20)
	request := func(f busFrame) error {
		if err := enc.Encode(f); err != nil {
			return err
		}
		for in.Scan() {
			var r busFrame
			if err := json.Unmarshal(in.Bytes(), &r); err != nil {
				return err
			}
			switch {
			case r.ID != f.ID:
				continue
			case r.Op == "ok":
				return nil
			default:
				return fmt.Errorf("bus refused %s: %s", f.Op, r.Message)
			}
		}
		return errors.Join(in.Err(), io.ErrUnexpectedEOF)
	}
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := request(busFrame{Op: "hello", ID: 1, User: user, Token: strings.TrimSpace(string(token))}); err != nil {
		return err
	}
	if err := request(busFrame{Op: "subscribe", ID: 2, Filter: renewedTopic}); err != nil {
		return err
	}
	_ = c.SetDeadline(time.Time{}) // an idle subscription is fine
	subscribed()
	for in.Scan() {
		var f busFrame
		if json.Unmarshal(in.Bytes(), &f) != nil || f.Op != "event" || f.Topic != renewedTopic {
			continue
		}
		var ev struct {
			Data struct {
				CertificateID string `json:"certificateId"`
			} `json:"data"`
		}
		if json.Unmarshal(f.Payload, &ev) == nil && ev.Data.CertificateID != "" {
			renewed(ev.Data.CertificateID)
		}
	}
	return errors.Join(in.Err(), io.ErrUnexpectedEOF)
}
