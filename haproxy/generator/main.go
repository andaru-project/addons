// andaru-haproxy turns the HAProxy add-on's settings into HAProxy's configuration and runs HAProxy as the
// container's main process.
//
//	andaru-haproxy check   write the configuration and check it with haproxy -c
//	andaru-haproxy run     check, then run HAProxy, swap renewed certificates and serve the health check
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const usage = "usage: andaru-haproxy check|run [-settings dir] [-health address]"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	settingsDir := fs.String("settings", "/run/andaru/settings", "settings directory")
	health := fs.String("health", "127.0.0.1:8405", "health check address")
	_ = fs.Parse(os.Args[2:])

	var err error
	switch os.Args[1] {
	case "check":
		_, err = prepare(*settingsDir)
	case "run":
		err = run(*settingsDir, *health)
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		os.Exit(exit.ExitCode())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "andaru-haproxy:", err)
		os.Exit(1)
	}
}

// prepare writes the configuration and its files, and checks them with haproxy -c.
func prepare(settingsDir string) (Settings, error) {
	s, err := LoadSettings(settingsDir)
	if err != nil {
		return s, err
	}
	files, err := Generate(s)
	if err != nil {
		return s, err
	}
	for _, dir := range []string{listDir, crtListDir} {
		if err := os.RemoveAll(dir); err != nil {
			return s, err
		}
	}
	for path, content := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return s, err
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return s, err
		}
	}
	if out, err := exec.Command("haproxy", "-c", "-f", ConfigPath).CombinedOutput(); err != nil {
		return s, fmt.Errorf("HAProxy refused the configuration:\n%s", strings.TrimSpace(string(out)))
	}
	return s, nil
}

func run(settingsDir, healthAddr string) error {
	s, err := prepare(settingsDir)
	if err != nil {
		return err
	}
	cmd := exec.Command("haproxy", "-W", "-db", "-f", ConfigPath)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	signals := make(chan os.Signal, 1)
	// SIGUSR1 is the upstream image's stop signal: a graceful stop.
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGUSR1)
	go func() {
		for sig := range signals {
			_ = cmd.Process.Signal(sig)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go serveHealth(ctx, healthAddr, RuntimeSocket)
	socket, tokenFile := os.Getenv("ANDARU_BUS_SOCKET"), os.Getenv("ANDARU_BUS_TOKEN_FILE")
	if socket != "" && tokenFile != "" {
		swap := func(path string) error { return swapCertificate(RuntimeSocket, path) }
		go func() {
			// Swaps need the runtime API, which HAProxy opens once it has loaded the configuration.
			for ctx.Err() == nil {
				if out, err := runtimeCommand(RuntimeSocket, "show info"); err == nil && strings.Contains(out, "Name: HAProxy") {
					followRenewals(ctx, socket, tokenFile, "addon.haproxy", certificatePaths(s), swap)
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
		}()
	} else {
		slog.Info("no certificate/renewed grant: a renewed certificate takes effect at the next restart")
	}
	return cmd.Wait()
}

// serveHealth answers 200 while HAProxy's runtime API answers, 503 otherwise.
func serveHealth(ctx context.Context, addr, socket string) {
	srv := &http.Server{Addr: addr, ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		out, err := runtimeCommand(socket, "show info")
		if err != nil || !strings.Contains(out, "Name: HAProxy") {
			http.Error(w, "HAProxy is not answering", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})}
	context.AfterFunc(ctx, func() { srv.Close() })
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("health check not served", "address", addr, "error", err)
	}
}
