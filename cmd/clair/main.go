package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"time"

	"github.com/quay/clair/config"
	_ "github.com/quay/claircore/updater/defaults"
	"golang.org/x/sync/errgroup"

	"github.com/quay/clair/v4/cmd"
	"github.com/quay/clair/v4/health"
	"github.com/quay/clair/v4/httptransport"
	"github.com/quay/clair/v4/initialize"
	"github.com/quay/clair/v4/initialize/auto"
	"github.com/quay/clair/v4/introspection"
)

func main() {
	fail := false
	defer func() {
		if fail {
			os.Exit(1)
		}
	}()
	bail := func(msg string, args ...any) {
		slog.Error(msg, args...)
		fail = true
		runtime.Goexit()
	}

	var flags Flags
	err := flags.Parse(os.Args[1:])
	switch {
	case err == nil:
	case errors.Is(err, flag.ErrHelp):
		os.Exit(0)
	default:
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	cpu, err := flags.SetupCPUProfile()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer cpu()
	mem, err := flags.SetupMemProfile()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer mem()

	// Grab the warnings to print after the logger is configured.
	ws, err := config.Validate(flags.Config)
	if err != nil {
		bail("failed to validate config", "reason", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := initialize.Logging(ctx, flags.Config); err != nil {
		bail("failed to set up logging", "reason", err)
	}
	slog.InfoContext(ctx, "starting", "version", cmd.Version)
	logLints(ctx, ws)
	auto.PrintLogs(ctx)
	if cpu, mem := flags.CPUProfile != "", flags.MemProfile != ""; cpu || mem {
		slog.InfoContext(ctx, "profiling enabled", "cpu", cpu, "mem", mem)
	}

	// Signal handler, for orderly shutdown.
	sig, stop := signal.NotifyContext(ctx, append(platformShutdown, os.Interrupt)...)
	defer stop()
	slog.InfoContext(ctx, "registered signal handler")
	go func() {
		<-sig.Done()
		stop()
		slog.InfoContext(ctx, "unregistered signal handler")
	}()

	srvs, srvctx := errgroup.WithContext(sig)
	srvs.Go(serveIntrospection(srvctx, flags.Config))
	srvs.Go(serveAPI(srvctx, flags.Config))

	slog.InfoContext(ctx, "ready", "version", cmd.Version)
	if err := srvs.Wait(); err != nil {
		slog.ErrorContext(ctx, "fatal error", "reason", err)
		fail = true
	}
}

func serveAPI(ctx context.Context, cfg *config.Config) func() error {
	return func() error {
		slog.InfoContext(ctx, "launching http transport")
		srvs, err := initialize.Services(ctx, cfg)
		if err != nil {
			return fmt.Errorf("service initialization failed: %w", err)
		}
		srv := http.Server{
			BaseContext: func(_ net.Listener) context.Context {
				return context.WithoutCancel(ctx)
			},
			Protocols: func() *http.Protocols {
				var p http.Protocols
				p.SetHTTP1(true)
				p.SetUnencryptedHTTP2(true)
				return &p
			}(),
		}
		srv.Handler, err = httptransport.New(ctx, cfg, srvs.Indexer, srvs.Matcher, srvs.Notifier)
		if err != nil {
			return fmt.Errorf("http transport configuration failed: %w", err)
		}
		l, err := net.Listen("tcp", cfg.HTTPListenAddr)
		if err != nil {
			return fmt.Errorf("http transport configuration failed: %w", err)
		}
		if cfg.TLS != nil {
			cfg, err := cfg.TLS.Config()
			if err != nil {
				return fmt.Errorf("tls configuration failed: %w", err)
			}
			cfg.NextProtos = []string{"h2"}
			srv.TLSConfig = cfg
			srv.Protocols.SetHTTP2(true)
			l = tls.NewListener(l, cfg)
		}
		health.Ready()

		var eg errgroup.Group
		eg.Go(func() error {
			if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("http transport failed to launch: %w", err)
			}
			return nil
		})
		eg.Go(func() error {
			<-ctx.Done()
			ctx, done := context.WithTimeoutCause(context.Background(), 10*time.Second, context.Cause(ctx))
			defer done()
			return srv.Shutdown(ctx)
		})
		return eg.Wait()
	}
}

// logLints reports each configuration lint as its own warning.
//
// The Warning type only has unexported fields, so it has to be passed as an
// error for the handler to print its message and path.
func logLints(ctx context.Context, ws []config.Warning) {
	for i := range ws {
		slog.WarnContext(ctx, "configuration lint", "lint", &ws[i])
	}
}

func serveIntrospection(ctx context.Context, cfg *config.Config) func() error {
	return func() error {
		slog.InfoContext(ctx, "launching introspection server")
		srv, err := introspection.New(ctx, cfg, nil)
		if err != nil {
			slog.WarnContext(ctx, "introspection server configuration failed; continuing anyway",
				"reason", err)
			return nil
		}

		var eg errgroup.Group
		eg.Go(func() error {
			if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				slog.WarnContext(ctx, "introspection server failed to launch; continuing anyway",
					"reason", err)
			}
			return nil
		})
		eg.Go(func() error {
			<-ctx.Done()
			ctx, done := context.WithTimeoutCause(context.Background(), 10*time.Second, context.Cause(ctx))
			defer done()
			return srv.Shutdown(ctx)
		})
		return eg.Wait()
	}
}
