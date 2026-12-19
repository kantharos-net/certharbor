// Command certharbor-delivery is the worker process described in
// plans/distribution.md: it reconciles certharbor's certificate inventory
// against externally configured delivery targets (AWS ACM in the MVP). It
// has NO HTTP listener — no net/http server, nothing bound to a port
// (Section 2) — so it never appears in `docker ps` port lists and is
// debugged with `docker compose exec`, the same posture
// scripts/check-backend-port.sh already enforces for certharbor-control.
//
// main.go holds only process wiring (real os, database and signal
// bindings) and is excluded from unit coverage; all logic lives in cli.go.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	appdb "certharbor/db"
	"certharbor/delivery"
	"certharbor/delivery/targets"
)

// main is the single os.Exit call site: every other function returns an
// error instead of calling log.Fatal/os.Exit directly, so deferred
// cleanup (e.g. conn.Close()) along every path always runs before the
// process exits (gocritic's exitAfterDefer).
func main() {
	if err := newCLI().run(os.Args); err != nil {
		slog.Error("certharbor-delivery: fatal", "err", err)
		os.Exit(1)
	}
}

func newCLI() *cli {
	return &cli{
		getenv:    os.Getenv,
		readFile:  os.ReadFile, //nolint:gosec // operator-supplied path, this is a CLI tool
		writeFile: os.WriteFile,
		stdout:    os.Stdout,
		stderr:    os.Stderr,
		connect: func(dsn string) (*sql.DB, error) {
			conn, err := appdb.Connect(dsn)
			if err != nil {
				return nil, fmt.Errorf("cannot connect to database: %w", err)
			}
			if err := appdb.InitDeliverySchema(conn); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("cannot init delivery schema: %w", err)
			}
			return conn, nil
		},
		registryStore: delivery.NewRegistryStore,
		auditor:       func(conn *sql.DB) delivery.AuditRecorder { return delivery.NewAuditor(conn) },
		newReconciler: func(conn *sql.DB, alertAfter int) ticker {
			reg := delivery.NewRegistry()
			reg.Register(targets.NewACMTarget())
			return &delivery.Reconciler{
				Certs:              delivery.NewCertInventory(conn),
				Bindings:           delivery.NewBindingStore(conn),
				Targets:            delivery.NewTargetStore(conn),
				Runs:               delivery.NewRunStore(conn),
				Material:           delivery.FileMaterialLoader{},
				Registry:           reg,
				Audit:              delivery.NewAuditor(conn),
				AlertAfterFailures: alertAfter,
			}
		},
		newTicker: func(d time.Duration) (<-chan time.Time, func()) {
			t := time.NewTicker(d)
			return t.C, t.Stop
		},
		signalContext: func() (context.Context, context.CancelFunc) {
			return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		},
	}
}
