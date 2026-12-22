package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"time"

	"certharbor/delivery"
)

// ticker is the part of delivery.Reconciler the run loop needs.
type ticker interface {
	Tick(ctx context.Context) error
}

// cli carries every external dependency of the command so tests can drive
// dispatch, config parsing and the run loop without a database, a real
// clock or process signals. main.go supplies the real bindings.
type cli struct {
	getenv        func(string) string
	readFile      func(string) ([]byte, error)
	writeFile     func(string, []byte, os.FileMode) error
	stdout        io.Writer
	stderr        io.Writer
	connect       func(dsn string) (*sql.DB, error)
	registryStore func(*sql.DB) delivery.RegistryStore
	auditor       func(*sql.DB) delivery.AuditRecorder
	newReconciler func(conn *sql.DB, alertAfter int) ticker
	newTicker     func(time.Duration) (<-chan time.Time, func())
	signalContext func() (context.Context, context.CancelFunc)
}

func (c *cli) run(args []string) error {
	if len(args) < 2 {
		return c.runReconciler()
	}

	switch args[1] {
	case "export":
		return c.cmdExport(args[2:])
	case "import":
		return c.cmdImport(args[2:])
	case "run":
		return c.runReconciler()
	default:
		_, _ = fmt.Fprintf(c.stderr, "usage: %s [run|export|import <file>]\n", args[0])
		return fmt.Errorf("unknown command %q", args[1])
	}
}

// databaseURL reads the same POSTGRES_*/DATABASE_URL shape
// backend/entrypoint.sh constructs for certharbor-control, so this binary's
// compose service follows the exact secrets convention already in place
// rather than inventing a second one.
func (c *cli) databaseURL() (string, error) {
	if v := c.getenv("DATABASE_URL"); v != "" {
		return v, nil
	}
	pass := c.getenv("POSTGRES_PASSWORD")
	if pass == "" {
		if f := c.getenv("POSTGRES_PASSWORD_FILE"); f != "" {
			if b, err := c.readFile(f); err == nil {
				pass = string(b)
			}
		}
	}
	host := c.envOr("POSTGRES_HOST", "postgres")
	port := c.envOr("POSTGRES_PORT", "5432")
	user := c.envOr("POSTGRES_USER", "certharbor")
	dbname := c.envOr("POSTGRES_DB", "certharbor")
	if pass == "" {
		return "", fmt.Errorf("neither DATABASE_URL nor POSTGRES_PASSWORD/POSTGRES_PASSWORD_FILE is set")
	}
	// url.UserPassword percent-encodes pass, since generated passwords can
	// contain characters (+, /, @) that are unsafe unescaped in a DSN.
	userinfo := url.UserPassword(user, pass)
	return fmt.Sprintf("postgres://%s@%s:%s/%s?sslmode=disable", userinfo.String(), host, port, dbname), nil
}

func (c *cli) envOr(key, fallback string) string {
	if v := c.getenv(key); v != "" {
		return v
	}
	return fallback
}

func (c *cli) connectDB() (*sql.DB, error) {
	dbURL, err := c.databaseURL()
	if err != nil {
		return nil, fmt.Errorf("resolving database URL: %w", err)
	}
	return c.connect(dbURL)
}

func (c *cli) runReconciler() error {
	conn, err := c.connectDB()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	interval := c.tickInterval()
	alertAfter := c.alertAfterFailures()
	slog.Info("certharbor-delivery starting", "tick_interval", interval, "alert_after_failures", alertAfter)

	rec := c.newReconciler(conn, alertAfter)

	ctx, stop := c.signalContext()
	defer stop()

	// Run once immediately, then on the configured tick.
	tick(ctx, rec)
	ticks, stopTicker := c.newTicker(interval)
	defer stopTicker()
	for {
		select {
		case <-ctx.Done():
			slog.Info("certharbor-delivery: shutdown signal received")
			return nil
		case <-ticks:
			tick(ctx, rec)
		}
	}
}

func tick(ctx context.Context, rec ticker) {
	if err := rec.Tick(ctx); err != nil {
		slog.Error("certharbor-delivery: tick failed", "err", err)
	}
}

func (c *cli) tickInterval() time.Duration {
	if v := c.getenv("DELIVERY_TICK_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
		slog.Warn("DELIVERY_TICK_INTERVAL is not a valid duration, using default", "value", v)
	}
	return 5 * time.Minute // Section 6 default
}

func (c *cli) alertAfterFailures() int {
	if v := c.getenv("DELIVERY_ALERT_AFTER_FAILURES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return 3 // Section 10 default, matches cert-distributor's reference default
}

func (c *cli) cmdExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(c.stderr)
	out := fs.String("out", "-", "output file path, or - for stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	conn, err := c.connectDB()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	doc, err := delivery.Export(context.Background(), c.registryStore(conn))
	if err != nil {
		return fmt.Errorf("export failed: %w", err)
	}
	data, err := delivery.MarshalYAML(doc)
	if err != nil {
		return fmt.Errorf("export: marshaling YAML: %w", err)
	}
	if *out == "-" {
		_, _ = c.stdout.Write(data)
		return nil
	}
	if err := c.writeFile(*out, data, 0o600); err != nil {
		return fmt.Errorf("export: writing %s: %w", *out, err)
	}
	_, _ = fmt.Fprintf(c.stdout, "exported registry to %s\n", *out)
	return nil
}

func (c *cli) cmdImport(args []string) error {
	if len(args) < 1 {
		_, _ = fmt.Fprintln(c.stderr, "usage: certharbor-delivery import <file>")
		return fmt.Errorf("import: missing <file> argument")
	}
	path := args[0]

	// Logged via structured fields (not interpolated into a format
	// string) so the operator-supplied path never flows into a log sink
	// as taintable format input (gosec G706).
	data, err := c.readFile(path)
	if err != nil {
		slog.Error("certharbor-delivery: import: reading file failed", "path", path, "err", err)
		return fmt.Errorf("import: reading file failed")
	}
	doc, err := delivery.UnmarshalYAML(data)
	if err != nil {
		slog.Error("certharbor-delivery: import: parsing file failed", "path", path, "err", err)
		return fmt.Errorf("import: parsing file failed")
	}

	conn, err := c.connectDB()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	diff, err := delivery.Import(context.Background(), c.registryStore(conn), doc, c.auditor(conn))
	if err != nil {
		return fmt.Errorf("import failed: %w", err)
	}
	_, _ = fmt.Fprintf(c.stdout, "import applied: %s\n", diff.String())
	return nil
}
