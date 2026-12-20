package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"certharbor/models"
)

// errBindings wraps fakeBindings with injectable errors.
type errBindings struct {
	fakeBindings
	listErr, failuresErr, paramsErr error
}

func (e *errBindings) ListEnabled(ctx context.Context) ([]*models.DeliveryBinding, error) {
	if e.listErr != nil {
		return nil, e.listErr
	}
	return e.fakeBindings.ListEnabled(ctx)
}

func (e *errBindings) UpdateFailures(ctx context.Context, id string, n int) error {
	if e.failuresErr != nil {
		return e.failuresErr
	}
	return e.fakeBindings.UpdateFailures(ctx, id, n)
}

func (e *errBindings) UpdateTargetParams(ctx context.Context, id string, p json.RawMessage) error {
	if e.paramsErr != nil {
		return e.paramsErr
	}
	return e.fakeBindings.UpdateTargetParams(ctx, id, p)
}

type errCerts struct{}

func (errCerts) GetByName(context.Context, string) (*models.Certificate, error) {
	return nil, errors.New("certs down")
}

type errTargets struct{}

func (errTargets) GetByID(context.Context, string) (*models.DeliveryTarget, error) {
	return nil, errors.New("targets down")
}

type errRuns struct {
	fakeRuns
	latestErr, recordErr error
}

func (e *errRuns) Latest(ctx context.Context, id string) (*models.DeliveryRun, error) {
	if e.latestErr != nil {
		return nil, e.latestErr
	}
	return e.fakeRuns.Latest(ctx, id)
}

func (e *errRuns) Record(ctx context.Context, r *models.DeliveryRun) error {
	if e.recordErr != nil {
		return e.recordErr
	}
	return e.fakeRuns.Record(ctx, r)
}

type paramsTarget struct {
	fakeTarget
	updated json.RawMessage
}

func (p *paramsTarget) Push(ctx context.Context, m *CertMaterial, j json.RawMessage) (PushResult, error) {
	r, err := p.fakeTarget.Push(ctx, m, j)
	r.UpdatedParams = p.updated
	return r, err
}

type panicTarget struct{ fakeTarget }

func (*panicTarget) Push(context.Context, *CertMaterial, json.RawMessage) (PushResult, error) {
	panic("kaboom")
}

type failureRig struct {
	rec      *Reconciler
	bindings *errBindings
	runs     *errRuns
	target   Target
}

func newRig(target Target) *failureRig {
	reg := NewRegistry()
	reg.Register(target)
	exp := time.Now().Add(72 * time.Hour)
	bindings := &errBindings{fakeBindings: fakeBindings{bindings: []*models.DeliveryBinding{{ID: "b1", CertificateName: "c", TargetID: "t1", ConsecutiveFails: 2}}}}
	runs := &errRuns{}
	return &failureRig{
		bindings: bindings, runs: runs, target: target,
		rec: &Reconciler{
			Certs:              &fakeCerts{byName: map[string]*models.Certificate{"c": {Name: "c", ExpiresAt: &exp}}},
			Bindings:           bindings,
			Targets:            &fakeTargets{byID: map[string]*models.DeliveryTarget{"t1": {ID: "t1", Name: "tn", Type: target.Name()}}},
			Runs:               runs,
			Material:           fakeMaterial{fingerprint: "fp"},
			Registry:           reg,
			Audit:              NewAuditor(nil),
			AlertAfterFailures: 3,
		},
	}
}

func TestTick_ListEnabledErrorIsReturned(t *testing.T) {
	r := newRig(&fakeTarget{name: "x"})
	r.bindings.listErr = errors.New("db down")
	if err := r.rec.Tick(context.Background()); err == nil {
		t.Fatal("expected Tick to surface the list error")
	}
}

func TestReconcileOne_LookupAndLoadErrors(t *testing.T) {
	ctx := context.Background()
	b := &models.DeliveryBinding{ID: "b1", CertificateName: "c", TargetID: "t1"}

	r := newRig(&fakeTarget{name: "x"})
	r.rec.Certs = errCerts{}
	if err := r.rec.reconcileOne(ctx, b); err == nil {
		t.Error("cert lookup error not returned")
	}

	r = newRig(&fakeTarget{name: "x"})
	r.rec.Targets = errTargets{}
	if err := r.rec.reconcileOne(ctx, b); err == nil {
		t.Error("target lookup error not returned")
	}

	r = newRig(&fakeTarget{name: "x"})
	r.rec.Targets = &fakeTargets{byID: map[string]*models.DeliveryTarget{}}
	ft := r.target.(*fakeTarget)
	if err := r.rec.reconcileOne(ctx, b); err != nil || ft.calls != 0 {
		t.Errorf("unknown target should skip quietly: err=%v calls=%d", err, ft.calls)
	}

	r = newRig(&fakeTarget{name: "x"})
	r.rec.Material = fakeMaterial{err: errors.New("no file")}
	if err := r.rec.reconcileOne(ctx, b); err == nil {
		t.Error("material error not returned")
	}

	r = newRig(&fakeTarget{name: "x"})
	r.runs.latestErr = errors.New("runs down")
	if err := r.rec.reconcileOne(ctx, b); err == nil {
		t.Error("latest-run error not returned")
	}

	r = newRig(&fakeTarget{name: "x"})
	r.rec.Targets = &fakeTargets{byID: map[string]*models.DeliveryTarget{"t1": {ID: "t1", Type: "unregistered"}}}
	if err := r.rec.reconcileOne(ctx, b); err == nil {
		t.Error("unregistered type should error")
	}
}

func TestReconcileOne_PersistsUpdatedParamsAndToleratesStoreErrors(t *testing.T) {
	pt := &paramsTarget{fakeTarget: fakeTarget{name: "x"}, updated: json.RawMessage(`{"arn":"a"}`)}
	r := newRig(pt)
	if err := r.rec.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if string(r.bindings.targetParams["b1"]) != `{"arn":"a"}` {
		t.Errorf("updated params not persisted: %s", r.bindings.targetParams["b1"])
	}
	if r.bindings.failures["b1"] != 0 {
		t.Errorf("failures = %d, want reset to 0", r.bindings.failures["b1"])
	}

	// All three persistence calls failing is logged, never fatal.
	r = newRig(&paramsTarget{fakeTarget: fakeTarget{name: "x"}, updated: json.RawMessage(`{"arn":"a"}`)})
	r.bindings.paramsErr = errors.New("p")
	r.bindings.failuresErr = errors.New("f")
	r.runs.recordErr = errors.New("r")
	if err := r.rec.reconcileOne(context.Background(), r.bindings.bindings[0]); err != nil {
		t.Errorf("persistence errors must not fail the binding: %v", err)
	}
}

func TestReconcileOne_FailureThenRepushNextTick(t *testing.T) {
	ft := &fakeTarget{name: "x", pushErr: errors.New("aws down")}
	r := newRig(ft)
	ctx := context.Background()
	if err := r.rec.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if r.bindings.failures["b1"] != 3 {
		t.Errorf("failures = %d, want 3 (2 carried + 1)", r.bindings.failures["b1"])
	}
	// The failed run must not suppress the next push, even with the same fingerprint.
	ft.pushErr = nil
	if err := r.rec.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if ft.calls != 2 || r.bindings.failures["b1"] != 0 {
		t.Errorf("calls=%d failures=%d, want re-push and reset", ft.calls, r.bindings.failures["b1"])
	}
}

func TestReconcileOneSafe_RecoversFromPanic(_ *testing.T) {
	r := newRig(&panicTarget{fakeTarget{name: "x"}})
	r.rec.reconcileOneSafe(context.Background(), r.bindings.bindings[0]) // must not panic
}

func TestReconcileOneSafe_LogsReturnedError(_ *testing.T) {
	r := newRig(&fakeTarget{name: "x"})
	r.rec.Certs = errCerts{}
	r.rec.reconcileOneSafe(context.Background(), r.bindings.bindings[0])
}

func TestDaysRemainingMetric_EmitsLabelledValue(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	daysRemainingMetric("b9", "cert-9", 12.5)
	out := buf.String()
	for _, want := range []string{"delivery_days_remaining", "binding_id=b9", "certificate_name=cert-9", "value=12.5"} {
		if !strings.Contains(out, want) {
			t.Errorf("log %q missing %q", out, want)
		}
	}
}
