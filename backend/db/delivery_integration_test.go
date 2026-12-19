//go:build integration

package db

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"certharbor/models"
)

func TestDelivery_TargetUpsertUpdatesByNameAndDefaultsParams(t *testing.T) {
	d := openFullDB(t)
	ctx := context.Background()

	if err := InitDeliverySchema(d); err != nil {
		t.Fatalf("InitDeliverySchema second run: %v", err)
	}
	if err := UpsertTarget(ctx, d, &models.DeliveryTarget{Name: "web", Type: "file"}); err != nil {
		t.Fatalf("UpsertTarget: %v", err)
	}
	got, err := GetTargetByName(ctx, d, "web")
	if err != nil || got == nil {
		t.Fatalf("GetTargetByName: %v, %v", got, err)
	}
	if string(got.Params) != "{}" {
		t.Errorf("nil params stored as %s, want {}", got.Params)
	}

	if err := UpsertTarget(ctx, d, &models.DeliveryTarget{
		Name: "web", Type: "aws-acm", Params: json.RawMessage(`{"region":"eu-west-1"}`), CredentialsRef: "ref1",
	}); err != nil {
		t.Fatalf("UpsertTarget update: %v", err)
	}
	list, err := ListTargets(ctx, d)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListTargets = %d, %v, want 1 (upsert must not duplicate)", len(list), err)
	}
	if list[0].Type != "aws-acm" || list[0].CredentialsRef != "ref1" {
		t.Errorf("target after update = %+v", list[0])
	}

	byID, err := GetTargetByID(ctx, d, list[0].ID)
	if err != nil || byID == nil || byID.Name != "web" {
		t.Errorf("GetTargetByID = %v, %v", byID, err)
	}
	if none, err := GetTargetByName(ctx, d, "missing"); err != nil || none != nil {
		t.Errorf("GetTargetByName missing = %v, %v", none, err)
	}
	if none, err := GetTargetByID(ctx, d, "00000000-0000-0000-0000-000000000000"); err != nil || none != nil {
		t.Errorf("GetTargetByID missing = %v, %v", none, err)
	}
}

func TestDelivery_BindingsRunsAndCascade(t *testing.T) {
	d := openFullDB(t)
	ctx := context.Background()

	_ = UpsertTarget(ctx, d, &models.DeliveryTarget{Name: "t1", Type: "file"})
	tgt, _ := GetTargetByName(ctx, d, "t1")

	if err := UpsertBinding(ctx, d, &models.DeliveryBinding{CertificateName: "c1", TargetID: tgt.ID, Enabled: true}); err != nil {
		t.Fatalf("UpsertBinding: %v", err)
	}
	// Same pair again flips enabled off and sets params instead of inserting.
	if err := UpsertBinding(ctx, d, &models.DeliveryBinding{
		CertificateName: "c1", TargetID: tgt.ID, Enabled: false, TargetParams: json.RawMessage(`{"a":1}`),
	}); err != nil {
		t.Fatalf("UpsertBinding update: %v", err)
	}
	if err := UpsertBinding(ctx, d, &models.DeliveryBinding{CertificateName: "c2", TargetID: tgt.ID, Enabled: true}); err != nil {
		t.Fatalf("UpsertBinding c2: %v", err)
	}

	all, err := ListAllBindings(ctx, d)
	if err != nil || len(all) != 2 {
		t.Fatalf("ListAllBindings = %d, %v, want 2", len(all), err)
	}
	enabled, err := ListEnabledBindings(ctx, d)
	if err != nil || len(enabled) != 1 || enabled[0].CertificateName != "c2" {
		t.Fatalf("ListEnabledBindings = %v, %v, want only c2", enabled, err)
	}
	c1 := all[0]
	if c1.CertificateName != "c1" || string(c1.TargetParams) != `{"a": 1}` {
		t.Errorf("c1 binding = %s %s", c1.CertificateName, c1.TargetParams)
	}

	if err := UpdateBindingTargetParams(ctx, d, c1.ID, json.RawMessage(`{"arn":"x"}`)); err != nil {
		t.Fatalf("UpdateBindingTargetParams: %v", err)
	}
	if err := UpdateBindingFailures(ctx, d, c1.ID, 4); err != nil {
		t.Fatalf("UpdateBindingFailures: %v", err)
	}
	all, _ = ListAllBindings(ctx, d)
	if all[0].ConsecutiveFails != 4 || string(all[0].TargetParams) != `{"arn": "x"}` {
		t.Errorf("binding after updates = %d %s", all[0].ConsecutiveFails, all[0].TargetParams)
	}

	if run, err := LatestRun(ctx, d, c1.ID); err != nil || run != nil {
		t.Errorf("LatestRun before any run = %v, %v, want nil", run, err)
	}
	t0 := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	if err := RecordRun(ctx, d, &models.DeliveryRun{BindingID: c1.ID, Fingerprint: "fp1", StartedAt: t0, Result: "failed", ConsecutiveFailures: 1}); err != nil {
		t.Fatalf("RecordRun unfinished: %v", err)
	}
	t1 := t0.Add(30 * time.Minute)
	if err := RecordRun(ctx, d, &models.DeliveryRun{
		BindingID: c1.ID, Fingerprint: "fp2", StartedAt: t1, FinishedAt: t1.Add(time.Second), Result: "success",
	}); err != nil {
		t.Fatalf("RecordRun finished: %v", err)
	}
	latest, err := LatestRun(ctx, d, c1.ID)
	if err != nil || latest == nil {
		t.Fatalf("LatestRun: %v, %v", latest, err)
	}
	if latest.Fingerprint != "fp2" || !latest.RunSucceeded() || latest.FinishedAt.IsZero() {
		t.Errorf("latest run = %+v, want finished success fp2", latest)
	}

	// Deleting the target cascades through bindings to runs.
	if _, err := d.ExecContext(ctx, `DELETE FROM delivery_targets WHERE id=$1`, tgt.ID); err != nil {
		t.Fatal(err)
	}
	if left, _ := ListAllBindings(ctx, d); len(left) != 0 {
		t.Errorf("%d bindings survived target delete", len(left))
	}
	var runs int
	_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_runs`).Scan(&runs)
	if runs != 0 {
		t.Errorf("%d runs survived target delete", runs)
	}
}

func TestLatestRun_UnfinishedRunHasZeroFinishedAt(t *testing.T) {
	d := openFullDB(t)
	ctx := context.Background()
	_ = UpsertTarget(ctx, d, &models.DeliveryTarget{Name: "t", Type: "file"})
	tgt, _ := GetTargetByName(ctx, d, "t")
	_ = UpsertBinding(ctx, d, &models.DeliveryBinding{CertificateName: "c", TargetID: tgt.ID, Enabled: true})
	b, _ := ListAllBindings(ctx, d)
	if err := RecordRun(ctx, d, &models.DeliveryRun{BindingID: b[0].ID, StartedAt: time.Now(), Result: "running"}); err != nil {
		t.Fatal(err)
	}
	r, err := LatestRun(ctx, d, b[0].ID)
	if err != nil || r == nil || !r.FinishedAt.IsZero() {
		t.Errorf("LatestRun = %+v, %v, want zero FinishedAt", r, err)
	}
}
