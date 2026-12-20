package targets

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"certharbor/delivery"

	"github.com/aws/aws-sdk-go-v2/service/acm"
)

func failingClientTarget() *ACMTarget {
	return &ACMTarget{newClient: func(context.Context, string) (API, error) { return nil, errors.New("no creds") }}
}

func TestACMTarget_Push_InvalidParams(t *testing.T) {
	_, err := NewACMTargetWithClient(&fakeACMAPI{}).Push(context.Background(), &delivery.CertMaterial{KeyPEM: []byte("k")}, json.RawMessage(`{not json`))
	if err == nil || !strings.Contains(err.Error(), "invalid params") {
		t.Errorf("err = %v", err)
	}
}

func TestACMTarget_Push_ClientBuildError(t *testing.T) {
	_, err := failingClientTarget().Push(context.Background(), &delivery.CertMaterial{KeyPEM: []byte("k")}, json.RawMessage(`{"region":"x"}`))
	if err == nil || !strings.Contains(err.Error(), "building client") {
		t.Errorf("err = %v", err)
	}
}

func TestACMTarget_Check_ClientBuildErrorDegradesToPushRequired(t *testing.T) {
	current, err := failingClientTarget().Check(context.Background(), "fp", json.RawMessage(`{"arn":"arn:x"}`))
	if err != nil || current {
		t.Errorf("current=%v err=%v, want false,nil", current, err)
	}
}

// nilArnAPI returns a successful import without an ARN.
type nilArnAPI struct{ fakeACMAPI }

func (*nilArnAPI) ImportCertificate(context.Context, *acm.ImportCertificateInput, ...func(*acm.Options)) (*acm.ImportCertificateOutput, error) {
	return &acm.ImportCertificateOutput{}, nil
}

func TestACMTarget_Push_NilARNErrors(t *testing.T) {
	_, err := NewACMTargetWithClient(&nilArnAPI{}).Push(context.Background(), &delivery.CertMaterial{KeyPEM: []byte("k")}, json.RawMessage(`{"region":"x"}`))
	if err == nil || !strings.Contains(err.Error(), "no ARN") {
		t.Errorf("err = %v", err)
	}
}

func TestACMTarget_Push_TaggingFailureStillSucceedsWithARN(t *testing.T) {
	fake := &fakeACMAPI{importArn: "arn:new", addTagsErr: errors.New("denied")}
	res, err := NewACMTargetWithClient(fake).Push(context.Background(), &delivery.CertMaterial{KeyPEM: []byte("k"), Fingerprint: "fp"}, json.RawMessage(`{"region":"x"}`))
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(res.UpdatedParams, &got); err != nil || got["arn"] != "arn:new" {
		t.Errorf("UpdatedParams = %s (%v)", res.UpdatedParams, err)
	}
}

func TestMergeArn(t *testing.T) {
	var got map[string]any
	if err := json.Unmarshal(mergeArn(json.RawMessage(`{"region":"r"}`), "a"), &got); err != nil || got["region"] != "r" || got["arn"] != "a" {
		t.Errorf("merge existing keys: %v %v", got, err)
	}
	if err := json.Unmarshal(mergeArn(nil, "a"), &got); err != nil || got["arn"] != "a" {
		t.Errorf("merge nil: %v %v", got, err)
	}
	// Malformed JSON is treated as empty rather than failing the push.
	if err := json.Unmarshal(mergeArn(json.RawMessage(`{bad`), "a"), &got); err != nil || got["arn"] != "a" {
		t.Errorf("merge bad json: %v %v", got, err)
	}
}

func TestFingerprintOf_Deterministic(t *testing.T) {
	a, again, other := fingerprintOf([]byte("a")), fingerprintOf([]byte("a")), fingerprintOf([]byte("b"))
	if a != again || a == other {
		t.Error("fingerprintOf not a stable content hash")
	}
}
