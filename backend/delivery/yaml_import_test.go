package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"certharbor/models"
)

// memRegistry is an in-memory RegistryStore keyed like the real tables:
// targets upsert by name, bindings by (certificate, target id).
type memRegistry struct {
	targets  []*models.DeliveryTarget
	bindings []*models.DeliveryBinding
	nextID   int

	listTargetsErr, listBindingsErr, upsertTargetErr, upsertBindingErr error
	// listTargetsFailAfter makes ListTargets fail from the Nth call on (1-based); 0 disables.
	listTargetsFailAfter int
	listTargetsCalls     int
}

func (m *memRegistry) ListTargets(context.Context) ([]*models.DeliveryTarget, error) {
	m.listTargetsCalls++
	if m.listTargetsErr != nil {
		return nil, m.listTargetsErr
	}
	if m.listTargetsFailAfter > 0 && m.listTargetsCalls >= m.listTargetsFailAfter {
		return nil, errors.New("relist boom")
	}
	return m.targets, nil
}

func (m *memRegistry) ListAllBindings(context.Context) ([]*models.DeliveryBinding, error) {
	if m.listBindingsErr != nil {
		return nil, m.listBindingsErr
	}
	return m.bindings, nil
}

func (m *memRegistry) UpsertTarget(_ context.Context, t *models.DeliveryTarget) error {
	if m.upsertTargetErr != nil {
		return m.upsertTargetErr
	}
	for _, e := range m.targets {
		if e.Name == t.Name {
			e.Type, e.Params, e.CredentialsRef = t.Type, t.Params, t.CredentialsRef
			return nil
		}
	}
	m.nextID++
	c := *t
	c.ID = fmt.Sprintf("t%d", m.nextID)
	m.targets = append(m.targets, &c)
	return nil
}

func (m *memRegistry) UpsertBinding(_ context.Context, b *models.DeliveryBinding) error {
	if m.upsertBindingErr != nil {
		return m.upsertBindingErr
	}
	for _, e := range m.bindings {
		if e.CertificateName == b.CertificateName && e.TargetID == b.TargetID {
			e.TargetParams, e.Enabled = b.TargetParams, b.Enabled
			return nil
		}
	}
	c := *b
	m.bindings = append(m.bindings, &c)
	return nil
}

type recAudit struct {
	ok      []bool
	reasons []string
}

func (r *recAudit) Record(ok bool, reason string) {
	r.ok = append(r.ok, ok)
	r.reasons = append(r.reasons, reason)
}

func TestExport_StripsCredentialsAndSkipsDanglingBindings(t *testing.T) {
	store := &memRegistry{
		targets: []*models.DeliveryTarget{{ID: "t1", Name: "acm", Type: "aws-acm", Params: json.RawMessage(`{"region":"eu-west-1"}`), CredentialsRef: "secret-ref"}},
		bindings: []*models.DeliveryBinding{
			{CertificateName: "web", TargetID: "t1", Enabled: true},
			{CertificateName: "orphan", TargetID: "gone", Enabled: true},
		},
	}
	doc, err := Export(context.Background(), store)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if len(doc.Targets) != 1 || doc.Targets[0].Name != "acm" {
		t.Fatalf("targets = %+v", doc.Targets)
	}
	if len(doc.Bindings) != 1 || doc.Bindings[0].Certificate != "web" || doc.Bindings[0].Target != "acm" {
		t.Fatalf("bindings = %+v, want only the non-dangling one", doc.Bindings)
	}
	data, err := MarshalYAML(doc)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "secret-ref") {
		t.Error("credentials_ref leaked into the exported YAML")
	}
}

func TestExport_StoreErrors(t *testing.T) {
	if _, err := Export(context.Background(), &memRegistry{listTargetsErr: errors.New("boom")}); err == nil || !strings.Contains(err.Error(), "listing targets") {
		t.Errorf("targets error = %v", err)
	}
	if _, err := Export(context.Background(), &memRegistry{listBindingsErr: errors.New("boom")}); err == nil || !strings.Contains(err.Error(), "listing bindings") {
		t.Errorf("bindings error = %v", err)
	}
}

func TestImport_CreatesThenUpdatesAndPreservesCredentialsRef(t *testing.T) {
	store := &memRegistry{targets: []*models.DeliveryTarget{{ID: "t0", Name: "existing", Type: "aws-acm", CredentialsRef: "keep-me"}}, nextID: 0}
	audit := &recAudit{}
	doc := &RegistryDocument{
		Targets: []TargetEntry{
			{Name: "existing", Type: "aws-acm", Params: json.RawMessage(`{"region":"us-east-1"}`)},
			{Name: "fresh", Type: "aws-acm"},
		},
		Bindings: []BindingEntry{{Certificate: "web", Target: "fresh", Enabled: true}},
	}
	diff, err := Import(context.Background(), store, doc, audit)
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if len(diff.TargetsCreated) != 1 || diff.TargetsCreated[0] != "fresh" || len(diff.TargetsUpdated) != 1 || diff.TargetsUpdated[0] != "existing" {
		t.Errorf("target diff = %+v", diff)
	}
	if len(diff.BindingsCreated) != 1 || len(diff.BindingsUpdated) != 0 {
		t.Errorf("binding diff = %+v", diff)
	}
	if store.targets[0].CredentialsRef != "keep-me" {
		t.Errorf("credentials_ref = %q, want preserved", store.targets[0].CredentialsRef)
	}
	if string(store.targets[0].Params) != `{"region":"us-east-1"}` {
		t.Errorf("params not updated: %s", store.targets[0].Params)
	}
	if len(audit.ok) != 1 || !audit.ok[0] || !strings.Contains(audit.reasons[0], "import applied") {
		t.Errorf("audit = %+v", audit)
	}

	// Re-import: the binding now exists, so it is reported as updated.
	diff, err = Import(context.Background(), store, doc, nil)
	if err != nil {
		t.Fatalf("re-Import: %v", err)
	}
	if len(diff.BindingsUpdated) != 1 || len(diff.BindingsCreated) != 0 || len(store.bindings) != 1 {
		t.Errorf("re-import diff = %+v, bindings = %d", diff, len(store.bindings))
	}
	if !strings.Contains(diff.String(), "bindings: +0 created, 1 updated") {
		t.Errorf("String() = %q", diff.String())
	}
}

func TestImport_UnknownTargetErrors(t *testing.T) {
	doc := &RegistryDocument{Bindings: []BindingEntry{{Certificate: "web", Target: "nope"}}}
	audit := &recAudit{}
	_, err := Import(context.Background(), &memRegistry{}, doc, audit)
	if err == nil || !strings.Contains(err.Error(), `unknown target "nope"`) {
		t.Fatalf("err = %v", err)
	}
	if len(audit.ok) != 0 {
		t.Error("audit recorded despite failed import")
	}
}

func TestImport_StoreErrors(t *testing.T) {
	doc := &RegistryDocument{
		Targets:  []TargetEntry{{Name: "a", Type: "aws-acm"}},
		Bindings: []BindingEntry{{Certificate: "c", Target: "a", Enabled: true}},
	}
	cases := []struct {
		name  string
		store *memRegistry
		want  string
	}{
		{"list existing targets", &memRegistry{listTargetsErr: errors.New("x")}, "listing existing targets"},
		{"upsert target", &memRegistry{upsertTargetErr: errors.New("x")}, "upserting target"},
		{"re-list targets", &memRegistry{listTargetsFailAfter: 2}, "re-listing targets"},
		{"list existing bindings", &memRegistry{listBindingsErr: errors.New("x")}, "listing existing bindings"},
		{"upsert binding", &memRegistry{upsertBindingErr: errors.New("x")}, "upserting binding"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Import(context.Background(), c.store, doc, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want containing %q", err, c.want)
			}
		})
	}
}

func TestUnmarshalYAML_Invalid(t *testing.T) {
	if _, err := UnmarshalYAML([]byte("targets: [unclosed")); err == nil {
		t.Error("expected a parse error")
	}
}
