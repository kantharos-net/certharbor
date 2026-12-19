package apitypes

import (
	"encoding/json"
	"testing"
)

func TestNewPageCountsPagesWithCeilingDivision(t *testing.T) {
	cases := []struct {
		name            string
		total, pageSize int
		wantPages       int
	}{
		{"exact multiple", 50, 25, 2},
		{"remainder rounds up", 51, 25, 3},
		{"empty", 0, 25, 0},
		{"zero page size", 10, 0, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := NewPage([]int{1}, 1, c.pageSize, c.total)
			if p.Total == nil || *p.Total != c.total {
				t.Fatalf("Total = %v, want %d", p.Total, c.total)
			}
			if p.TotalPages == nil || *p.TotalPages != c.wantPages {
				t.Fatalf("TotalPages = %v, want %d", p.TotalPages, c.wantPages)
			}
		})
	}
}

func TestNewPageNilItemsSerializeAsEmptyArray(t *testing.T) {
	b, err := json.Marshal(NewPage[string](nil, 1, 25, 0))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	items, ok := got["items"].([]any)
	if !ok || len(items) != 0 {
		t.Fatalf("items = %#v, want empty array", got["items"])
	}
}

func TestNewUncountedPageHasNullTotals(t *testing.T) {
	p := NewUncountedPage[string](nil, 2, 25)
	if p.Total != nil || p.TotalPages != nil {
		t.Fatalf("Total=%v TotalPages=%v, want both nil", p.Total, p.TotalPages)
	}
	if p.Items == nil || len(p.Items) != 0 {
		t.Fatalf("Items = %#v, want non-nil empty", p.Items)
	}
	b, _ := json.Marshal(p)
	var got map[string]any
	_ = json.Unmarshal(b, &got)
	if v, present := got["total"]; !present || v != nil {
		t.Fatalf("total = %v (present=%v), want explicit null", v, present)
	}
	if p.Page != 2 || p.PageSize != 25 {
		t.Fatalf("page/pageSize = %d/%d", p.Page, p.PageSize)
	}
}
