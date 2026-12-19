package openapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestSha256HexMatchesCommittedSpecOnDisk(t *testing.T) {
	disk, err := os.ReadFile("openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(disk)
	if want := hex.EncodeToString(sum[:]); Sha256Hex != want {
		t.Fatalf("Sha256Hex = %s, want %s", Sha256Hex, want)
	}
}

func TestEmbeddedSpecIsValidJSON(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(JSON, &doc); err != nil {
		t.Fatalf("embedded openapi.json is not valid JSON: %v", err)
	}
	if _, ok := doc["openapi"]; !ok {
		t.Fatal("embedded document has no openapi version field")
	}
}
