package xmath_test

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/cookiengineer/x25519/curve"
)

type wycheproofFile struct {
	NumberOfTests int `json:"numberOfTests"`
	TestGroups    []struct {
		Curve string `json:"curve"`
		Tests []struct {
			TcID    int      `json:"tcId"`
			Comment string   `json:"comment"`
			Flags   []string `json:"flags"`
			Public  string   `json:"public"`
			Private string   `json:"private"`
			Shared  string   `json:"shared"`
			Result  string   `json:"result"`
		} `json:"tests"`
	} `json:"testGroups"`
}

// TestX25519_MATH_009_Wycheproof demonstrates X25519-MATH-009 against the
// Project Wycheproof X25519 corpus.
func TestX25519_MATH_009_Wycheproof(t *testing.T) {
	data, err := os.ReadFile("../../testdata/wycheproof/x25519_test.json")
	if err != nil {
		t.Fatal(err)
	}
	var file wycheproofFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if file.NumberOfTests != 518 {
		t.Fatalf("expected 518 Wycheproof tests, got %d", file.NumberOfTests)
	}

	rejectFlags := map[string]bool{
		"SmallPublicKey":   true,
		"LowOrderPublic":   true,
		"ZeroSharedSecret": true,
	}
	count := 0
	for _, g := range file.TestGroups {
		if g.Curve != "curve25519" {
			continue
		}
		for _, tv := range g.Tests {
			count++
			private := mustDecodeHex(t, tv.Private)
			public := mustDecodeHex(t, tv.Public)
			want := mustDecodeHex(t, tv.Shared)

			shouldReject := false
			for _, flag := range tv.Flags {
				if rejectFlags[flag] {
					shouldReject = true
				}
			}

			priv, err := ecdh.X25519().NewPrivateKey(private)
			if err != nil {
				t.Fatalf("tc%d: %v", tv.TcID, err)
			}
			pub, err := ecdh.X25519().NewPublicKey(public)
			if err != nil {
				t.Fatalf("tc%d: %v", tv.TcID, err)
			}
			got, ecdhErr := priv.ECDH(pub)
			ref, refErr := curve.X25519(private, public)

			if shouldReject {
				if ecdhErr == nil {
					t.Fatalf("tc%d (%s): crypto/ecdh accepted %v", tv.TcID, tv.Comment, tv.Flags)
				}
				if refErr == nil {
					t.Fatalf("tc%d (%s): reference accepted %v", tv.TcID, tv.Comment, tv.Flags)
				}
				continue
			}
			if ecdhErr != nil {
				t.Fatalf("tc%d (%s): crypto/ecdh rejected: %v", tv.TcID, tv.Comment, ecdhErr)
			}
			if refErr != nil {
				t.Fatalf("tc%d (%s): reference rejected: %v", tv.TcID, tv.Comment, refErr)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("tc%d (%s): crypto/ecdh mismatch\n got %x\nwant %x", tv.TcID, tv.Comment, got, want)
			}
			if !bytes.Equal(ref, want) {
				t.Fatalf("tc%d (%s): reference mismatch\n got %x\nwant %x", tv.TcID, tv.Comment, ref, want)
			}
		}
	}
	if count != 518 {
		t.Fatalf("processed %d tests, want 518", count)
	}
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
