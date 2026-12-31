package kbjwt

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/MichaelFraser99/go-jose/jwa"
	"github.com/MichaelFraser99/go-jose/jws"
	"github.com/MichaelFraser99/go-jose/model"
	e "github.com/MichaelFraser99/go-sd-jwt/v2/internal/error"
)

func TestNewFromToken(t *testing.T) {
	tests := []struct {
		name     string
		token    string
		validate func(jwt *KbJwt, err error)
	}{
		{
			name:  "valid KB jwt",
			token: "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3MDIzMTYwMTUsICJzZF9oYXNoIjogIm5ZY09YeVA0M3Y5c3pLcnluX2tfNEdrUnJfajNTVEhoTlNTLWkxRHVhdW8ifQ.12Qymun2geGbkYOwiV-DUVfS-zBBKqNe83yNbxM45J93bno-oM7mph3L1-rPa4lFKQ04wB-T9rU3uAZnBAan5g",
			validate: func(jwt *KbJwt, err error) {
				if err != nil {
					t.Errorf("No error should have been thrown: %s", err.Error())
				}
				if jwt == nil {
					t.Fatal("No kb jwt returned")
				} else {
					if jwt.Token != "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3MDIzMTYwMTUsICJzZF9oYXNoIjogIm5ZY09YeVA0M3Y5c3pLcnluX2tfNEdrUnJfajNTVEhoTlNTLWkxRHVhdW8ifQ.12Qymun2geGbkYOwiV-DUVfS-zBBKqNe83yNbxM45J93bno-oM7mph3L1-rPa4lFKQ04wB-T9rU3uAZnBAan5g" {
						t.Error("Incorrect token value returned")
					}
					if jwt.Nonce == nil {
						t.Error("Nonce value not returned")
					}
					if jwt.Iat == nil {
						t.Error("Iat value not returned")
					}
					if jwt.Aud == nil {
						t.Error("Aud value not returned")
					}
					if jwt.SdHash == nil {
						t.Error("SdHash value not returned")
					}
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.validate(NewFromToken(tt.token))
		})
	}
}

func FuzzNewFromToken(f *testing.F) {
	// Adding some valid JWTs
	f.Add(int64(1702316015), "kb+jwt", "https://verifier.example.org", "1234567890", "nYcOXyP43v9szKryn_k_4GkRr_j3STHhNSS-i1Duauo")
	f.Add(int64(1702316015), "bad-type", "https://verifier.example.org", "1234567890", "nYcOXyP43v9szKryn_k_4GkRr_j3STHhNSS-i1Duauo")
	f.Add(int64(1702316015), "kb+jwt", "", "1234567890", "nYcOXyP43v9szKryn_k_4GkRr_j3STHhNSS-i1Duauo")
	f.Add(int64(1702316015), "kb+jwt", "https://verifier.example.org", "", "nYcOXyP43v9szKryn_k_4GkRr_j3STHhNSS-i1Duauo")
	f.Add(int64(1702316015), "kb+jwt", "https://verifier.example.org", "1234567890", "")

	signer, err := jws.GetSigner(jwa.RS256, nil)
	if err != nil {
		f.Fatalf("Error creating signer: %s", err.Error())
	}

	f.Fuzz(func(t *testing.T, iat int64, typ, aud, nonce, sdhash string) {
		token := NewJwt(t, signer, iat, typ, aud, nonce, sdhash)
		kbjwt, err := NewFromToken(token)

		if kbjwt != nil {
			if err != nil {
				t.Errorf("No error should have been returned: %s", err.Error())
			}
			if kbjwt.Nonce == nil {
				t.Error("Nonce value not returned")
			} else {
				if *kbjwt.Nonce != string([]rune(nonce)) {
					t.Errorf("Incorrect nonce value returned: %s", *kbjwt.Nonce)
				}
			}
			if kbjwt.Iat == nil {
				t.Error("Iat value not returned")
			} else {
				if *kbjwt.Iat != iat {
					t.Errorf("Incorrect iat value returned: %d", *kbjwt.Iat)
				}
			}
			if kbjwt.Aud == nil {
				t.Error("Aud value not returned")
			} else {
				if *kbjwt.Aud != string([]rune(aud)) {
					t.Errorf("Incorrect aud value returned: %s", *kbjwt.Aud)
				}
			}
			if kbjwt.SdHash == nil {
				t.Error("SdHash value not returned")
			} else {
				if *kbjwt.SdHash != string([]rune(sdhash)) {
					t.Errorf("Incorrect sd_hash value returned: %s", *kbjwt.SdHash)
				}
			}
			if kbjwt.Token != token {
				t.Error("Incorrect token value included on return")
			}
		} else {
			if !errors.Is(err, e.ErrInvalidToken) {
				t.Errorf("Unexpected error type returned: %s", err.Error())
			}
		}
	})
}

func NewJwt(t *testing.T, signer model.Signer, iat int64, typ, aud, nonce, sdhash string) string {
	header := map[string]string{
		"alg": "RS256",
		"typ": typ,
	}
	kbjwt := KbJwt{
		Iat:    &iat,
		Aud:    &aud,
		Nonce:  &nonce,
		SdHash: &sdhash,
	}
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("error marshalling header as json: %s", err.Error())
	}
	bb, err := json.Marshal(kbjwt)
	if err != nil {
		t.Fatalf("error marshalling body as json: %s", err.Error())
	}
	b64H := make([]byte, base64.RawURLEncoding.EncodedLen(len(hb)))
	b64B := make([]byte, base64.RawURLEncoding.EncodedLen(len(bb)))
	base64.RawURLEncoding.Encode(b64H, hb)
	base64.RawURLEncoding.Encode(b64B, bb)

	sig, err := signer.Sign(rand.Reader, []byte(fmt.Sprintf("%s.%s", string(hb), string(bb))), nil)
	if err != nil {
		t.Fatalf("error signing digest: %s", err.Error())
	}
	b64S := make([]byte, base64.RawURLEncoding.EncodedLen(len(sig)))
	base64.RawURLEncoding.Encode(b64S, sig)
	return fmt.Sprintf("%s.%s.%s", string(b64H), string(b64B), string(b64S))
}

func TestKbJwt_UnmarshalJSON(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		validate func(t *testing.T, kb KbJwt, err error)
	}{
		{
			name:  "surfaced fields only",
			input: `{"iat":1702316015,"aud":"https://verifier.example.org","nonce":"1234567890","sd_hash":"abc"}`,
			validate: func(t *testing.T, kb KbJwt, err error) {
				if err != nil {
					t.Fatalf("no error expected: %s", err.Error())
				}
				if kb.Iat == nil || *kb.Iat != 1702316015 {
					t.Error("iat not populated")
				}
				if kb.Aud == nil || *kb.Aud != "https://verifier.example.org" {
					t.Error("aud not populated")
				}
				if kb.Nonce == nil || *kb.Nonce != "1234567890" {
					t.Error("nonce not populated")
				}
				if kb.SdHash == nil || *kb.SdHash != "abc" {
					t.Error("sd_hash not populated")
				}
				if kb.AdditionalFields != nil {
					t.Errorf("additional fields should be nil: %v", kb.AdditionalFields)
				}
			},
		},
		{
			name:  "additional fields captured without surfaced fields",
			input: `{"iat":1,"aud":"a","nonce":"n","sd_hash":"h","exp":2,"cnf":{"kid":"k"},"tags":["x",null]}`,
			validate: func(t *testing.T, kb KbJwt, err error) {
				if err != nil {
					t.Fatalf("no error expected: %s", err.Error())
				}
				expected := map[string]any{
					"exp":  float64(2),
					"cnf":  map[string]any{"kid": "k"},
					"tags": []any{"x", nil},
				}
				if !reflect.DeepEqual(kb.AdditionalFields, expected) {
					t.Errorf("expected %v, got %v", expected, kb.AdditionalFields)
				}
			},
		},
		{
			name:  "null surfaced fields stay nil",
			input: `{"iat":null,"aud":null,"extra":null}`,
			validate: func(t *testing.T, kb KbJwt, err error) {
				if err != nil {
					t.Fatalf("no error expected: %s", err.Error())
				}
				if kb.Iat != nil || kb.Aud != nil {
					t.Error("null surfaced fields should be nil")
				}
				if v, ok := kb.AdditionalFields["extra"]; !ok || v != nil {
					t.Errorf("expected extra: null to be retained, got %v", kb.AdditionalFields)
				}
			},
		},
		{
			name:  "empty object",
			input: `{}`,
			validate: func(t *testing.T, kb KbJwt, err error) {
				if err != nil {
					t.Fatalf("no error expected: %s", err.Error())
				}
				if kb.Iat != nil || kb.Aud != nil || kb.Nonce != nil || kb.SdHash != nil || kb.AdditionalFields != nil {
					t.Errorf("expected zero value, got %+v", kb)
				}
			},
		},
		{
			name:  "surfaced key matching is case sensitive",
			input: `{"iat":1,"IAT":2,"Nonce":"spoofed"}`,
			validate: func(t *testing.T, kb KbJwt, err error) {
				if err != nil {
					t.Fatalf("no error expected: %s", err.Error())
				}
				if kb.Iat == nil || *kb.Iat != 1 {
					t.Error("iat should only be read from the exact key")
				}
				if kb.Nonce != nil {
					t.Error("nonce should not be populated from a differently cased key")
				}
				expected := map[string]any{"IAT": float64(2), "Nonce": "spoofed"}
				if !reflect.DeepEqual(kb.AdditionalFields, expected) {
					t.Errorf("expected %v, got %v", expected, kb.AdditionalFields)
				}
			},
		},
		{
			name:  "duplicate key takes last value",
			input: `{"iat":1,"iat":2}`,
			validate: func(t *testing.T, kb KbJwt, err error) {
				if err != nil {
					t.Fatalf("no error expected: %s", err.Error())
				}
				if kb.Iat == nil || *kb.Iat != 2 {
					t.Error("expected last iat to win")
				}
			},
		},
		{
			name:  "wrong type for surfaced field",
			input: `{"iat":"not a number"}`,
			validate: func(t *testing.T, kb KbJwt, err error) {
				if err == nil {
					t.Error("error expected")
				}
			},
		},
		{
			name:  "fractional iat",
			input: `{"iat":1.5}`,
			validate: func(t *testing.T, kb KbJwt, err error) {
				if err == nil {
					t.Error("error expected")
				}
			},
		},
		{
			name:  "iat overflowing int64",
			input: `{"iat":99999999999999999999}`,
			validate: func(t *testing.T, kb KbJwt, err error) {
				if err == nil {
					t.Error("error expected")
				}
			},
		},
		{
			name:  "malformed json",
			input: `{"iat":1`,
			validate: func(t *testing.T, kb KbJwt, err error) {
				if err == nil {
					t.Error("error expected")
				}
			},
		},
		{
			name:  "json array",
			input: `[1,2,3]`,
			validate: func(t *testing.T, kb KbJwt, err error) {
				if err == nil {
					t.Error("error expected")
				}
			},
		},
		{
			name:  "json string",
			input: `"iat"`,
			validate: func(t *testing.T, kb KbJwt, err error) {
				if err == nil {
					t.Error("error expected")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var kb KbJwt
			err := json.Unmarshal([]byte(tt.input), &kb)
			tt.validate(t, kb, err)
		})
	}
}

func TestKbJwt_UnmarshalJSON_ErrorLeavesTargetUntouched(t *testing.T) {
	iat := int64(10)
	kb := KbJwt{Iat: &iat, Token: "token", AdditionalFields: map[string]any{"keep": true}}

	if err := json.Unmarshal([]byte(`{"aud":"a","iat":"bad"}`), &kb); err == nil {
		t.Fatal("error expected")
	}
	if kb.Iat == nil || *kb.Iat != 10 || kb.Aud != nil || kb.Token != "token" || kb.AdditionalFields["keep"] != true {
		t.Errorf("target mutated on error: %+v", kb)
	}
}

func TestKbJwt_UnmarshalJSON_PreservesToken(t *testing.T) {
	kb := KbJwt{Token: "token", AdditionalFields: map[string]any{"stale": true}}

	if err := json.Unmarshal([]byte(`{"iat":1,"fresh":true}`), &kb); err != nil {
		t.Fatalf("no error expected: %s", err.Error())
	}
	if kb.Token != "token" {
		t.Error("token should be preserved")
	}
	if !reflect.DeepEqual(kb.AdditionalFields, map[string]any{"fresh": true}) {
		t.Errorf("additional fields should be replaced, got %v", kb.AdditionalFields)
	}
}

func TestKbJwt_MarshalJSON(t *testing.T) {
	iat := int64(1702316015)
	aud := "https://verifier.example.org"
	nonce := "1234567890"
	sdHash := "abc"

	tests := []struct {
		name     string
		input    KbJwt
		expected map[string]any
	}{
		{
			name:  "surfaced fields only",
			input: KbJwt{Iat: &iat, Aud: &aud, Nonce: &nonce, SdHash: &sdHash, Token: "ignored"},
			expected: map[string]any{
				"iat": float64(iat), "aud": aud, "nonce": nonce, "sd_hash": sdHash,
			},
		},
		{
			name: "additional fields merged",
			input: KbJwt{Iat: &iat, Aud: &aud, Nonce: &nonce, SdHash: &sdHash, AdditionalFields: map[string]any{
				"exp": 5, "cnf": map[string]any{"kid": "k"},
			}},
			expected: map[string]any{
				"iat": float64(iat), "aud": aud, "nonce": nonce, "sd_hash": sdHash,
				"exp": float64(5), "cnf": map[string]any{"kid": "k"},
			},
		},
		{
			name: "additional fields override surfaced fields",
			input: KbJwt{Iat: &iat, Aud: &aud, Nonce: &nonce, SdHash: &sdHash, AdditionalFields: map[string]any{
				"iat": 0, "aud": "other", "nonce": "other", "sd_hash": "other",
			}},
			expected: map[string]any{
				"iat": float64(0), "aud": "other", "nonce": "other", "sd_hash": "other",
			},
		},
		{
			name: "additional fields override nil surfaced fields",
			input: KbJwt{AdditionalFields: map[string]any{
				"aud": "other",
			}},
			expected: map[string]any{
				"iat": nil, "aud": "other", "nonce": nil, "sd_hash": nil,
			},
		},
		{
			name: "null additional field overrides surfaced field",
			input: KbJwt{Iat: &iat, AdditionalFields: map[string]any{
				"iat": nil,
			}},
			expected: map[string]any{
				"iat": nil, "aud": nil, "nonce": nil, "sd_hash": nil,
			},
		},
		{
			name:  "zero value",
			input: KbJwt{},
			expected: map[string]any{
				"iat": nil, "aud": nil, "nonce": nil, "sd_hash": nil,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := json.Marshal(tt.input)
			if err != nil {
				t.Fatalf("no error expected: %s", err.Error())
			}
			var actual map[string]any
			if err := json.Unmarshal(b, &actual); err != nil {
				t.Fatalf("output is not a json object: %s", err.Error())
			}
			if !reflect.DeepEqual(actual, tt.expected) {
				t.Errorf("expected %v, got %v", tt.expected, actual)
			}

			pb, err := json.Marshal(&tt.input)
			if err != nil {
				t.Fatalf("no error expected: %s", err.Error())
			}
			if string(pb) != string(b) {
				t.Errorf("pointer and value marshalling differ: %s vs %s", pb, b)
			}
		})
	}
}

func TestKbJwt_MarshalJSON_DoesNotMutateAdditionalFields(t *testing.T) {
	iat := int64(1)
	additional := map[string]any{"iat": 0, "extra": "x"}
	kb := KbJwt{Iat: &iat, AdditionalFields: additional}

	if _, err := json.Marshal(kb); err != nil {
		t.Fatalf("no error expected: %s", err.Error())
	}
	if !reflect.DeepEqual(additional, map[string]any{"iat": 0, "extra": "x"}) {
		t.Errorf("additional fields mutated: %v", additional)
	}
}

func TestKbJwt_MarshalJSON_UnsupportedAdditionalField(t *testing.T) {
	kb := KbJwt{AdditionalFields: map[string]any{"ch": make(chan int)}}

	if _, err := json.Marshal(kb); err == nil {
		t.Error("error expected")
	}
}

func TestKbJwt_RoundTrip(t *testing.T) {
	input := `{"aud":"a","cnf":{"jwk":{"kty":"EC"}},"exp":2,"iat":1,"nonce":"n","sd_hash":"h"}`

	var kb KbJwt
	if err := json.Unmarshal([]byte(input), &kb); err != nil {
		t.Fatalf("no error expected: %s", err.Error())
	}
	b, err := json.Marshal(kb)
	if err != nil {
		t.Fatalf("no error expected: %s", err.Error())
	}
	if string(b) != input {
		t.Errorf("expected %s, got %s", input, b)
	}
}

func TestNewFromToken_AdditionalFields(t *testing.T) {
	signer, err := jws.GetSigner(jwa.RS256, nil)
	if err != nil {
		t.Fatalf("Error creating signer: %s", err.Error())
	}
	token := NewJwt(t, signer, 1702316015, "kb+jwt", "aud", "nonce", "hash")
	kb, err := NewFromToken(token)
	if err != nil {
		t.Fatalf("no error expected: %s", err.Error())
	}
	if kb.AdditionalFields != nil {
		t.Errorf("no additional fields expected, got %v", kb.AdditionalFields)
	}
}

func FuzzKbJwt_UnmarshalJSON(f *testing.F) {
	f.Add(`{"iat":1,"aud":"a","nonce":"n","sd_hash":"h","extra":{"x":[1,2]}}`)
	f.Add(`{"IAT":1,"iat":2}`)
	f.Add(`null`)
	f.Add(`[]`)
	f.Fuzz(func(t *testing.T, input string) {
		var kb KbJwt
		if err := json.Unmarshal([]byte(input), &kb); err != nil {
			return
		}
		for _, key := range []string{"iat", "aud", "nonce", "sd_hash"} {
			if _, ok := kb.AdditionalFields[key]; ok {
				t.Errorf("surfaced key %s leaked into additional fields", key)
			}
		}
		if _, err := json.Marshal(kb); err != nil {
			t.Errorf("re-marshal failed: %s", err.Error())
		}
	})
}
