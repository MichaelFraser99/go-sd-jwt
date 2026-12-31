package go_sd_jwt

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/MichaelFraser99/go-jose/jwa"
	"github.com/MichaelFraser99/go-jose/jwk"
	"github.com/MichaelFraser99/go-jose/jws"
	"github.com/MichaelFraser99/go-jose/model"
	e "github.com/MichaelFraser99/go-sd-jwt/v2/internal/error"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildSignedSDJWT(t *testing.T, head, body map[string]any, signer model.Signer) string {
	headBytes, err := json.Marshal(head)
	require.NoError(t, err)
	bodyBytes, err := json.Marshal(body)
	require.NoError(t, err)

	b64Head := base64.RawURLEncoding.EncodeToString(headBytes)
	b64Body := base64.RawURLEncoding.EncodeToString(bodyBytes)
	signInput := b64Head + "." + b64Body

	sig, err := signer.Sign(rand.Reader, []byte(signInput), nil)
	require.NoError(t, err)

	b64Sig := base64.RawURLEncoding.EncodeToString(sig)
	return fmt.Sprintf("%s.%s.%s~", b64Head, b64Body, b64Sig)
}

func TestVerify_IssuerSignature(t *testing.T) {
	signer, err := jws.GetSigner(jwa.ES256, nil)
	require.NoError(t, err)

	head := map[string]any{"alg": "ES256"}
	body := map[string]any{"sub": "user_42", "iss": "https://example.com", "_sd_alg": "sha-256"}

	token := buildSignedSDJWT(t, head, body, signer)

	sdJwt, err := New(token)
	require.NoError(t, err)

	t.Run("valid signature", func(t *testing.T) {
		err := sdJwt.Verify(VerificationOptions{IssuerKey: signer.Public()})
		assert.NoError(t, err)
	})

	t.Run("wrong key", func(t *testing.T) {
		otherSigner, err := jws.GetSigner(jwa.ES256, nil)
		require.NoError(t, err)
		err = sdJwt.Verify(VerificationOptions{IssuerKey: otherSigner.Public()})
		require.Error(t, err)
		assert.Equal(t, "invalid token: signature verification failed", err.Error())
	})

	t.Run("no key skips verification", func(t *testing.T) {
		err := sdJwt.Verify(VerificationOptions{})
		assert.NoError(t, err)
	})
}

func TestVerify_Expiry(t *testing.T) {
	signer, err := jws.GetSigner(jwa.ES256, nil)
	require.NoError(t, err)

	head := map[string]any{"alg": "ES256"}

	t.Run("expired token", func(t *testing.T) {
		body := map[string]any{"exp": float64(time.Now().Unix() - 3600), "_sd_alg": "sha-256"}
		token := buildSignedSDJWT(t, head, body, signer)
		sdJwt, err := New(token)
		require.NoError(t, err)

		err = sdJwt.Verify(VerificationOptions{ValidateExpiry: true})
		require.Error(t, err)
		assert.Equal(t, "invalid token: token has expired", err.Error())
	})

	t.Run("valid expiry", func(t *testing.T) {
		body := map[string]any{"exp": float64(time.Now().Unix() + 3600), "_sd_alg": "sha-256"}
		token := buildSignedSDJWT(t, head, body, signer)
		sdJwt, err := New(token)
		require.NoError(t, err)

		err = sdJwt.Verify(VerificationOptions{ValidateExpiry: true})
		assert.NoError(t, err)
	})

	t.Run("no exp claim is fine", func(t *testing.T) {
		body := map[string]any{"sub": "test", "_sd_alg": "sha-256"}
		token := buildSignedSDJWT(t, head, body, signer)
		sdJwt, err := New(token)
		require.NoError(t, err)

		err = sdJwt.Verify(VerificationOptions{ValidateExpiry: true})
		assert.NoError(t, err)
	})

	t.Run("disabled by default", func(t *testing.T) {
		body := map[string]any{"exp": float64(time.Now().Unix() - 3600), "_sd_alg": "sha-256"}
		token := buildSignedSDJWT(t, head, body, signer)
		sdJwt, err := New(token)
		require.NoError(t, err)

		err = sdJwt.Verify(VerificationOptions{})
		assert.NoError(t, err)
	})
}

func TestVerify_NotBefore(t *testing.T) {
	signer, err := jws.GetSigner(jwa.ES256, nil)
	require.NoError(t, err)

	head := map[string]any{"alg": "ES256"}

	t.Run("not yet valid", func(t *testing.T) {
		body := map[string]any{"nbf": float64(time.Now().Unix() + 3600), "_sd_alg": "sha-256"}
		token := buildSignedSDJWT(t, head, body, signer)
		sdJwt, err := New(token)
		require.NoError(t, err)

		err = sdJwt.Verify(VerificationOptions{ValidateNotBefore: true})
		require.Error(t, err)
		assert.Equal(t, "invalid token: token is not yet valid", err.Error())
	})

	t.Run("already valid", func(t *testing.T) {
		body := map[string]any{"nbf": float64(time.Now().Unix() - 3600), "_sd_alg": "sha-256"}
		token := buildSignedSDJWT(t, head, body, signer)
		sdJwt, err := New(token)
		require.NoError(t, err)

		err = sdJwt.Verify(VerificationOptions{ValidateNotBefore: true})
		assert.NoError(t, err)
	})
}

func TestVerify_KBJwtAudienceAndNonce(t *testing.T) {
	issuerSigner, err := jws.GetSigner(jwa.ES256, nil)
	require.NoError(t, err)
	holderSigner, err := jws.GetSigner(jwa.ES256, nil)
	require.NoError(t, err)

	holderJwk, err := jwk.PublicJwk(holderSigner.Public())
	require.NoError(t, err)

	head := map[string]any{"alg": "ES256"}
	body := map[string]any{
		"sub":     "user_42",
		"_sd_alg": "sha-256",
		"cnf":     map[string]any{"jwk": *holderJwk},
	}

	token := buildSignedSDJWT(t, head, body, issuerSigner)
	sdJwt, err := New(token)
	require.NoError(t, err)

	sdToken, err := sdJwt.Token()
	require.NoError(t, err)

	h := sha256.New()
	h.Write([]byte(*sdToken))
	sdHash := base64.RawURLEncoding.EncodeToString(h.Sum(nil))

	kbHead := map[string]string{"typ": "kb+jwt", "alg": "ES256"}
	kbBody := map[string]any{
		"iat":     time.Now().Unix(),
		"aud":     "https://verifier.example.com",
		"nonce":   "abc123",
		"sd_hash": sdHash,
	}

	kbHeadBytes, _ := json.Marshal(kbHead)
	kbBodyBytes, _ := json.Marshal(kbBody)
	kbB64Head := base64.RawURLEncoding.EncodeToString(kbHeadBytes)
	kbB64Body := base64.RawURLEncoding.EncodeToString(kbBodyBytes)
	kbSignInput := kbB64Head + "." + kbB64Body

	kbSig, err := holderSigner.Sign(rand.Reader, []byte(kbSignInput), nil)
	require.NoError(t, err)
	kbB64Sig := base64.RawURLEncoding.EncodeToString(kbSig)

	fullToken := *sdToken + kbB64Head + "." + kbB64Body + "." + kbB64Sig
	sdJwtWithKb, err := New(fullToken)
	require.NoError(t, err)

	t.Run("matching audience", func(t *testing.T) {
		err := sdJwtWithKb.Verify(VerificationOptions{
			ExpectedAudience: new("https://verifier.example.com"),
		})
		assert.NoError(t, err)
	})

	t.Run("wrong audience", func(t *testing.T) {
		err := sdJwtWithKb.Verify(VerificationOptions{
			ExpectedAudience: new("https://wrong.example.com"),
		})
		require.Error(t, err)
		assert.Equal(t, "invalid token: kb-jwt audience mismatch: expected https://wrong.example.com", err.Error())
	})

	t.Run("matching nonce", func(t *testing.T) {
		err := sdJwtWithKb.Verify(VerificationOptions{
			ExpectedNonce: new("abc123"),
		})
		assert.NoError(t, err)
	})

	t.Run("wrong nonce", func(t *testing.T) {
		err := sdJwtWithKb.Verify(VerificationOptions{
			ExpectedNonce: new("wrong"),
		})
		require.Error(t, err)
		assert.Equal(t, "invalid token: kb-jwt nonce mismatch: expected wrong", err.Error())
	})

	t.Run("kb-jwt signature verification", func(t *testing.T) {
		err := sdJwtWithKb.Verify(VerificationOptions{
			VerifyKBJwtSignature: true,
		})
		assert.NoError(t, err)
	})

	t.Run("full verification", func(t *testing.T) {
		err := sdJwtWithKb.Verify(VerificationOptions{
			IssuerKey:            issuerSigner.Public(),
			VerifyKBJwtSignature: true,
			ExpectedAudience:     new("https://verifier.example.com"),
			ExpectedNonce:        new("abc123"),
		})
		assert.NoError(t, err)
	})
}

type claimField struct {
	key   string
	value any
}

func (c claimField) Key() string { return c.key }
func (c claimField) Value() any  { return c.value }

func TestVerify_KBJwtWithAdditionalFields(t *testing.T) {
	issuerSigner, err := jws.GetSigner(jwa.ES256, nil)
	require.NoError(t, err)
	holderSigner, err := jws.GetSigner(jwa.ES256, nil)
	require.NoError(t, err)
	holderJwk, err := jwk.PublicJwk(holderSigner.Public())
	require.NoError(t, err)

	token := buildSignedSDJWT(t, map[string]any{"alg": "ES256"}, map[string]any{
		"sub":     "user_42",
		"_sd_alg": "sha-256",
		"cnf":     map[string]any{"jwk": *holderJwk},
	}, issuerSigner)
	issued, err := New(token)
	require.NoError(t, err)

	iat := time.Now().Add(-time.Minute).Unix()
	err = issued.AddKeyBindingJwtWith(holderSigner, crypto.SHA256, holderSigner.Alg().String(), "https://default.example.com", "default-nonce",
		WithIat{NowFunc: func() int64 { return iat }},
		claimField{"aud", "https://override.example.com"},
		claimField{"nonce", "override-nonce"},
		claimField{"exp", iat + 300},
		nil,
	)
	require.NoError(t, err)

	presented, err := issued.Token()
	require.NoError(t, err)
	received, err := New(*presented)
	require.NoError(t, err)
	require.NotNil(t, received.KbJwt)

	t.Run("parsed claims match overrides", func(t *testing.T) {
		assert.Equal(t, iat, *received.KbJwt.Iat)
		assert.Equal(t, "https://override.example.com", *received.KbJwt.Aud)
		assert.Equal(t, "override-nonce", *received.KbJwt.Nonce)
		assert.Equal(t, *issued.KbJwt.SdHash, *received.KbJwt.SdHash)
		assert.Equal(t, map[string]any{"exp": float64(iat + 300)}, received.KbJwt.AdditionalFields)
	})

	t.Run("holder and verifier views agree", func(t *testing.T) {
		assert.Equal(t, *issued.KbJwt.Iat, *received.KbJwt.Iat)
		assert.Equal(t, *issued.KbJwt.Aud, *received.KbJwt.Aud)
		assert.Equal(t, *issued.KbJwt.Nonce, *received.KbJwt.Nonce)
		assert.Equal(t, issued.KbJwt.AdditionalFields, received.KbJwt.AdditionalFields)
	})

	t.Run("verifies against overridden values", func(t *testing.T) {
		assert.NoError(t, received.Verify(VerificationOptions{
			IssuerKey:            issuerSigner.Public(),
			ExpectedAudience:     new("https://override.example.com"),
			ExpectedNonce:        new("override-nonce"),
			VerifyKBJwtSignature: true,
		}))
	})

	t.Run("rejects original audience", func(t *testing.T) {
		assert.ErrorIs(t, received.Verify(VerificationOptions{
			ExpectedAudience: new("https://default.example.com"),
		}), e.ErrInvalidToken)
	})

	t.Run("rejects original nonce", func(t *testing.T) {
		assert.ErrorIs(t, received.Verify(VerificationOptions{
			ExpectedNonce: new("default-nonce"),
		}), e.ErrInvalidToken)
	})

	t.Run("rejects tampered additional field", func(t *testing.T) {
		parts := strings.Split(received.KbJwt.Token, ".")
		body, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)
		var claims map[string]any
		require.NoError(t, json.Unmarshal(body, &claims))
		claims["exp"] = iat + 999999
		tampered, err := json.Marshal(claims)
		require.NoError(t, err)
		parts[1] = base64.RawURLEncoding.EncodeToString(tampered)

		tamperedToken, err := New(strings.TrimSuffix(*presented, received.KbJwt.Token) + strings.Join(parts, "."))
		require.NoError(t, err)
		assert.ErrorIs(t, tamperedToken.Verify(VerificationOptions{VerifyKBJwtSignature: true}), e.ErrInvalidToken)
	})
}
