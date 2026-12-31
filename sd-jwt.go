// Package go_sd_jwt provides a library for creating and validating SD-JWTs.
// The resulting SdJwt object exposes methods for retrieving the claims and
// disclosures as well as retrieving all disclosed claims in line with the specification.
package go_sd_jwt

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"slices"
	"strings"
	"time"

	"github.com/MichaelFraser99/go-sd-jwt/v2/disclosure"
	e "github.com/MichaelFraser99/go-sd-jwt/v2/internal/error"
	"github.com/MichaelFraser99/go-sd-jwt/v2/internal/utils"
	"github.com/MichaelFraser99/go-sd-jwt/v2/kbjwt"
)

// SdJwt this object represents a valid SD-JWT. Created using the FromToken function which performs the required validation.
// Helper methods are provided for retrieving the contents
type SdJwt struct {
	Head        map[string]any
	Body        map[string]any
	Signature   string
	KbJwt       *kbjwt.KbJwt
	Disclosures []disclosure.Disclosure
	rawHead     string
	rawPayload  string
}

type WithField interface {
	Key() string
	Value() any
}

type WithIat struct {
	NowFunc func() int64
}

func (w WithIat) Key() string {
	return "iat"
}

func (w WithIat) Value() any {
	return w.NowFunc()
}

// New
// Creates a new SD-JWT from a JWT format token.
// The token is validated inline with the SD-JWT specification.
// If the token is valid, a new SdJwt object is returned.
// If a kb-jwt is included, the contents of this too will be validated.
func New(token string) (*SdJwt, error) {
	return validateJwt(token)
}

// NewFromComponents
// Creates a new SD-JWT from the individual components optionally taking in a kbJwt.
// The token is validated inline with the SD-JWT specification.
// If the token is valid, a new SdJwt object is returned.
// If a kb-jwt is included, the contents of this too will be validated.
// This function is designed to cater for the much more free-form JSON serialization options on offer
func NewFromComponents(protected, payload, signature string, disclosures []string, kbJwt *string) (*SdJwt, error) {
	token := fmt.Sprintf("%s.%s.%s~", protected, payload, signature)
	if len(disclosures) > 0 {
		token = fmt.Sprintf("%s%s~", token, strings.Join(disclosures, "~"))
	}
	if kbJwt != nil {
		token = fmt.Sprintf("%s%s", token, *kbJwt)
	}

	return validateJwt(token)
}

// Token This method returns the SD Jwt in its current state, in a token format, as a string
func (s *SdJwt) Token() (*string, error) {
	headBytes, err := json.Marshal(s.Head)
	if err != nil {
		return nil, err
	}
	b64Head := base64.RawURLEncoding.EncodeToString(headBytes)
	bodyBytes, err := json.Marshal(s.Body)
	if err != nil {
		return nil, err
	}
	b64Body := base64.RawURLEncoding.EncodeToString(bodyBytes)

	var disclosureString strings.Builder
	for _, d := range s.Disclosures {
		disclosureString.WriteString(d.EncodedValue + "~")
	}

	tokenString := fmt.Sprintf("%s.%s.%s~%s", b64Head, b64Body, s.Signature, disclosureString.String())

	if s.KbJwt != nil {
		tokenString += s.KbJwt.Token
	}

	return new(tokenString), nil
}

// AddKeyBindingJwt This method adds a keybinding jwt signed with the provided signer interface and hash
// If the provided hash does not match the hash algorithm specified in the SD Jwt (or isn't sha256 if no _sd_alg claim present), an error will be thrown
// The sd_hash value will be set based off of all disclosures present in the current sd jwt object
func (s *SdJwt) AddKeyBindingJwt(signer crypto.Signer, h crypto.Hash, alg, aud, nonce string) error {
	return s.AddKeyBindingJwtWith(signer, h, alg, aud, nonce)
}

// AddKeyBindingJwtWith This method adds a keybinding jwt signed with the provided signer interface and hash.
// Additional fields may be added or overridden by providing WithField implementations.
// If the provided hash does not match the hash algorithm specified in the SD Jwt (or isn't sha256 if no _sd_alg claim present), an error will be thrown
// The sd_hash value will be set based off of all disclosures present in the current sd jwt object
func (s *SdJwt) AddKeyBindingJwtWith(signer crypto.Signer, h crypto.Hash, alg, aud, nonce string, additionalFields ...WithField) error {
	if s.KbJwt != nil {
		return errors.New("key binding jwt already exists")
	}

	sdAlg, ok := s.Body["_sd_alg"].(string)
	ianaName, err := hashToIANAName(h)
	if err != nil {
		return err
	}
	if (ok && sdAlg != ianaName) || (!ok && ianaName != "sha-256") {
		return errors.New("key binding jwt hashing algorithm does not match the hashing algorithm specified in the sd-jwt - if sd-jwt does not specify a hashing algorithm, sha-256 is selected by default")
	}

	kbHead := map[string]string{
		"typ": "kb+jwt",
		"alg": strings.ToUpper(alg),
	}

	// calculate sd hash
	bSdHead, err := json.Marshal(s.Head)
	if err != nil {
		return fmt.Errorf("error marshalling sd-jwt header: %w", err)
	}
	b64SdHead := make([]byte, base64.RawURLEncoding.EncodedLen(len(bSdHead)))
	base64.RawURLEncoding.Encode(b64SdHead, bSdHead)

	bSdBody, err := json.Marshal(s.Body)
	if err != nil {
		return fmt.Errorf("error marshalling sd-jwt body: %w", err)
	}
	b64SdBody := make([]byte, base64.RawURLEncoding.EncodedLen(len(bSdBody)))
	base64.RawURLEncoding.Encode(b64SdBody, bSdBody)

	var disclosureString strings.Builder
	for _, d := range s.Disclosures {
		disclosureString.WriteString(d.EncodedValue + "~")
	}

	fullToken := fmt.Sprintf("%s.%s.%s~%s", string(b64SdHead), string(b64SdBody), s.Signature, disclosureString.String())
	hasher := h.New()
	hasher.Write([]byte(fullToken))
	hashedToken := hasher.Sum(nil)

	b64SdHash := make([]byte, base64.RawURLEncoding.EncodedLen(len(hashedToken)))
	base64.RawURLEncoding.Encode(b64SdHash, hashedToken)

	extras := map[string]any{}

	for _, d := range additionalFields {
		if d != nil {
			extras[d.Key()] = d.Value()
		}
	}

	kbJwt := kbjwt.KbJwt{
		Iat:              new(time.Now().Unix()),
		Aud:              new(aud),
		Nonce:            new(nonce),
		SdHash:           new(string(b64SdHash)),
		AdditionalFields: extras,
	}

	bKbHead, err := json.Marshal(kbHead)
	if err != nil {
		return fmt.Errorf("error marshalling kb-jwt header: %w", err)
	}

	b64KbHead := make([]byte, base64.RawURLEncoding.EncodedLen(len(bKbHead)))
	base64.RawURLEncoding.Encode(b64KbHead, bKbHead)

	bKbBody, err := json.Marshal(kbJwt)
	if err != nil {
		return fmt.Errorf("error marshalling kb-jwt body: %w", err)
	}
	if err := json.Unmarshal(bKbBody, &kbJwt); err != nil {
		return fmt.Errorf("invalid kb-jwt body: %w", err)
	}

	b64KbBody := make([]byte, base64.RawURLEncoding.EncodedLen(len(bKbBody)))
	base64.RawURLEncoding.Encode(b64KbBody, bKbBody)

	signInput := string(b64KbHead) + "." + string(b64KbBody)

	signHasher := h.New()
	signHasher.Write([]byte(signInput))
	digest := signHasher.Sum(nil)

	sig, err := signer.Sign(rand.Reader, digest, h)
	if err != nil {
		return fmt.Errorf("error signing kb-jwt: %w", err)
	}

	b64Sig := make([]byte, base64.RawURLEncoding.EncodedLen(len(sig)))
	base64.RawURLEncoding.Encode(b64Sig, sig)

	kbJwt.Token = signInput + "." + string(b64Sig)

	s.KbJwt = &kbJwt
	return nil
}

func GetHash(hashString string) (hash.Hash, error) {
	var h hash.Hash
	switch hashString {
	case "sha-256", "":
		// default to sha-256
		h = sha256.New()
	case "sha-224":
		h = sha256.New224()
	case "sha-512":
		h = sha512.New()
	case "sha-384":
		h = sha512.New384()
	case "sha-512/224":
		h = sha512.New512_224()
	case "sha-512/256":
		h = sha512.New512_256()
	case "sha3-224":
		h = crypto.SHA3_224.New()
	case "sha3-256":
		h = crypto.SHA3_256.New()
	case "sha3-384":
		h = crypto.SHA3_384.New()
	case "sha3-512":
		h = crypto.SHA3_512.New()
	default:
		return nil, errors.New("unsupported _sd_alg: " + hashString)
	}
	return h, nil
}

func hashToIANAName(h crypto.Hash) (string, error) {
	switch h {
	case crypto.SHA256:
		return "sha-256", nil
	case crypto.SHA224:
		return "sha-224", nil
	case crypto.SHA512:
		return "sha-512", nil
	case crypto.SHA384:
		return "sha-384", nil
	case crypto.SHA512_224:
		return "sha-512/224", nil
	case crypto.SHA512_256:
		return "sha-512/256", nil
	case crypto.SHA3_224:
		return "sha3-224", nil
	case crypto.SHA3_256:
		return "sha3-256", nil
	case crypto.SHA3_384:
		return "sha3-384", nil
	case crypto.SHA3_512:
		return "sha3-512", nil
	default:
		return "", fmt.Errorf("unsupported hash algorithm: %s", h.String())
	}
}

// GetDisclosedClaims returns the claims that were disclosed in the token or included as plaintext values.
// This function will error one of the following scenarios is encountered:
// 1. The SD-JWT contains a disclosure that does not match an included digest
// 2. The SD-JWT contains a malformed _sd claim
// 3. The SD-JWT contains an unsupported value for the _sd_alg claim
// 4. The SD-JWT has a disclosure that is malformed for the use (e.g. doesn't contain a claim name for a non-array digest)
func (s *SdJwt) GetDisclosedClaims() (map[string]any, error) {

	disclosuresToCheck := make([]disclosure.Disclosure, len(s.Disclosures))
	copy(disclosuresToCheck, s.Disclosures)

	var h hash.Hash
	var err error
	strAlg, ok := s.Body["_sd_alg"].(string)
	if ok {
		h, err = GetHash(strAlg)
		if err != nil {
			return nil, err
		}
	} else {
		h = sha256.New()
	}

	bodyMap := utils.CopyMap(s.Body)

	for {
		var indexesFound []int
		for i := 0; i < len(disclosuresToCheck); i++ {
			d := disclosuresToCheck[i]

			h.Write([]byte(d.EncodedValue))
			hashedDisclosures := h.Sum(nil)
			base64HashedDisclosureBytes := make([]byte, base64.RawURLEncoding.EncodedLen(len(hashedDisclosures)))
			base64.RawURLEncoding.Encode(base64HashedDisclosureBytes, hashedDisclosures)

			found, err := utils.ValidateSDClaims(new(bodyMap), &d, string(base64HashedDisclosureBytes))
			if err != nil {
				return nil, err
			}

			if found {
				indexesFound = append(indexesFound, i)
			}
			h.Reset()
		}

		if len(indexesFound) == 0 && len(disclosuresToCheck) > 0 {
			return nil, fmt.Errorf("no matching digest found for: %v", utils.StringifyDisclosures(disclosuresToCheck))
		}

		slices.Sort(indexesFound)
		slices.Reverse(indexesFound)
		for _, i := range indexesFound {
			disclosuresToCheck = append(disclosuresToCheck[:i], disclosuresToCheck[i+1:]...)
		}
		if len(disclosuresToCheck) == 0 {
			break
		}
	}

	bodyMap = utils.StripSDClaims(bodyMap)

	return bodyMap, nil
}

func validateJwt(token string) (*SdJwt, error) {
	sdJwt := &SdJwt{}

	sections := strings.Split(token, "~")
	if len(sections) < 2 {
		return nil, fmt.Errorf("%wno specified disclosures", e.ErrInvalidToken)
	}

	tokenSections := strings.Split(sections[0], ".")

	if len(tokenSections) != 3 {
		return nil, fmt.Errorf("%wnot a valid JWT", e.ErrInvalidToken)
	}

	jwtHead := map[string]any{}
	hb, err := base64.RawURLEncoding.DecodeString(tokenSections[0])
	if err != nil {
		return nil, fmt.Errorf("%wfailed to decode header: %s", e.ErrInvalidToken, err.Error())
	}

	err = json.Unmarshal(hb, &jwtHead)
	if err != nil {
		return nil, fmt.Errorf("%wfailed to json parse decoded header: %s", e.ErrInvalidToken, err.Error())
	}

	sdJwt.Head = jwtHead
	sdJwt.rawHead = tokenSections[0]
	sdJwt.rawPayload = tokenSections[1]

	sdJwt.Signature = tokenSections[2]

	if sections[len(sections)-1] != "" && sections[len(sections)-1][len(sections[len(sections)-1])-1:] != "~" {
		kbJwt := utils.CheckForKbJwt(sections[len(sections)-1])

		if kbJwt == nil {
			return nil, fmt.Errorf("%wlast disclosure must be followed by a ~ when no kb-jwt is provided", e.ErrInvalidToken)
		}

		sections = sections[:len(sections)-1]

		if kbJwt != nil {
			sdJwt.KbJwt, err = kbjwt.NewFromToken(*kbJwt)
			if err != nil {
				return nil, fmt.Errorf("failed to extract kb-jwt: %w", err)
			}
		}
	}

	disclosures, err := utils.ValidateDisclosures(sections[1:])
	if err != nil {
		return nil, fmt.Errorf("%wfailed to validate disclosures: %s", e.ErrInvalidToken, err.Error())
	}
	sdJwt.Disclosures = disclosures

	b, err := base64.RawURLEncoding.DecodeString(tokenSections[1])
	if err != nil {
		return nil, fmt.Errorf("%wfailed to decode payload: %s", e.ErrInvalidToken, err.Error())
	}

	var m map[string]any
	err = json.Unmarshal(b, &m)
	if err != nil {
		return nil, fmt.Errorf("%wfailed to json parse decoded payload: %s", e.ErrInvalidToken, err.Error())
	}

	err = utils.ValidateDigests(m)
	if err != nil {
		return nil, fmt.Errorf("%wfailed to validate digests: %s", e.ErrInvalidToken, err.Error())
	}

	sdJwt.Body = m

	if sdJwt.KbJwt != nil {
		tokenBytes := []byte(fmt.Sprintf("%s~", strings.Join(sections, "~")))

		var h hash.Hash
		strAlg, ok := sdJwt.Body["_sd_alg"].(string)
		if ok {
			h, err = GetHash(strAlg)
			if err != nil {
				return nil, err
			}
		} else {
			h = sha256.New()
		}

		_, err = h.Write(tokenBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to hash provided token for kbjwt validation: %s", err.Error())
		}

		hashedToken := h.Sum(nil)
		b64Ht := make([]byte, base64.RawURLEncoding.EncodedLen(len(hashedToken)))
		base64.RawURLEncoding.Encode(b64Ht, hashedToken)

		if string(b64Ht) != *sdJwt.KbJwt.SdHash {
			return nil, fmt.Errorf("%wsd hash validation failed: calculated hash %s does not equal provided hash %s", e.ErrInvalidToken, string(b64Ht), *sdJwt.KbJwt.SdHash)
		}
	}

	return sdJwt, nil
}
