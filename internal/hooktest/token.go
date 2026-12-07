package hooktest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"sync/atomic"
	"time"
)

const (
	// keyID is the kid of a Gateway's signing key.
	keyID            = "hooktest-gateway"
	algEdDSA         = "EdDSA"
	headerTyp        = "openshell-ext+jwt"
	callerSupervisor = "supervisor"
	subjectPrefix    = "spiffe://openshell/sandbox/"
)

// Gateway mints the extension credentials an OpenShell gateway issues to its
// sandbox supervisors, signed with an Ed25519 key of its own.
type Gateway struct {
	issuer   string
	audience string
	pub      ed25519.PublicKey
	priv     ed25519.PrivateKey
	minted   atomic.Uint64
}

// NewGateway returns a gateway with a fresh signing key that issues tokens
// from issuer for audience.
func NewGateway(issuer, audience string) (*Gateway, error) {
	return newGateway(rand.Reader, issuer, audience)
}

func newGateway(random io.Reader, issuer, audience string) (*Gateway, error) {
	pub, priv, err := ed25519.GenerateKey(random)
	if err != nil {
		return nil, fmt.Errorf("generate the gateway signing key: %w", err)
	}
	return &Gateway{issuer: issuer, audience: audience, pub: pub, priv: priv}, nil
}

// JWKS returns the key set a service is configured with to verify the
// gateway's tokens.
func (g *Gateway) JWKS() []byte {
	return mustJSON(map[string]any{"keys": []map[string]string{{
		"kty": "OKP", "crv": "Ed25519", "kid": keyID, "alg": algEdDSA,
		"x": b64(g.pub),
	}}})
}

// SupervisorToken mints the credential the supervisor of sandboxID presents,
// issued at now and valid for ttl.
func (g *Gateway) SupervisorToken(sandboxID string, now time.Time, ttl time.Duration) string {
	header := mustJSON(map[string]string{"alg": algEdDSA, "kid": keyID, "typ": headerTyp})
	claims := mustJSON(map[string]any{
		"iss": g.issuer, "aud": g.audience, "sub": subjectPrefix + sandboxID,
		"iat": now.Unix(), "exp": now.Add(ttl).Unix(), "jti": strconv.FormatUint(g.minted.Add(1), 10),
		"caller_kind": callerSupervisor, "sandbox_id": sandboxID,
	})
	signing := b64(header) + "." + b64(claims)
	return signing + "." + b64(ed25519.Sign(g.priv, []byte(signing)))
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// mustJSON panics on a failure to encode a value this package built itself;
// that is a broken library, not bad input.
func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("hooktest: %v", err))
	}
	return b
}
