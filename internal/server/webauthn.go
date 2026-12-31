// SPDX-License-Identifier: MPL-2.0

package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"hidvedo/internal/crypt"
	"hidvedo/internal/store"
)

// newWebAuthn returns nil if browsers wouldn't allow passkeys at this address:
// they need a DNS name and HTTPS. Only "localhost" may do without.
func newWebAuthn(publicURL string) *webauthn.WebAuthn {
	u, err := url.Parse(publicURL)
	if err != nil || u.Host == "" {
		return nil
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil || u.Scheme != "https" && u.Hostname() != "localhost" {
		return nil
	}
	w, err := webauthn.New(&webauthn.Config{
		RPID: u.Hostname(), RPDisplayName: "HídVédő", RPOrigins: []string{u.Scheme + "://" + u.Host},
		// The password is the first factor. We don't need to know the maker of the key.
		AttestationPreference:  protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementDiscouraged, UserVerification: protocol.VerificationPreferred},
	})
	if err != nil {
		slog.Warn("passkeys and hardware keys aren't possible", "error", err)
		return nil
	}
	return w
}

// keyOwner is a person as the library wants to see them.
type keyOwner struct {
	user store.User
	keys []webauthn.Credential
}

func (o keyOwner) WebAuthnID() []byte                         { return []byte(o.user.ID) }
func (o keyOwner) WebAuthnName() string                       { return o.user.Name }
func (o keyOwner) WebAuthnDisplayName() string                { return o.user.Name }
func (o keyOwner) WebAuthnCredentials() []webauthn.Credential { return o.keys }

func (s *Server) sealJSON(purpose string, v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(crypt.Seal(s.TenantKey, s.Tenant.ID+"/"+purpose, b)), nil
}

func (s *Server) openJSON(purpose, box string, v any) error {
	b, err := base64.StdEncoding.DecodeString(box)
	if err != nil {
		return err
	}
	if b, err = crypt.Open(s.TenantKey, s.Tenant.ID+"/"+purpose, b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// keys returns the confirmed keys of a person, together with their factors.
func (s *Server) keys(u store.User, fs []store.Factor) (o keyOwner, from []store.Factor, err error) {
	o.user = u
	for _, f := range fs {
		if f.Type != "webauthn" || !f.Confirmed {
			continue
		}
		var c webauthn.Credential
		if err := s.openJSON("second_factor/"+f.ID, f.Secret, &c); err != nil {
			return o, nil, err
		}
		o.keys, from = append(o.keys, c), append(from, f)
	}
	return o, from, nil
}

// askForKey makes the question for the browser and what is needed to check the answer.
func (s *Server) askForKey(u store.User, fs []store.Factor) (options any, sealed string, err error) {
	o, _, err := s.keys(u, fs)
	if err != nil || s.webAuthn == nil || len(o.keys) == 0 {
		return nil, "", err
	}
	a, data, err := s.webAuthn.BeginLogin(o)
	if err != nil {
		return nil, "", err
	}
	sealed, err = s.sealJSON("challenge/"+u.ID, data)
	return a.Response, sealed, err
}

// checkKey returns the factor that gave a right answer and its new content.
func (s *Server) checkKey(u store.User, fs []store.Factor, challenge string, answer json.RawMessage) (id, secret string, ok bool, err error) {
	if s.webAuthn == nil || challenge == "" {
		return "", "", false, nil
	}
	o, from, err := s.keys(u, fs)
	if err != nil {
		return "", "", false, err
	}
	var data webauthn.SessionData
	if err := s.openJSON("challenge/"+u.ID, challenge, &data); err != nil {
		return "", "", false, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(answer)
	if err != nil {
		return "", "", false, nil
	}
	c, err := s.webAuthn.ValidateLogin(o, data, parsed)
	if err != nil {
		slog.Info("a passkey or hardware key was refused", "reason", reason(err))
		return "", "", false, nil
	}
	if c.Authenticator.CloneWarning {
		slog.Warn("a key was refused: its counter went back, there may be a copy of it", "user", u.ID)
		return "", "", false, nil
	}
	for i, k := range o.keys {
		if string(k.ID) == string(c.ID) {
			secret, err = s.sealJSON("second_factor/"+from[i].ID, c)
			return from[i].ID, secret, err == nil, err
		}
	}
	return "", "", false, nil
}

func (s *Server) startKey(u store.User, fs []store.Factor, id string) (options any, secret string, err error) {
	o, _, err := s.keys(u, fs)
	if err != nil {
		return nil, "", err
	}
	c, data, err := s.webAuthn.BeginRegistration(o, webauthn.WithExclusions(webauthn.Credentials(o.keys).CredentialDescriptors()))
	if err != nil {
		return nil, "", err
	}
	secret, err = s.sealJSON("second_factor/"+id, data)
	return c.Response, secret, err
}

func (s *Server) finishKey(u store.User, f store.Factor, answer json.RawMessage) (secret string, ok bool, err error) {
	if s.webAuthn == nil {
		return "", false, nil
	}
	var data webauthn.SessionData
	if err := s.openJSON("second_factor/"+f.ID, f.Secret, &data); err != nil {
		return "", false, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(answer)
	if err != nil {
		return "", false, nil
	}
	c, err := s.webAuthn.CreateCredential(keyOwner{user: u}, data, parsed)
	if err != nil {
		slog.Info("a passkey or hardware key wasn't added", "reason", reason(err))
		return "", false, nil
	}
	secret, err = s.sealJSON("second_factor/"+f.ID, c)
	return secret, err == nil, err
}

func reason(err error) string {
	var p *protocol.Error
	if errors.As(err, &p) {
		return strings.TrimSpace(p.Details + " " + p.DevInfo)
	}
	return err.Error()
}
