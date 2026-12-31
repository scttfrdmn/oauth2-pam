package auth

import (
	"errors"
	"testing"

	"github.com/scttfrdmn/oauth2-pam/pkg/config"
	"github.com/scttfrdmn/oauth2-pam/pkg/provider"
)

// TestEachDenialReasonHasItsOwnCode pins #149: every reason a login can be denied
// reaches the wire as its own registered error_code, and an operational failure
// on the same paths stays an error rather than borrowing a denial code. Before
// #149 every row in the denied half of this table answered AUTHENTICATION_DENIED,
// which the spec did not register.
func TestEachDenialReasonHasItsOwnCode(t *testing.T) {
	cases := []struct {
		name       string
		user       string
		setup      func(*fakeProvider)
		config     func(*config.Config)
		wantStatus string
		wantCode   string
	}{
		{
			name:       "user declined at the provider",
			user:       "alice",
			setup:      func(f *fakeProvider) { f.failWith(provider.ErrAccessDenied) },
			wantStatus: StatusDenied,
			wantCode:   CodeAccessDenied,
		},
		{
			name: "identity outside the provider's org, team or allowlist requirement",
			user: "alice",
			setup: func(f *fakeProvider) {
				f.authorize()
				f.failIdentityWith(provider.ErrAccessForbidden)
			},
			wantStatus: StatusDenied,
			wantCode:   CodePolicyDenied,
		},
		{
			name:  "no tier maps the identity",
			user:  "alice",
			setup: func(f *fakeProvider) { f.authorize() },
			config: func(c *config.Config) {
				c.Mapper.Rules[0].Match.Claims = map[string]string{provider.ClaimGroup: "nobody-is-in-this-group"}
			},
			wantStatus: StatusDenied,
			wantCode:   CodeMappingRefused,
		},
		{
			name:  "the mapping names an account this path may not reach",
			user:  "postgres",
			setup: func(f *fakeProvider) { f.authorize() },
			config: func(c *config.Config) {
				c.Mapper.Rules[0].LocalUser = "postgres"
			},
			wantStatus: StatusDenied,
			wantCode:   CodeMappingRefused,
		},
		{
			name:       "identity maps to a different account than the login",
			user:       "bob",
			setup:      func(f *fakeProvider) { f.authorize() },
			wantStatus: StatusDenied,
			wantCode:   CodeIdentityMismatch,
		},
		{
			// The control case: the identity fetch on the policy row's path failing
			// for an operational reason is not a decision about the user, so it must
			// not come back as a denial of any kind.
			name: "identity fetch fails for an operational reason",
			user: "alice",
			setup: func(f *fakeProvider) {
				f.authorize()
				f.failIdentityWith(errors.New("provider returned 500"))
			},
			wantStatus: StatusError,
			wantCode:   "AUTHENTICATION_FAILED",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeProvider("acme")
			tc.setup(fake)
			cfg := brokerConfig(t)
			if tc.config != nil {
				tc.config(cfg)
			}
			b := startBroker(t, cfg, fake)

			start, err := b.Authenticate(&AuthRequest{UserID: tc.user, LoginType: "ssh"})
			if err != nil {
				t.Fatalf("Authenticate: %v", err)
			}
			resp := awaitStatus(t, b, start.SessionID)
			if resp.Success {
				t.Fatalf("authorized (user_id=%q); want %s", resp.UserID, tc.wantStatus)
			}
			if resp.Status != tc.wantStatus || resp.ErrorCode != tc.wantCode {
				t.Errorf("status = %q, error_code = %q (%s); want %q, %q",
					resp.Status, resp.ErrorCode, resp.ErrorMessage, tc.wantStatus, tc.wantCode)
			}
		})
	}
}

// A denied session that recorded no reason still goes out with a denial code:
// AUTHENTICATION_DENIED, the generic one, rather than an empty error_code or the
// AUTHENTICATION_FAILED that means an internal error.
func TestDeniedSessionWithoutAReasonFallsBackToTheGenericCode(t *testing.T) {
	if got := sessionErrorCode(&Session{Status: StatusDenied}); got != CodeAuthenticationDenied {
		t.Errorf("sessionErrorCode = %q, want %s", got, CodeAuthenticationDenied)
	}
	if got := sessionErrorCode(&Session{Status: StatusDenied, ErrorCode: CodePolicyDenied}); got != CodePolicyDenied {
		t.Errorf("sessionErrorCode = %q, want the recorded %s", got, CodePolicyDenied)
	}
}
