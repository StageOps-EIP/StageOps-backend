//go:build integration

package auth

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newAccountStore creates a temporary authentication database with the view
// needed to look accounts up by email.
func newAccountStore(t *testing.T) (*CouchDBRepository, *CouchDBSessionRepository) {
	t.Helper()
	cfg := CouchConfig{
		BaseURL: integrationEnv(t, "COUCHDB_TEST_URL"), Username: integrationEnv(t, "COUCHDB_TEST_USER"),
		Password: integrationEnv(t, "COUCHDB_TEST_PASSWORD"), DB: fmt.Sprintf("stageops_account_test_%d", time.Now().UnixNano()),
	}
	client := &http.Client{Timeout: 10 * time.Second}
	send := func(method, path, body string) int {
		req, err := http.NewRequest(method, cfg.BaseURL+"/"+url.PathEscape(cfg.DB)+path, bytes.NewReader([]byte(body)))
		require.NoError(t, err)
		req.SetBasicAuth(cfg.Username, cfg.Password)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		return resp.StatusCode
	}
	require.Equal(t, http.StatusCreated, send(http.MethodPut, "", ""))
	t.Cleanup(func() { send(http.MethodDelete, "", "") })
	require.Equal(t, http.StatusCreated, send(http.MethodPut, "/_design/users",
		`{"views":{"by_email":{"map":"function(doc) { if (doc.type === \"user\" && doc.email) emit(doc.email, null); }"}}}`))
	require.Equal(t, http.StatusCreated, send(http.MethodPut, "/_design/sessions",
		`{"views":{"by_user":{"map":"function(doc) { if (doc.type === \"session\" && doc.user_id) emit(doc.user_id, null); }"}}}`))
	return NewCouchDBRepository(cfg), NewCouchDBSessionRepository(cfg)
}

func TestCouchDBInvitationIsAcceptedOnce(t *testing.T) {
	users, sessions := newAccountStore(t)
	mails := &outbox{}
	service := NewServiceWithConfig(users, nil, ServiceConfig{
		JWT:          JWTConfig{Secret: "integration-jwt-secret-at-least-32-characters", Issuer: "integration", Audience: "clients", TTL: time.Minute},
		UserIDSecret: "integration-user-id-secret-at-least-32-characters", RegistrationTheatreID: "theatre::default",
		SessionRepository: sessions, InvitationMailer: mails,
	})
	_, err := service.InviteUser(rgContext("theatre::one"), InviteInput{Email: "son@example.com", Role: RoleSon}, "user::rg", RoleRG)
	require.NoError(t, err)
	token := mails.lastToken(t)

	var waitGroup sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		waitGroup.Go(func() {
			_, acceptErr := service.AcceptInvitation(context.Background(), token, validTestPassword)
			results <- acceptErr
		})
	}
	waitGroup.Wait()
	close(results)
	accepted := 0
	for result := range results {
		if result == nil {
			accepted++
			continue
		}
		assert.ErrorIs(t, result, ErrInvalidInvitation)
	}
	assert.Equal(t, 1, accepted)

	tokens, err := service.Login(context.Background(), "son@example.com", validTestPassword)
	require.NoError(t, err)
	assert.NotEmpty(t, tokens.RefreshToken)
}

func TestCouchDBPasswordResetRevokesSessions(t *testing.T) {
	users, sessions := newAccountStore(t)
	mails := &outbox{}
	service := NewServiceWithConfig(users, nil, ServiceConfig{
		JWT:          JWTConfig{Secret: "integration-jwt-secret-at-least-32-characters", Issuer: "integration", Audience: "clients", TTL: time.Minute},
		UserIDSecret: "integration-user-id-secret-at-least-32-characters", RegistrationTheatreID: "theatre::default",
		SessionRepository: sessions, PasswordResetMailer: mails,
	})
	service.runAsync = func(task func()) { task() }
	opened, err := service.Register(context.Background(), "son@example.com", oldTestPassword)
	require.NoError(t, err)

	require.NoError(t, service.RequestPasswordReset(context.Background(), "son@example.com"))
	require.NoError(t, service.ResetPassword(context.Background(), mails.lastToken(t), validTestPassword))

	_, err = service.Refresh(context.Background(), opened.RefreshToken)
	assert.ErrorIs(t, err, ErrInvalidRefresh, "sessions opened before the reset are revoked")
	assert.ErrorIs(t, service.ResetPassword(context.Background(), mails.lastToken(t), validTestPassword), ErrInvalidPasswordReset)
	_, err = service.Login(context.Background(), "son@example.com", oldTestPassword)
	assert.ErrorIs(t, err, ErrInvalidCredentials)
	_, err = service.Login(context.Background(), "son@example.com", validTestPassword)
	assert.NoError(t, err)
}
