package auth

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/stageops/backend/internal/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func (m *mockAuthService) RequestPasswordReset(ctx context.Context, email string) error {
	return m.Called(ctx, email).Error(0)
}

func (m *mockAuthService) ResetPassword(ctx context.Context, token, password string) error {
	return m.Called(ctx, token, password).Error(0)
}

func (o *outbox) SendPasswordReset(ctx context.Context, to, token string) error {
	return o.SendInvitation(ctx, to, token)
}

const oldTestPassword = "Forgotten-Password-42!"

// activeUser is a verified account locked after failed logins.
func activeUser(t *testing.T) User {
	t.Helper()
	hash, err := hashPassword(oldTestPassword)
	require.NoError(t, err)
	locked := time.Now().Add(10 * time.Minute)
	return User{
		ID: "user::one", Type: "user", Email: "son@example.com", TheatreID: "theatre::one", Role: RoleSon,
		AssignedModules: []string{RoleSon}, PasswordHash: hash, FailedAttempts: 5, LockedUntil: &locked,
	}
}

func newResetService(users UserRepository, mails PasswordResetMailer, sessions SessionRepository, log audit.Repository) *Service {
	service := NewServiceWithConfig(users, log, ServiceConfig{
		JWT:          JWTConfig{Secret: "test-secret", Issuer: "test", Audience: "clients", TTL: 15 * time.Minute},
		UserIDSecret: "user-id-secret", RegistrationTheatreID: "theatre-default",
		SessionRepository: sessions, PasswordResetMailer: mails,
	})
	service.runAsync = func(task func()) { task() }
	return service
}

func acceptingSessions() *mockSessionRepo {
	sessions := new(mockSessionRepo)
	sessions.On("RevokeAllByUser", mock.Anything, "user::one", mock.Anything).Return(nil)
	sessions.On("Create", mock.Anything, mock.Anything).Return(nil)
	return sessions
}

func TestPasswordResetReplacesPasswordAndRevokesSessions(t *testing.T) {
	users, mails, log, sessions := newMemoryUsers(activeUser(t)), &outbox{}, &auditLog{}, acceptingSessions()
	service := newResetService(users, mails, sessions, log)

	require.NoError(t, service.RequestPasswordReset(context.Background(), " Son@Example.com "))
	token := mails.lastToken(t)
	assert.Equal(t, "son@example.com", mails.sent[0].to)
	assert.Equal(t, hashRefreshToken(token), users.stored("user::one").PasswordResetTokenHash)

	require.NoError(t, service.ResetPassword(context.Background(), token, validTestPassword))

	stored := users.stored("user::one")
	assert.True(t, comparePassword(stored.PasswordHash, validTestPassword))
	assert.Empty(t, stored.PasswordResetTokenHash)
	assert.Nil(t, stored.PasswordResetExpiresAt)
	assert.Zero(t, stored.FailedAttempts)
	assert.Nil(t, stored.LockedUntil)
	assert.NotNil(t, stored.EmailVerifiedAt)
	sessions.AssertNumberOfCalls(t, "RevokeAllByUser", 2)
	sessions.AssertNotCalled(t, "Create", mock.Anything, mock.Anything)

	_, err := service.Login(context.Background(), "son@example.com", oldTestPassword)
	assert.ErrorIs(t, err, ErrInvalidCredentials)
	_, err = service.Login(context.Background(), "son@example.com", validTestPassword)
	assert.NoError(t, err)
	assert.ErrorIs(t, service.ResetPassword(context.Background(), token, "Another-Password-42!"), ErrInvalidPasswordReset, "single use")

	raw, _ := json.Marshal(log.entries)
	assert.Contains(t, string(raw), audit.ActionPasswordResetRequested)
	assert.Contains(t, string(raw), `"`+audit.ActionPasswordReset+`"`)
	assert.NotContains(t, string(raw), "example.com")
	assert.NotContains(t, string(raw), token)
}

func TestPasswordResetRequestNeverRevealsAccounts(t *testing.T) {
	pending := User{ID: "user::pending", Type: "user", Email: "pending@example.com", InvitationTokenHash: "hash"}
	cases := map[string]struct {
		email string
		setup func(*memoryUsers, *outbox)
	}{
		"unknown":       {"nobody@example.com", func(*memoryUsers, *outbox) {}},
		"pending":       {"pending@example.com", func(*memoryUsers, *outbox) {}},
		"mail failure":  {"son@example.com", func(_ *memoryUsers, mails *outbox) { mails.err = errors.New("smtp down") }},
		"store failure": {"son@example.com", func(users *memoryUsers, _ *outbox) { users.findErr = errors.New("couchdb down") }},
		"conflict":      {"son@example.com", func(users *memoryUsers, _ *outbox) { users.beforeUpdate = func(*User) {} }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			users, mails := newMemoryUsers(activeUser(t), pending), &outbox{}
			tc.setup(users, mails)

			err := newResetService(users, mails, nil, nil).RequestPasswordReset(context.Background(), tc.email)

			assert.NoError(t, err)
			if name != "mail failure" {
				assert.Empty(t, mails.sent)
			}
		})
	}
}

func TestPasswordResetRequestRunsInBackgroundAfterRequestEnds(t *testing.T) {
	users, mails := newMemoryUsers(activeUser(t)), &outbox{}
	service := newResetService(users, mails, nil, nil)
	var task func()
	service.runAsync = func(queued func()) { task = queued }
	ctx, cancel := context.WithCancel(context.Background())

	require.NoError(t, service.RequestPasswordReset(ctx, "son@example.com"))
	assert.Empty(t, mails.sent, "the answer does not wait for the delivery")
	cancel()
	task()

	assert.Len(t, mails.sent, 1)
}

func TestPasswordResetRequestValidation(t *testing.T) {
	var validationError *ValidationError
	err := newResetService(newMemoryUsers(), &outbox{}, nil, nil).RequestPasswordReset(context.Background(), "invalid")
	assert.ErrorAs(t, err, &validationError)

	err = newResetService(newMemoryUsers(), nil, nil, nil).RequestPasswordReset(context.Background(), "son@example.com")
	assert.ErrorIs(t, err, ErrEmailUnavailable)
}

func TestPasswordResetRequestIsThrottledPerAccount(t *testing.T) {
	users, mails := newMemoryUsers(activeUser(t)), &outbox{}
	service := newResetService(users, mails, acceptingSessions(), nil)

	require.NoError(t, service.RequestPasswordReset(context.Background(), "son@example.com"))
	require.NoError(t, service.RequestPasswordReset(context.Background(), "son@example.com"))
	require.Len(t, mails.sent, 1)
	first := mails.lastToken(t)

	// More than a minute later the new link replaces the first one.
	aged := users.stored("user::one")
	expiresAt := time.Now().UTC().Add(passwordResetTTL - passwordResetCooldown - time.Second)
	aged.PasswordResetExpiresAt = &expiresAt
	users.users["user::one"] = aged
	require.NoError(t, service.RequestPasswordReset(context.Background(), "son@example.com"))
	require.Len(t, mails.sent, 2)
	assert.ErrorIs(t, service.ResetPassword(context.Background(), first, validTestPassword), ErrInvalidPasswordReset)
	assert.NoError(t, service.ResetPassword(context.Background(), mails.lastToken(t), validTestPassword))
}

func TestResetPasswordKeepsTokenWhenPasswordIsWeak(t *testing.T) {
	users, mails := newMemoryUsers(activeUser(t)), &outbox{}
	service := newResetService(users, mails, acceptingSessions(), nil)
	require.NoError(t, service.RequestPasswordReset(context.Background(), "son@example.com"))

	var validationError *ValidationError
	require.ErrorAs(t, service.ResetPassword(context.Background(), mails.lastToken(t), "weak"), &validationError)
	assert.NoError(t, service.ResetPassword(context.Background(), mails.lastToken(t), validTestPassword))
}

func TestResetPasswordRejectsBadTokens(t *testing.T) {
	users, mails := newMemoryUsers(activeUser(t)), &outbox{}
	sessions := acceptingSessions()
	service := newResetService(users, mails, sessions, nil)
	require.NoError(t, service.RequestPasswordReset(context.Background(), "son@example.com"))
	forged, err := newAccountToken("user::one")
	require.NoError(t, err)
	unknown, err := newAccountToken("user::unknown")
	require.NoError(t, err)

	for name, token := range map[string]string{"empty": "", "forged": forged, "unknown account": unknown, "no secret": "user::one."} {
		assert.ErrorIs(t, service.ResetPassword(context.Background(), token, validTestPassword), ErrInvalidPasswordReset, name)
	}
	expired := users.stored("user::one")
	past := time.Now().Add(-time.Second)
	expired.PasswordResetExpiresAt = &past
	users.users["user::one"] = expired
	assert.ErrorIs(t, service.ResetPassword(context.Background(), mails.lastToken(t), validTestPassword), ErrInvalidPasswordReset, "expired")
	sessions.AssertNotCalled(t, "RevokeAllByUser", mock.Anything, mock.Anything, mock.Anything)
}

func TestInvitationAndResetTokensAreNotInterchangeable(t *testing.T) {
	users, mails := newMemoryUsers(activeUser(t)), &outbox{}
	service := newResetService(users, mails, acceptingSessions(), nil)
	service.invitationMailer = mails
	require.NoError(t, service.RequestPasswordReset(context.Background(), "son@example.com"))
	_, err := service.AcceptInvitation(context.Background(), mails.lastToken(t), validTestPassword)
	assert.ErrorIs(t, err, ErrInvalidInvitation)

	invite(t, service, InviteInput{Email: "new@example.com", Role: RoleSon})
	assert.ErrorIs(t, service.ResetPassword(context.Background(), mails.lastToken(t), validTestPassword), ErrInvalidPasswordReset)
}

func TestResetPasswordHandlesConcurrentChanges(t *testing.T) {
	request := func(t *testing.T) (*memoryUsers, *Service, string) {
		users, mails := newMemoryUsers(activeUser(t)), &outbox{}
		service := newResetService(users, mails, acceptingSessions(), nil)
		require.NoError(t, service.RequestPasswordReset(context.Background(), "son@example.com"))
		return users, service, mails.lastToken(t)
	}
	t.Run("retries after a failed login was recorded", func(t *testing.T) {
		users, service, token := request(t)
		users.beforeUpdate = func(stored *User) { stored.FailedAttempts++ }

		require.NoError(t, service.ResetPassword(context.Background(), token, validTestPassword))
		assert.Zero(t, users.stored("user::one").FailedAttempts)
	})
	t.Run("never consumes a token twice", func(t *testing.T) {
		users, service, token := request(t)
		users.beforeUpdate = func(stored *User) { stored.PasswordHash, stored.PasswordResetTokenHash = "other", "" }

		assert.ErrorIs(t, service.ResetPassword(context.Background(), token, validTestPassword), ErrInvalidPasswordReset)
		assert.Equal(t, "other", users.stored("user::one").PasswordHash)
	})
}

func TestResetPasswordSessionRevocation(t *testing.T) {
	setup := func(t *testing.T, results ...error) (*memoryUsers, *Service, *outbox) {
		users, mails, sessions := newMemoryUsers(activeUser(t)), &outbox{}, new(mockSessionRepo)
		for _, result := range results {
			sessions.On("RevokeAllByUser", mock.Anything, "user::one", mock.Anything).Return(result).Once()
		}
		service := newResetService(users, mails, sessions, nil)
		require.NoError(t, service.RequestPasswordReset(context.Background(), "son@example.com"))
		return users, service, mails
	}
	t.Run("retries a session conflict", func(t *testing.T) {
		_, service, mails := setup(t, ErrInvalidRefresh, nil, nil)

		assert.NoError(t, service.ResetPassword(context.Background(), mails.lastToken(t), validTestPassword))
	})
	t.Run("keeps the link when sessions cannot be revoked", func(t *testing.T) {
		users, service, mails := setup(t, ErrInvalidRefresh, ErrInvalidRefresh, ErrInvalidRefresh, nil, nil)

		err := service.ResetPassword(context.Background(), mails.lastToken(t), validTestPassword)
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrInvalidRefresh, "must not look like a refresh token error")
		stored := users.stored("user::one")
		assert.True(t, comparePassword(stored.PasswordHash, oldTestPassword))
		assert.NoError(t, service.ResetPassword(context.Background(), mails.lastToken(t), validTestPassword))
	})
}

func TestPasswordResetHandlers(t *testing.T) {
	users, mails := newMemoryUsers(activeUser(t)), &outbox{}
	handler := NewHandler(newResetService(users, mails, acceptingSessions(), nil))
	app := fiber.New()
	app.Post("/forgot-password", handler.ForgotPassword)
	app.Post("/reset-password", handler.ResetPassword)
	check := func(path, body string, wantStatus int, wantCode string) {
		t.Helper()
		status, code := sendJSON(t, app, path, body, "")
		assert.Equal(t, wantStatus, status, body)
		assert.Equal(t, wantCode, code, body)
	}

	check("/forgot-password", `{}`, 400, "VALIDATION_ERROR")
	check("/forgot-password", `{"email":"invalid"}`, 400, "VALIDATION_ERROR")
	check("/forgot-password", `{"email":"nobody@example.com"}`, 202, "")
	check("/forgot-password", `{"email":"son@example.com"}`, 202, "")
	check("/reset-password", `{"password":"x"}`, 400, "VALIDATION_ERROR")
	check("/reset-password", `{"token":"bad","password":"`+validTestPassword+`"}`, 400, "INVALID_RESET_TOKEN")
	token := mails.lastToken(t)
	check("/reset-password", `{"token":"`+token+`","password":"weak"}`, 400, "VALIDATION_ERROR")
	check("/reset-password", `{"token":"`+token+`","password":"`+validTestPassword+`"}`, 204, "")
	check("/reset-password", `{"token":"`+token+`","password":"`+validTestPassword+`"}`, 400, "INVALID_RESET_TOKEN")
}

func TestForgotPasswordHandlerReportsMissingConfiguration(t *testing.T) {
	app := fiber.New()
	app.Post("/forgot-password", NewHandler(newResetService(newMemoryUsers(), nil, nil, nil)).ForgotPassword)

	status, code := sendJSON(t, app, "/forgot-password", `{"email":"son@example.com"}`, "")

	assert.Equal(t, 503, status)
	assert.Equal(t, "EMAIL_UNAVAILABLE", code)
}

func TestSMTPMailerValidatesPasswordResetPage(t *testing.T) {
	cfg := SMTPConfig{Host: "smtp.example.com", Port: 587, From: "noreply@example.com", PasswordResetURL: "http://app.example.com/reset"}
	_, err := NewSMTPMailer(cfg)
	assert.ErrorContains(t, err, "HTTPS")

	cfg.PasswordResetURL = "https://app.example.com/reset"
	_, err = NewSMTPMailer(cfg)
	assert.NoError(t, err)
}
