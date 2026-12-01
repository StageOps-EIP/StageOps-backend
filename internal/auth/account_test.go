package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/stageops/backend/internal/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func (m *mockAuthService) SetUserActive(ctx context.Context, targetID string, active bool, authorID, authorRole string) (*UserPublic, error) {
	args := m.Called(ctx, targetID, active, authorID, authorRole)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*UserPublic), args.Error(1)
}

func (m *mockAuthService) ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) (*TokenPair, error) {
	args := m.Called(ctx, userID, currentPassword, newPassword)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*TokenPair), args.Error(1)
}

func account(id, role string) User {
	return User{
		ID: id, Type: "user", Email: strings.TrimPrefix(id, "user::") + "@example.com", TheatreID: "theatre::one",
		Role: role, AssignedModules: []string{}, PasswordHash: "stored-hash",
	}
}

func permissiveSessions() *mockSessionRepo {
	sessions := new(mockSessionRepo)
	sessions.On("RevokeAllByUser", mock.Anything, mock.Anything, mock.Anything).Return(nil)
	sessions.On("Create", mock.Anything, mock.Anything).Return(nil)
	return sessions
}

// --- Last RG ---

func TestLastActiveRGIsProtected(t *testing.T) {
	disabledAt := time.Now()
	disabled, pending, unverified, foreign := account("user::rg2", RoleRG), account("user::rg2", RoleRG), account("user::rg2", RoleRG), account("user::rg2", RoleRG)
	disabled.DisabledAt = &disabledAt
	pending.PasswordHash = ""
	unverified.EmailVerificationRequired = true
	foreign.TheatreID = "theatre::two"
	cases := map[string]struct {
		other User
		want  error
	}{
		"another RG":      {account("user::rg2", RoleRG), nil},
		"technician only": {account("user::son", RoleSon), ErrLastRG},
		"disabled RG":     {disabled, ErrLastRG},
		"invited RG":      {pending, ErrLastRG},
		"unverified RG":   {unverified, ErrLastRG},
		"foreign RG":      {foreign, ErrLastRG},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			users := newMemoryUsers(account("user::rg1", RoleRG), tc.other)
			service := newResetService(users, nil, permissiveSessions(), nil)

			_, err := service.UpdateUserRole(rgContext("theatre::one"), "user::rg1", RoleSon, "user::rg1", RoleRG)
			assert.ErrorIs(t, err, tc.want, "demotion")
			wantRole := RoleRG
			if tc.want == nil {
				wantRole = RoleSon
			}
			assert.Equal(t, wantRole, users.stored("user::rg1").Role)

			users = newMemoryUsers(account("user::rg1", RoleRG), tc.other)
			service = newResetService(users, nil, permissiveSessions(), nil)
			_, err = service.SetUserActive(rgContext("theatre::one"), "user::rg1", false, "user::author", RoleRG)
			assert.ErrorIs(t, err, tc.want, "deactivation")
			assert.Equal(t, tc.want != nil, users.stored("user::rg1").DisabledAt == nil)
		})
	}
}

func TestLastRGCheckReadsEveryPage(t *testing.T) {
	users := newMemoryUsers(account("user::0-rg", RoleRG), account("user::z-rg", RoleRG))
	for i := range MaxUserPageSize + 5 {
		user := account(fmt.Sprintf("user::m-%04d", i), RoleSon)
		users.users[user.ID] = user
	}
	service := newResetService(users, nil, permissiveSessions(), nil)

	_, err := service.UpdateUserRole(rgContext("theatre::one"), "user::0-rg", RoleSon, "user::author", RoleRG)
	assert.NoError(t, err, "the other RG is on the second page")
	_, err = service.UpdateUserRole(rgContext("theatre::one"), "user::z-rg", RoleSon, "user::author", RoleRG)
	assert.ErrorIs(t, err, ErrLastRG)
}

func TestLastRGCheckFailsClosed(t *testing.T) {
	users := newMemoryUsers(account("user::rg1", RoleRG))
	user := users.stored("user::rg1")
	users.findErr = errors.New("couchdb down")

	assert.Error(t, newResetService(users, nil, nil, nil).requireAnotherRG(context.Background(), &user))
}

func TestSimultaneousDemotionsKeepOneRG(t *testing.T) {
	users := newMemoryUsers(account("user::rg1", RoleRG), account("user::rg2", RoleRG))
	service := newResetService(users, nil, permissiveSessions(), nil)
	results := make(chan error, 2)
	var waitGroup sync.WaitGroup
	waitGroup.Go(func() {
		_, err := service.UpdateUserRole(rgContext("theatre::one"), "user::rg1", RoleSon, "user::rg2", RoleRG)
		results <- err
	})
	waitGroup.Go(func() {
		_, err := service.SetUserActive(rgContext("theatre::one"), "user::rg2", false, "user::rg1", RoleRG)
		results <- err
	})
	waitGroup.Wait()
	close(results)

	refused := 0
	for err := range results {
		if err != nil {
			assert.ErrorIs(t, err, ErrLastRG)
			refused++
		}
	}
	assert.Equal(t, 1, refused)
}

// --- Deactivation ---

func TestDeactivatedAccountLosesEveryAccess(t *testing.T) {
	user := activeUser(t)
	user.FailedAttempts, user.LockedUntil = 0, nil
	users, mails, log, sessions := newMemoryUsers(user), &outbox{}, &auditLog{}, permissiveSessions()
	service := newResetService(users, mails, sessions, log)
	require.NoError(t, service.RequestPasswordReset(context.Background(), user.Email))
	resetToken := mails.lastToken(t)
	refreshToken, err := newSessionRefreshToken("session::7b0c6f2e-3c0e-4f39-9c43-0a5f0c1f0a11")
	require.NoError(t, err)
	sessions.On("FindByID", mock.Anything, mock.Anything).Return(&Session{
		ID: "session::7b0c6f2e-3c0e-4f39-9c43-0a5f0c1f0a11", UserID: user.ID, TheatreID: user.TheatreID,
		RefreshTokenHash: hashRefreshToken(refreshToken), ExpiresAt: time.Now().Add(time.Hour),
	}, nil)

	result, err := service.SetUserActive(rgContext("theatre::one"), user.ID, false, "user::rg", RoleRG)

	require.NoError(t, err)
	assert.NotNil(t, result.DisabledAt)
	sessions.AssertNumberOfCalls(t, "RevokeAllByUser", 1)
	last := log.entries[len(log.entries)-1]
	assert.Equal(t, audit.ActionUserDeactivated, last.Action)
	assert.Equal(t, "user::rg", last.AuthorID)

	_, err = service.Login(context.Background(), user.Email, oldTestPassword)
	assert.ErrorIs(t, err, ErrAccountDisabled)
	_, err = service.Login(context.Background(), user.Email, "Wrong-Password-42!")
	assert.ErrorIs(t, err, ErrInvalidCredentials, "the state is only told to whoever knows the password")
	_, err = service.Refresh(context.Background(), refreshToken)
	assert.ErrorIs(t, err, ErrInvalidRefresh)
	assert.ErrorIs(t, service.ResetPassword(context.Background(), resetToken, validTestPassword), ErrInvalidPasswordReset)
	require.NoError(t, service.RequestPasswordReset(context.Background(), user.Email))
	assert.Len(t, mails.sent, 1, "no new link")
	_, err = service.ChangePassword(context.Background(), user.ID, oldTestPassword, validTestPassword)
	assert.Error(t, err)

	result, err = service.SetUserActive(rgContext("theatre::one"), user.ID, true, "user::rg", RoleRG)
	require.NoError(t, err)
	assert.Nil(t, result.DisabledAt)
	assert.Equal(t, audit.ActionUserReactivated, log.entries[len(log.entries)-1].Action)
	_, err = service.Login(context.Background(), user.Email, oldTestPassword)
	assert.NoError(t, err)
}

func TestDeactivationSuspendsPendingLinks(t *testing.T) {
	users, mails := newMemoryUsers(), &outbox{}
	service := newResetService(users, nil, permissiveSessions(), nil)
	service.invitationMailer = mails
	invited := invite(t, service, InviteInput{Email: "son@example.com", Role: RoleSon})
	setActive := func(active bool) *UserPublic {
		user, err := service.SetUserActive(rgContext("theatre::one"), invited.ID, active, "user::rg", RoleRG)
		require.NoError(t, err)
		return user
	}

	assert.False(t, setActive(false).InvitationPending)
	_, err := service.AcceptInvitation(context.Background(), mails.lastToken(t), validTestPassword)
	assert.ErrorIs(t, err, ErrInvalidInvitation)
	_, err = service.ResendInvitation(rgContext("theatre::one"), invited.ID, "user::rg", RoleRG)
	assert.ErrorIs(t, err, ErrInvitationNotPending)

	assert.True(t, setActive(true).InvitationPending)
	_, err = service.AcceptInvitation(context.Background(), mails.lastToken(t), validTestPassword)
	assert.NoError(t, err)
}

func TestDeactivationBlocksEmailVerification(t *testing.T) {
	token := strings.Repeat("v", 40)
	expiresAt, disabledAt := time.Now().Add(time.Hour), time.Now()
	user := account("user::one", RoleSon)
	user.EmailVerificationRequired, user.DisabledAt = true, &disabledAt
	user.VerificationTokenHash, user.VerificationExpiresAt = hashRefreshToken(token), &expiresAt

	_, err := newResetService(newMemoryUsers(user), nil, permissiveSessions(), nil).VerifyEmail(context.Background(), token)

	assert.ErrorIs(t, err, ErrInvalidVerification)
}

func TestSetUserActiveIsIdempotentAndScoped(t *testing.T) {
	foreign := account("user::foreign", RoleSon)
	foreign.TheatreID = "theatre::two"
	users, log, sessions := newMemoryUsers(account("user::son", RoleSon), foreign), &auditLog{}, permissiveSessions()
	service := newResetService(users, nil, sessions, log)

	for range 2 {
		_, err := service.SetUserActive(rgContext("theatre::one"), "user::son", false, "user::rg", RoleRG)
		require.NoError(t, err)
	}
	assert.Len(t, log.entries, 1)
	sessions.AssertNumberOfCalls(t, "RevokeAllByUser", 2)

	for id, want := range map[string]error{"user::foreign": ErrForbidden, "user::missing": ErrUserNotFound, "user::rg": ErrSelfDeactivation} {
		_, err := service.SetUserActive(rgContext("theatre::one"), id, false, "user::rg", RoleRG)
		assert.ErrorIs(t, err, want, id)
	}
	assert.Nil(t, users.stored("user::foreign").DisabledAt)
}

func TestDeactivationReportsConflictsAndSessionFailures(t *testing.T) {
	users := newMemoryUsers(account("user::son", RoleSon))
	users.beforeUpdate = func(*User) {}
	_, err := newResetService(users, nil, permissiveSessions(), nil).SetUserActive(rgContext("theatre::one"), "user::son", false, "user::rg", RoleRG)
	assert.ErrorIs(t, err, ErrUserConflict)

	sessions := new(mockSessionRepo)
	sessions.On("RevokeAllByUser", mock.Anything, mock.Anything, mock.Anything).Return(errors.New("couchdb down"))
	users = newMemoryUsers(account("user::son", RoleSon))
	_, err = newResetService(users, nil, sessions, nil).SetUserActive(rgContext("theatre::one"), "user::son", false, "user::rg", RoleRG)
	assert.Error(t, err)
	assert.NotNil(t, users.stored("user::son").DisabledAt, "access is closed even if revocation must be retried")
}

func TestJWTMiddlewareRejectsDeactivatedUser(t *testing.T) {
	disabledAt := time.Now()
	user := account("user::son", RoleSon)
	user.DisabledAt = &disabledAt
	app := fiber.New()
	app.Get("/", JWTMiddleware("test-secret", userAccessReaderStub{user: &user}), func(c *fiber.Ctx) error { return c.SendStatus(http.StatusOK) })
	token, err := generateToken("user::son", "son@example.com", RoleSon, "test-secret")
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)

	response, err := app.Test(req)

	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, response.StatusCode)
}

// --- Password change ---

func TestChangePasswordReplacesPasswordAndSessions(t *testing.T) {
	user := activeUser(t)
	user.LockedUntil = nil
	expiresAt := time.Now().Add(time.Minute)
	user.PasswordResetTokenHash, user.PasswordResetExpiresAt = "pending", &expiresAt
	users, log, sessions := newMemoryUsers(user), &auditLog{}, permissiveSessions()
	service := newResetService(users, nil, sessions, log)

	tokens, err := service.ChangePassword(context.Background(), user.ID, oldTestPassword, validTestPassword)

	require.NoError(t, err)
	assert.NotEmpty(t, tokens.AccessToken)
	assert.NotEmpty(t, tokens.RefreshToken)
	stored := users.stored(user.ID)
	assert.True(t, comparePassword(stored.PasswordHash, validTestPassword))
	assert.Empty(t, stored.PasswordResetTokenHash, "an earlier reset link no longer works")
	assert.Zero(t, stored.FailedAttempts)
	sessions.AssertNumberOfCalls(t, "RevokeAllByUser", 2)
	require.Len(t, log.entries, 1)
	assert.Equal(t, audit.ActionPasswordChanged, log.entries[0].Action)
	raw, _ := json.Marshal(log.entries)
	assert.NotContains(t, string(raw), "Password-42")
}

func TestChangePasswordRejectsInvalidRequests(t *testing.T) {
	user := activeUser(t)
	user.FailedAttempts, user.LockedUntil = 3, nil
	users, sessions := newMemoryUsers(user), permissiveSessions()
	service := newResetService(users, nil, sessions, nil)

	for name, next := range map[string]string{"weak": "weak", "unchanged": oldTestPassword} {
		_, err := service.ChangePassword(context.Background(), user.ID, oldTestPassword, next)
		var validationError *ValidationError
		assert.ErrorAs(t, err, &validationError, name)
	}
	_, err := service.ChangePassword(context.Background(), user.ID, "Wrong-Password-42!", validTestPassword)
	assert.ErrorIs(t, err, ErrInvalidCurrentPassword)
	assert.Equal(t, 4, users.stored(user.ID).FailedAttempts)
	_, err = service.ChangePassword(context.Background(), user.ID, "Wrong-Password-42!", validTestPassword)
	assert.ErrorIs(t, err, ErrInvalidCurrentPassword)
	_, err = service.ChangePassword(context.Background(), user.ID, oldTestPassword, validTestPassword)
	assert.ErrorIs(t, err, ErrAccountLocked, "guessing locks the account, as for a login")
	_, err = service.ChangePassword(context.Background(), "user::missing", oldTestPassword, validTestPassword)
	assert.ErrorIs(t, err, ErrUserNotFound)
	sessions.AssertNotCalled(t, "RevokeAllByUser", mock.Anything, mock.Anything, mock.Anything)
	assert.True(t, comparePassword(users.stored(user.ID).PasswordHash, oldTestPassword))
}

func TestChangePasswordDoesNotOverwriteConcurrentChange(t *testing.T) {
	user := activeUser(t)
	user.FailedAttempts, user.LockedUntil = 0, nil
	users := newMemoryUsers(user)
	users.beforeUpdate = func(stored *User) { stored.PasswordHash = "reset-meanwhile" }

	_, err := newResetService(users, nil, permissiveSessions(), nil).ChangePassword(context.Background(), user.ID, oldTestPassword, validTestPassword)

	assert.ErrorIs(t, err, ErrInvalidCurrentPassword)
	assert.Equal(t, "reset-meanwhile", users.stored(user.ID).PasswordHash)
}

// --- Handlers ---

func TestAccountHandlers(t *testing.T) {
	user := activeUser(t)
	user.FailedAttempts, user.LockedUntil = 0, nil
	users := newMemoryUsers(user, account("user::rg", RoleRG))
	handler := NewHandler(newResetService(users, nil, permissiveSessions(), nil))
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		c.Locals("user_id", c.Get("X-Test-User"))
		c.Locals("role", c.Get("X-Test-Role"))
		c.SetUserContext(rgContext("theatre::one"))
		return c.Next()
	})
	app.Patch("/users/:id/status", RequireRole(RoleRG), handler.SetUserActive)
	app.Patch("/users/:id/role", RequireRole(RoleRG), handler.UpdateUserRole)
	app.Patch("/change-password", handler.ChangePassword)
	check := func(path, author, role, body string, wantStatus int, wantCode string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPatch, path, strings.NewReader(body))
		req.Header.Set("X-Test-User", author)
		req.Header.Set("X-Test-Role", role)
		response, err := app.Test(req, -1)
		require.NoError(t, err)
		defer response.Body.Close()
		var payload struct{ Error struct{ Code string } }
		_ = json.NewDecoder(response.Body).Decode(&payload)
		assert.Equal(t, wantStatus, response.StatusCode, path+body)
		assert.Equal(t, wantCode, payload.Error.Code, path+body)
	}

	check("/users/user::one/status", "user::son", RoleSon, `{"active":false}`, 403, "FORBIDDEN")
	check("/users/user::one/status", "user::rg", RoleRG, `{}`, 400, "VALIDATION_ERROR")
	check("/users/user::one/status", "user::rg", RoleRG, `{"active":"no"}`, 400, "VALIDATION_ERROR")
	check("/users/user::rg/status", "user::rg", RoleRG, `{"active":false}`, 409, "SELF_DEACTIVATION")
	check("/users/user::rg/status", "user::other", RoleRG, `{"active":false}`, 409, "LAST_RG")
	check("/users/user::rg/role", "user::rg", RoleRG, `{"role":"son"}`, 409, "LAST_RG")
	check("/change-password", "user::one", RoleSon, `{"new_password":"x"}`, 400, "VALIDATION_ERROR")
	check("/change-password", "user::one", RoleSon, `{"current_password":"bad","new_password":"`+validTestPassword+`"}`, 400, "INVALID_CURRENT_PASSWORD")
	check("/change-password", "user::one", RoleSon, `{"current_password":"`+oldTestPassword+`","new_password":"`+validTestPassword+`"}`, 200, "")
	check("/users/user::one/status", "user::rg", RoleRG, `{"active":false}`, 200, "")
	check("/users/user::one/status", "user::rg", RoleRG, `{"active":true}`, 200, "")
}

func TestLoginHandlerReportsDisabledAccount(t *testing.T) {
	service := new(mockAuthService)
	service.On("Login", mock.Anything, mock.Anything, mock.Anything).Return(nil, ErrAccountDisabled)
	app := newTestApp(service, "test-secret")

	response := postJSON(app, "/api/auth/login", map[string]string{"email": "a@example.com", "password": "x"})

	assert.Equal(t, http.StatusForbidden, response.StatusCode)
}
