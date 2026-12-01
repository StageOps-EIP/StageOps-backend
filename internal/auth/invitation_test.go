package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/stageops/backend/internal/audit"
	"github.com/stageops/backend/internal/tenant"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const validTestPassword = "Chosen-Password-42!"

func (m *mockAuthService) InviteUser(ctx context.Context, input InviteInput, authorID, authorRole string) (*UserPublic, error) {
	args := m.Called(ctx, input, authorID, authorRole)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*UserPublic), args.Error(1)
}

func (m *mockAuthService) ResendInvitation(ctx context.Context, targetID, authorID, authorRole string) (*UserPublic, error) {
	args := m.Called(ctx, targetID, authorID, authorRole)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*UserPublic), args.Error(1)
}

func (m *mockAuthService) AcceptInvitation(ctx context.Context, token, password string) (*TokenPair, error) {
	args := m.Called(ctx, token, password)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*TokenPair), args.Error(1)
}

// memoryUsers is a small in-memory user store. beforeUpdate lets a test change
// a stored account between a read and a write; it then reports a conflict.
type memoryUsers struct {
	mu           sync.Mutex
	users        map[string]User
	beforeUpdate func(stored *User)
	findErr      error
}

func newMemoryUsers(users ...User) *memoryUsers {
	store := &memoryUsers{users: map[string]User{}}
	for _, user := range users {
		store.users[user.ID] = user
	}
	return store
}

func (m *memoryUsers) find(match func(User) bool) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.findErr != nil {
		return nil, m.findErr
	}
	for _, user := range m.users {
		if match(user) {
			copy := user
			return &copy, nil
		}
	}
	return nil, ErrUserNotFound
}

func (m *memoryUsers) FindByEmail(_ context.Context, email string) (*User, error) {
	return m.find(func(user User) bool { return user.Email == email })
}

func (m *memoryUsers) FindByVerificationHash(_ context.Context, hash string) (*User, error) {
	return m.find(func(user User) bool { return user.VerificationTokenHash == hash })
}

func (m *memoryUsers) FindByID(_ context.Context, id string) (*User, error) {
	return m.find(func(user User) bool { return user.ID == id })
}

func (m *memoryUsers) FindByRole(_ context.Context, role string) (*User, error) {
	return m.find(func(user User) bool { return user.Role == role })
}

func (m *memoryUsers) ListByTheatre(_ context.Context, theatreID string, limit, offset int) ([]User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.findErr != nil {
		return nil, m.findErr
	}
	result := []User{}
	for _, user := range m.users {
		if user.TheatreID == theatreID {
			result = append(result, user)
		}
	}
	slices.SortFunc(result, func(a, b User) int { return strings.Compare(a.ID, b.ID) })
	result = result[min(offset, len(result)):]
	return result[:min(limit, len(result))], nil
}

// ageInvitation makes the last invitation older than the resend cooldown.
func (m *memoryUsers) ageInvitation(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	user := m.users[id]
	expiresAt := user.InvitationExpiresAt.Add(-invitationCooldown - time.Second)
	user.InvitationExpiresAt = &expiresAt
	m.users[id] = user
}

func (m *memoryUsers) Create(_ context.Context, user *User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.users[user.ID]; exists {
		return ErrEmailAlreadyExists
	}
	m.users[user.ID] = *user
	return nil
}

func (m *memoryUsers) UpdateUser(_ context.Context, user *User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.beforeUpdate != nil {
		stored := m.users[user.ID]
		m.beforeUpdate(&stored)
		m.beforeUpdate = nil
		m.users[user.ID] = stored
		return ErrUserConflict
	}
	m.users[user.ID] = *user
	return nil
}

func (m *memoryUsers) stored(id string) User {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.users[id]
}

// outbox records the links that would have been emailed.
type outbox struct {
	mu   sync.Mutex
	sent []struct{ to, token string }
	err  error
}

func (o *outbox) SendInvitation(_ context.Context, to, token string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sent = append(o.sent, struct{ to, token string }{to, token})
	return o.err
}

func (o *outbox) lastToken(t *testing.T) string {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	require.NotEmpty(t, o.sent)
	return o.sent[len(o.sent)-1].token
}

type auditLog struct{ entries []audit.AuditEntry }

func (l *auditLog) Log(_ context.Context, entry audit.AuditEntry) error {
	l.entries = append(l.entries, entry)
	return nil
}

func newInvitationService(users UserRepository, mailer InvitationMailer, log audit.Repository) *Service {
	return NewServiceWithConfig(users, log, ServiceConfig{
		JWT:          JWTConfig{Secret: "test-secret", Issuer: "test", Audience: "clients", TTL: 15 * time.Minute},
		UserIDSecret: "user-id-secret", RegistrationTheatreID: "theatre-default",
		InvitationMailer: mailer,
	})
}

func rgContext(theatreID string) context.Context {
	return tenant.WithTheatreID(context.Background(), theatreID)
}

func invite(t *testing.T, service *Service, input InviteInput) *UserPublic {
	t.Helper()
	user, err := service.InviteUser(rgContext("theatre::one"), input, "user::rg", RoleRG)
	require.NoError(t, err)
	return user
}

func TestInviteUserCreatesPendingAccountInCallerTheatre(t *testing.T) {
	users, mails, log := newMemoryUsers(), &outbox{}, &auditLog{}

	user := invite(t, newInvitationService(users, mails, log), InviteInput{Email: " Son@Example.com ", Role: RoleSon})

	stored := users.stored(user.ID)
	assert.Equal(t, "son@example.com", stored.Email)
	assert.Equal(t, "theatre::one", stored.TheatreID, "the theatre comes from the caller, not from the default")
	assert.Equal(t, []string{RoleSon}, stored.AssignedModules)
	assert.Empty(t, stored.PasswordHash)
	assert.True(t, user.InvitationPending)
	token := mails.lastToken(t)
	assert.Equal(t, hashRefreshToken(token), stored.InvitationTokenHash)
	require.Len(t, log.entries, 1)
	assert.Equal(t, audit.ActionUserInvited, log.entries[0].Action)
	assert.Equal(t, "user::rg", log.entries[0].AuthorID)
	raw, _ := json.Marshal(log.entries[0])
	assert.NotContains(t, string(raw), "example.com")
	assert.NotContains(t, string(raw), token)
}

func TestInviteUserResolvesModules(t *testing.T) {
	cases := map[string]struct {
		input InviteInput
		want  []string
	}{
		"rg has none by default": {InviteInput{Role: RoleRG}, []string{}},
		"explicit list":          {InviteInput{Role: RoleSon, AssignedModules: []string{"audio", "lighting", "son"}}, []string{RoleSon, RoleLumiere}},
		"explicit empty list":    {InviteInput{Role: RoleSon, AssignedModules: []string{}}, []string{}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tc.input.Email = "user@example.com"

			user := invite(t, newInvitationService(newMemoryUsers(), &outbox{}, nil), tc.input)

			assert.Equal(t, tc.want, user.AssignedModules)
		})
	}
}

func TestInviteUserRejectsInvalidInput(t *testing.T) {
	cases := map[string]InviteInput{
		"email":          {Email: "not-an-email", Role: RoleSon},
		"header in mail": {Email: "a@example.com\r\nBcc: b@example.com", Role: RoleSon},
		"missing role":   {Email: "a@example.com"},
		"unknown role":   {Email: "a@example.com", Role: "admin"},
		"unknown module": {Email: "a@example.com", Role: RoleSon, AssignedModules: []string{"video"}},
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			users, mails := newMemoryUsers(), &outbox{}

			_, err := newInvitationService(users, mails, nil).InviteUser(rgContext("theatre::one"), input, "user::rg", RoleRG)

			var validationError *ValidationError
			assert.ErrorAs(t, err, &validationError)
			assert.Empty(t, users.users)
			assert.Empty(t, mails.sent)
		})
	}
}

func TestInviteUserRejectsKnownEmail(t *testing.T) {
	users := newMemoryUsers(User{ID: "user::legacy", Type: "user", Email: "son@example.com", TheatreID: "theatre::two"})

	_, err := newInvitationService(users, &outbox{}, nil).InviteUser(rgContext("theatre::one"), InviteInput{Email: "son@example.com", Role: RoleSon}, "user::rg", RoleRG)

	assert.ErrorIs(t, err, ErrEmailAlreadyExists)
}

func TestInviteUserFailsWithoutSideEffect(t *testing.T) {
	input := InviteInput{Email: "son@example.com", Role: RoleSon}
	users := newMemoryUsers()

	_, err := newInvitationService(users, nil, nil).InviteUser(rgContext("theatre::one"), input, "user::rg", RoleRG)
	assert.ErrorIs(t, err, ErrEmailUnavailable, "no mailer")

	_, err = newInvitationService(users, &outbox{}, nil).InviteUser(context.Background(), input, "user::rg", RoleRG)
	assert.ErrorIs(t, err, ErrForbidden, "no theatre")

	users.findErr = errors.New("couchdb down")
	_, err = newInvitationService(users, &outbox{}, nil).InviteUser(rgContext("theatre::one"), input, "user::rg", RoleRG)
	assert.ErrorContains(t, err, "couchdb down")
	assert.Empty(t, users.users)
}

func TestInvitationCanBeResentAfterMailFailure(t *testing.T) {
	users, mails := newMemoryUsers(), &outbox{err: errors.New("smtp down")}
	service := newInvitationService(users, mails, nil)

	_, err := service.InviteUser(rgContext("theatre::one"), InviteInput{Email: "son@example.com", Role: RoleSon}, "user::rg", RoleRG)
	require.ErrorIs(t, err, ErrEmailUnavailable)
	first := mails.lastToken(t)
	pending, err := users.FindByEmail(context.Background(), "son@example.com")
	require.NoError(t, err)

	mails.err = nil
	_, err = service.ResendInvitation(rgContext("theatre::one"), pending.ID, "user::rg", RoleRG)
	require.ErrorIs(t, err, ErrInvitationTooSoon)
	users.ageInvitation(pending.ID)
	user, err := service.ResendInvitation(rgContext("theatre::one"), pending.ID, "user::rg", RoleRG)
	require.NoError(t, err)
	assert.True(t, user.InvitationPending)

	_, err = service.AcceptInvitation(context.Background(), first, validTestPassword)
	assert.ErrorIs(t, err, ErrInvalidInvitation, "the previous link no longer works")
	_, err = service.AcceptInvitation(context.Background(), mails.lastToken(t), validTestPassword)
	assert.NoError(t, err)
}

func TestResendInvitationRejectsWrongTarget(t *testing.T) {
	users := newMemoryUsers(
		User{ID: "user::active", Type: "user", TheatreID: "theatre::one", PasswordHash: "hash"},
		User{ID: "user::other", Type: "user", TheatreID: "theatre::two", InvitationTokenHash: "hash"},
	)
	service := newInvitationService(users, &outbox{}, nil)
	cases := map[string]error{
		"user::active":  ErrInvitationNotPending,
		"user::other":   ErrForbidden,
		"user::missing": ErrUserNotFound,
	}
	for id, want := range cases {
		_, err := service.ResendInvitation(rgContext("theatre::one"), id, "user::rg", RoleRG)
		assert.ErrorIs(t, err, want, id)
	}
	_, err := newInvitationService(users, nil, nil).ResendInvitation(rgContext("theatre::one"), "user::active", "user::rg", RoleRG)
	assert.ErrorIs(t, err, ErrEmailUnavailable)
}

func TestAcceptInvitationActivatesAccountOnce(t *testing.T) {
	users, mails, log := newMemoryUsers(), &outbox{}, &auditLog{}
	service := newInvitationService(users, mails, log)
	user := invite(t, service, InviteInput{Email: "son@example.com", Role: RoleSon})

	_, err := service.Login(context.Background(), "son@example.com", validTestPassword)
	require.ErrorIs(t, err, ErrInvalidCredentials, "a pending account cannot log in")
	_, err = service.Login(context.Background(), "son@example.com", "StageOps-Dummy-Password-1!")
	require.ErrorIs(t, err, ErrInvalidCredentials, "the timing decoy is not a password")

	tokens, err := service.AcceptInvitation(context.Background(), mails.lastToken(t), validTestPassword)

	require.NoError(t, err)
	claims, err := validateAccessToken(tokens.AccessToken, service.jwtConfig)
	require.NoError(t, err)
	assert.Equal(t, "theatre::one", claims.TheatreID)
	stored := users.stored(user.ID)
	assert.True(t, comparePassword(stored.PasswordHash, validTestPassword))
	assert.NotNil(t, stored.EmailVerifiedAt)
	assert.Empty(t, stored.InvitationTokenHash)
	assert.Nil(t, stored.InvitationExpiresAt)
	assert.Equal(t, audit.ActionInvitationAccepted, log.entries[len(log.entries)-1].Action)

	_, err = service.AcceptInvitation(context.Background(), mails.lastToken(t), "Another-Password-42!")
	assert.ErrorIs(t, err, ErrInvalidInvitation, "single use")
	_, err = service.Login(context.Background(), "son@example.com", validTestPassword)
	assert.NoError(t, err)
}

func TestAcceptInvitationKeepsTokenWhenPasswordIsWeak(t *testing.T) {
	users, mails := newMemoryUsers(), &outbox{}
	service := newInvitationService(users, mails, nil)
	invite(t, service, InviteInput{Email: "son@example.com", Role: RoleSon})

	_, err := service.AcceptInvitation(context.Background(), mails.lastToken(t), "weak")
	var validationError *ValidationError
	require.ErrorAs(t, err, &validationError)

	_, err = service.AcceptInvitation(context.Background(), mails.lastToken(t), validTestPassword)
	assert.NoError(t, err)
}

func TestAcceptInvitationRejectsBadTokens(t *testing.T) {
	users, mails := newMemoryUsers(), &outbox{}
	service := newInvitationService(users, mails, nil)
	user := invite(t, service, InviteInput{Email: "son@example.com", Role: RoleSon})
	forged, err := newAccountToken(user.ID)
	require.NoError(t, err)
	unknown, err := newAccountToken("user::unknown")
	require.NoError(t, err)

	for name, token := range map[string]string{
		"empty": "", "no secret": user.ID, "short secret": user.ID + ".abc",
		"other document": strings.Replace(mails.lastToken(t), "user::", "session::", 1),
		"too long":       user.ID + "." + strings.Repeat("a", 600),
		"forged secret":  forged, "unknown account": unknown,
	} {
		_, err := service.AcceptInvitation(context.Background(), token, validTestPassword)
		assert.ErrorIs(t, err, ErrInvalidInvitation, name)
	}

	expired := users.stored(user.ID)
	past := time.Now().Add(-time.Minute)
	expired.InvitationExpiresAt = &past
	users.users[user.ID] = expired
	_, err = service.AcceptInvitation(context.Background(), mails.lastToken(t), validTestPassword)
	assert.ErrorIs(t, err, ErrInvalidInvitation, "expired")
}

func TestAcceptInvitationHandlesConcurrentChanges(t *testing.T) {
	t.Run("keeps a concurrent role change", func(t *testing.T) {
		users, mails := newMemoryUsers(), &outbox{}
		service := newInvitationService(users, mails, nil)
		user := invite(t, service, InviteInput{Email: "son@example.com", Role: RoleSon})
		users.beforeUpdate = func(stored *User) { stored.Role = RoleLumiere }

		_, err := service.AcceptInvitation(context.Background(), mails.lastToken(t), validTestPassword)

		require.NoError(t, err)
		assert.Equal(t, RoleLumiere, users.stored(user.ID).Role)
	})
	t.Run("never consumes a token twice", func(t *testing.T) {
		users, mails := newMemoryUsers(), &outbox{}
		service := newInvitationService(users, mails, nil)
		user := invite(t, service, InviteInput{Email: "son@example.com", Role: RoleSon})
		users.beforeUpdate = func(stored *User) { stored.PasswordHash, stored.InvitationTokenHash = "other", "" }

		_, err := service.AcceptInvitation(context.Background(), mails.lastToken(t), validTestPassword)

		assert.ErrorIs(t, err, ErrInvalidInvitation)
		assert.Equal(t, "other", users.stored(user.ID).PasswordHash)
	})
}

func TestListUsersReportsPendingInvitations(t *testing.T) {
	users, mails := newMemoryUsers(), &outbox{}
	service := newInvitationService(users, mails, nil)
	invite(t, service, InviteInput{Email: "son@example.com", Role: RoleSon})

	listed, err := service.ListUsers(rgContext("theatre::one"), UserPage{})

	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.True(t, listed[0].InvitationPending)
	raw, _ := json.Marshal(listed)
	assert.NotContains(t, string(raw), "hash")
}

// --- Handlers ---

func invitationApp(service AuthService) *fiber.App {
	app := fiber.New()
	handler := NewHandler(service)
	users := app.Group("/api/users", JWTMiddleware("test-secret"))
	users.Post("/", RequireRole(RoleRG), handler.InviteUser)
	users.Post("/:id/invitation", RequireRole(RoleRG), handler.ResendInvitation)
	app.Post("/api/auth/accept-invitation", handler.AcceptInvitation)
	return app
}

func sendJSON(t *testing.T, app *fiber.App, path, body, role string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if role != "" {
		token, err := generateToken("user::author", "author@example.com", role, "test-secret")
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := app.Test(req, -1)
	require.NoError(t, err)
	defer response.Body.Close()
	var payload struct {
		Error struct{ Code string }
	}
	_ = json.NewDecoder(response.Body).Decode(&payload)
	return response.StatusCode, payload.Error.Code
}

func TestInvitationHandlers(t *testing.T) {
	users, mails := newMemoryUsers(), &outbox{}
	app := invitationApp(newInvitationService(users, mails, nil))
	valid := `{"email":"son@example.com","role":"son"}`

	for name, tc := range map[string]struct {
		body, role string
		status     int
		code       string
	}{
		"anonymous":     {valid, "", 401, "UNAUTHORIZED"},
		"technician":    {valid, RoleSon, 403, "FORBIDDEN"},
		"malformed":     {`{"email":`, RoleRG, 400, "VALIDATION_ERROR"},
		"theatre field": {`{"email":"son@example.com","role":"son","theatre_id":"theatre::two"}`, RoleRG, 400, "VALIDATION_ERROR"},
		"password":      {`{"email":"son@example.com","role":"son","password":"x"}`, RoleRG, 400, "VALIDATION_ERROR"},
		"bad role":      {`{"email":"son@example.com","role":"admin"}`, RoleRG, 400, "VALIDATION_ERROR"},
	} {
		status, code := sendJSON(t, app, "/api/users/", tc.body, tc.role)
		assert.Equal(t, tc.status, status, name)
		assert.Equal(t, tc.code, code, name)
	}
	require.Empty(t, users.users)

	status, _ := sendJSON(t, app, "/api/users/", valid, RoleRG)
	assert.Equal(t, 201, status)
	status, code := sendJSON(t, app, "/api/users/", valid, RoleRG)
	assert.Equal(t, 409, status)
	assert.Equal(t, "EMAIL_ALREADY_EXISTS", code)

	user, err := users.FindByEmail(context.Background(), "son@example.com")
	require.NoError(t, err)
	resend := "/api/users/" + user.ID + "/invitation"
	status, _ = sendJSON(t, app, resend, "", RoleSon)
	assert.Equal(t, 403, status)
	status, code = sendJSON(t, app, resend, "", RoleRG)
	assert.Equal(t, 429, status)
	assert.Equal(t, "RATE_LIMIT_EXCEEDED", code)
	users.ageInvitation(user.ID)
	status, _ = sendJSON(t, app, resend, "", RoleRG)
	assert.Equal(t, 200, status)

	status, code = sendJSON(t, app, "/api/auth/accept-invitation", `{"password":"x"}`, "")
	assert.Equal(t, 400, status)
	assert.Equal(t, "VALIDATION_ERROR", code)
	accept := `{"token":"` + mails.lastToken(t) + `","password":"` + validTestPassword + `"}`
	status, _ = sendJSON(t, app, "/api/auth/accept-invitation", accept, "")
	assert.Equal(t, 200, status)
	status, code = sendJSON(t, app, "/api/auth/accept-invitation", accept, "")
	assert.Equal(t, 400, status)
	assert.Equal(t, "INVALID_INVITATION_TOKEN", code)
	status, code = sendJSON(t, app, resend, "", RoleRG)
	assert.Equal(t, 409, status)
	assert.Equal(t, "INVITATION_NOT_PENDING", code)
}

func TestInviteHandlerReportsMailFailure(t *testing.T) {
	app := invitationApp(newInvitationService(newMemoryUsers(), &outbox{err: errors.New("smtp down")}, nil))

	status, code := sendJSON(t, app, "/api/users/", `{"email":"son@example.com","role":"son"}`, RoleRG)

	assert.Equal(t, 503, status)
	assert.Equal(t, "EMAIL_UNAVAILABLE", code)
}

func TestSMTPMailerAllowsInvitationPageOnly(t *testing.T) {
	cfg := SMTPConfig{Host: "smtp.example.com", Port: 587, From: "noreply@example.com", InvitationURL: "https://app.example.com/accept"}

	mailer, err := NewSMTPMailer(cfg)
	require.NoError(t, err)
	assert.Error(t, mailer.SendVerification(context.Background(), "user@example.com", "token"), "no verification page")

	cfg.InvitationURL = "http://app.example.com/accept"
	_, err = NewSMTPMailer(cfg)
	assert.ErrorContains(t, err, "HTTPS")
	cfg.InvitationURL = ""
	_, err = NewSMTPMailer(cfg)
	assert.Error(t, err)
}
