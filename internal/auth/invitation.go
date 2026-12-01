package auth

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/stageops/backend/internal/audit"
	"github.com/stageops/backend/internal/tenant"
)

const (
	invitationTTL      = 72 * time.Hour
	invitationCooldown = time.Minute
	passwordCASRetries = 3
)

// InvitationMailer delivers the one-time link used to activate an account.
type InvitationMailer interface {
	SendInvitation(ctx context.Context, to, token string) error
}

// InviteInput describes the account an RG creates for a member of the theatre.
// Nil AssignedModules fall back to the module matching the role.
type InviteInput struct {
	Email           string   `json:"email"`
	Role            string   `json:"role"`
	AssignedModules []string `json:"assigned_modules"`
}

// InviteUser creates a password-less account in the caller's theatre and emails
// a single-use activation link. When delivery fails the account stays pending
// and the link can be sent again with ResendInvitation.
func (s *Service) InviteUser(ctx context.Context, input InviteInput, authorID, authorRole string) (*UserPublic, error) {
	if s.invitationMailer == nil {
		return nil, ErrEmailUnavailable
	}
	theatreID, ok := tenant.TheatreID(ctx)
	if !ok {
		return nil, ErrForbidden
	}
	user, err := s.newInvitedUser(input, theatreID)
	if err != nil {
		return nil, err
	}
	if _, err := s.repo.FindByEmail(ctx, user.Email); err == nil {
		return nil, ErrEmailAlreadyExists
	} else if !errors.Is(err, ErrUserNotFound) {
		return nil, fmt.Errorf("checking email uniqueness: %w", err)
	}
	token, err := attachInvitation(user, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if err := s.repo.Create(ctx, user); err != nil {
		return nil, fmt.Errorf("creating invited user: %w", err)
	}
	s.logInvitation(ctx, audit.ActionUserInvited, user, authorID, authorRole)
	if err := s.invitationMailer.SendInvitation(ctx, user.Email, token); err != nil {
		return nil, fmt.Errorf("%w: sending invitation: %v", ErrEmailUnavailable, err)
	}
	return toPublicUser(user), nil
}

// ResendInvitation replaces the pending link of an account that was not
// activated yet. The previous link stops working.
func (s *Service) ResendInvitation(ctx context.Context, targetID, authorID, authorRole string) (*UserPublic, error) {
	if s.invitationMailer == nil {
		return nil, ErrEmailUnavailable
	}
	user, err := s.repo.FindByID(ctx, targetID)
	if err != nil {
		return nil, fmt.Errorf("finding invited user: %w", err)
	}
	if theatreID, ok := tenant.TheatreID(ctx); !ok || user.TheatreID != theatreID {
		return nil, ErrForbidden
	}
	if !user.invitationPending() {
		return nil, ErrInvitationNotPending
	}
	if invitedRecently(user, time.Now().UTC()) {
		return nil, ErrInvitationTooSoon
	}
	token, err := attachInvitation(user, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if err := s.repo.UpdateUser(ctx, user); err != nil {
		return nil, fmt.Errorf("replacing invitation: %w", err)
	}
	s.logInvitation(ctx, audit.ActionInvitationResent, user, authorID, authorRole)
	if err := s.invitationMailer.SendInvitation(ctx, user.Email, token); err != nil {
		return nil, fmt.Errorf("%w: sending invitation: %v", ErrEmailUnavailable, err)
	}
	return toPublicUser(user), nil
}

// AcceptInvitation consumes the link, stores the chosen password and starts the
// first session. Following the link also proves ownership of the email.
func (s *Service) AcceptInvitation(ctx context.Context, token, password string) (*TokenPair, error) {
	userID, err := parseAccountToken(token)
	if err != nil {
		return nil, ErrInvalidInvitation
	}
	if err := requireValidPassword(password); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	user, err := s.setPassword(ctx, userID, password, ErrInvalidInvitation,
		func(user *User) bool {
			return user.invitationPending() && tokenMatches(token, user.InvitationTokenHash, user.InvitationExpiresAt, now)
		},
		func(user *User) {
			user.InvitationTokenHash, user.InvitationExpiresAt = "", nil
			user.EmailVerifiedAt = &now
		})
	if err != nil {
		return nil, err
	}
	s.logAuthEvent(ctx, audit.ActionInvitationAccepted, user.ID, user.TheatreID, user.ID)
	return s.issueTokenPair(ctx, user)
}

func (s *Service) newInvitedUser(input InviteInput, theatreID string) (*User, error) {
	email := strings.ToLower(strings.TrimSpace(input.Email))
	if !validateEmail(email) {
		return nil, &ValidationError{Message: "Format d'email invalide.", Fields: map[string]string{"email": "Adresse email invalide (254 caractères maximum)."}}
	}
	if !IsValidRole(input.Role) {
		return nil, &ValidationError{Message: fmt.Sprintf("Rôle invalide : %q. Valeurs acceptées : rg, lumiere, son, plateau.", input.Role)}
	}
	requested := input.AssignedModules
	if requested == nil && input.Role != RoleRG {
		requested = []string{input.Role}
	}
	modules, err := normalizeAssignedModules(requested)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	return &User{
		ID: emailDocumentID(email, s.userIDSecret), Type: "user", Email: email,
		TheatreID: theatreID, Role: input.Role, AssignedModules: modules,
		CreatedAt: now, UpdatedAt: now,
	}, nil
}

// setPassword stores a new password once valid accepts the current document.
// A CouchDB conflict is retried from the latest revision, where valid is checked
// again so that a one-time token cannot be consumed twice.
func (s *Service) setPassword(ctx context.Context, userID, password string, invalid error, valid func(*User) bool, apply func(*User)) (*User, error) {
	passwordHash := ""
	for attempt := 0; attempt < passwordCASRetries; attempt++ {
		user, err := s.repo.FindByID(ctx, userID)
		if errors.Is(err, ErrUserNotFound) {
			return nil, invalid
		}
		if err != nil {
			return nil, fmt.Errorf("finding account: %w", err)
		}
		if !valid(user) {
			return nil, invalid
		}
		if passwordHash == "" {
			if passwordHash, err = hashPassword(password); err != nil {
				return nil, fmt.Errorf("hashing password: %w", err)
			}
		}
		apply(user)
		user.PasswordHash = passwordHash
		user.FailedAttempts, user.LockedUntil = 0, nil
		user.UpdatedAt = time.Now().UTC()
		err = s.repo.UpdateUser(ctx, user)
		if err == nil {
			return user, nil
		}
		if !errors.Is(err, ErrUserConflict) {
			return nil, fmt.Errorf("storing password: %w", err)
		}
	}
	return nil, fmt.Errorf("storing password: %w", ErrUserConflict)
}

// attachInvitation stores the fingerprint of a new activation token on user and
// returns the token, which is never persisted.
func attachInvitation(user *User, now time.Time) (string, error) {
	token, err := newAccountToken(user.ID)
	if err != nil {
		return "", err
	}
	expiresAt := now.Add(invitationTTL)
	user.InvitationTokenHash, user.InvitationExpiresAt = hashRefreshToken(token), &expiresAt
	user.UpdatedAt = now
	return token, nil
}

// newAccountToken returns "<user id>.<random>". The user ID is an HMAC of the
// email, so the token reveals nothing and needs no dedicated CouchDB view.
func newAccountToken(userID string) (string, error) {
	random, err := newOpaqueToken()
	if err != nil {
		return "", err
	}
	return userID + "." + random, nil
}

func parseAccountToken(token string) (string, error) {
	if len(token) > 512 {
		return "", errors.New("account token too long")
	}
	separator := strings.LastIndex(token, ".")
	if separator < 0 || !strings.HasPrefix(token, "user::") {
		return "", errors.New("malformed account token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(token[separator+1:])
	if err != nil || len(raw) != 32 {
		return "", errors.New("malformed account token secret")
	}
	return token[:separator], nil
}

func tokenMatches(token, storedHash string, expiresAt *time.Time, now time.Time) bool {
	return storedHash != "" && expiresAt != nil && now.Before(*expiresAt) &&
		hmac.Equal([]byte(hashRefreshToken(token)), []byte(storedHash))
}

func requireValidPassword(password string) error {
	if validatePassword(password) {
		return nil
	}
	return &ValidationError{
		Message: "Le mot de passe ne respecte pas la politique de sécurité.",
		Fields:  map[string]string{"password": "Utilisez 12 à 72 caractères avec minuscule, majuscule, chiffre et caractère spécial."},
	}
}

func (u *User) invitationPending() bool {
	return u.PasswordHash == "" && u.InvitationTokenHash != "" && u.DisabledAt == nil
}

func toPublicUser(user *User) *UserPublic {
	return &UserPublic{
		ID: user.ID, Email: user.Email, TheatreID: user.TheatreID, Role: user.Role,
		AssignedModules:   append([]string{}, user.AssignedModules...),
		InvitationPending: user.invitationPending(), DisabledAt: user.DisabledAt, CreatedAt: user.CreatedAt,
	}
}

// logInvitation records who invited whom, without the email or the token.
func (s *Service) logInvitation(ctx context.Context, action string, user *User, authorID, authorRole string) {
	if s.auditRepo == nil {
		return
	}
	payload, _ := json.Marshal(map[string]interface{}{"role": user.Role, "assigned_modules": user.AssignedModules})
	_ = s.auditRepo.Log(ctx, audit.AuditEntry{
		ID: "audit::" + uuid.NewString(), Type: "audit", TheatreID: user.TheatreID, Action: action,
		AuthorID: authorID, AuthorRole: authorRole, TargetID: user.ID, Payload: payload, CreatedAt: time.Now().UTC(),
	})
}
