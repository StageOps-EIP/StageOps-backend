package auth

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/stageops/backend/internal/audit"
)

const (
	passwordResetTTL = 30 * time.Minute
	// passwordResetCooldown limits how often one mailbox can be targeted.
	passwordResetCooldown = time.Minute
	passwordResetTimeout  = 30 * time.Second
	sessionRevokeAttempts = 3
)

// PasswordResetMailer delivers the one-time link used to choose a new password.
type PasswordResetMailer interface {
	SendPasswordReset(ctx context.Context, to, token string) error
}

// RequestPasswordReset emails a reset link when the account exists. The lookup
// and the delivery run in the background, so neither the answer nor its duration
// reveals whether an account exists.
func (s *Service) RequestPasswordReset(ctx context.Context, email string) error {
	if s.resetMailer == nil {
		return ErrEmailUnavailable
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if !validateEmail(email) {
		return &ValidationError{Message: "Format d'email invalide."}
	}
	background := context.WithoutCancel(ctx)
	s.runAsync(func() {
		deliveryCtx, cancel := context.WithTimeout(background, passwordResetTimeout)
		defer cancel()
		if err := s.sendPasswordReset(deliveryCtx, email); err != nil {
			log.Printf("auth: password reset delivery failed: %v", err)
		}
	})
	return nil
}

func (s *Service) sendPasswordReset(ctx context.Context, email string) error {
	user, err := s.repo.FindByEmail(ctx, email)
	if errors.Is(err, ErrUserNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("finding account: %w", err)
	}
	now := time.Now().UTC()
	// A pending invitation is activated through its own link.
	if user.PasswordHash == "" || user.DisabledAt != nil || resetRequestedRecently(user, now) {
		return nil
	}
	token, err := newAccountToken(user.ID)
	if err != nil {
		return err
	}
	expiresAt := now.Add(passwordResetTTL)
	user.PasswordResetTokenHash, user.PasswordResetExpiresAt = hashRefreshToken(token), &expiresAt
	user.UpdatedAt = now
	if err := s.repo.UpdateUser(ctx, user); err != nil {
		return fmt.Errorf("storing reset token: %w", err)
	}
	s.logAuthEvent(ctx, audit.ActionPasswordResetRequested, user.ID, user.TheatreID, user.ID)
	if err := s.resetMailer.SendPasswordReset(ctx, user.Email, token); err != nil {
		return fmt.Errorf("sending reset email: %w", err)
	}
	return nil
}

func resetRequestedRecently(user *User, now time.Time) bool {
	return user.PasswordResetExpiresAt != nil &&
		now.Before(user.PasswordResetExpiresAt.Add(passwordResetCooldown-passwordResetTTL))
}

// ResetPassword consumes the link, stores the new password, unlocks the account
// and revokes every session. It opens none: the user logs in again.
func (s *Service) ResetPassword(ctx context.Context, token, password string) error {
	userID, err := parseAccountToken(token)
	if err != nil {
		return ErrInvalidPasswordReset
	}
	if err := requireValidPassword(password); err != nil {
		return err
	}
	now := time.Now().UTC()
	valid := func(user *User) bool {
		return user.PasswordHash != "" && user.DisabledAt == nil && tokenMatches(token, user.PasswordResetTokenHash, user.PasswordResetExpiresAt, now)
	}
	if err := s.revokeSessionsBeforeReset(ctx, userID, valid); err != nil {
		return err
	}
	user, err := s.setPassword(ctx, userID, password, ErrInvalidPasswordReset, valid, func(user *User) {
		user.PasswordResetTokenHash, user.PasswordResetExpiresAt = "", nil
		// Following the link proves ownership of the email.
		if user.EmailVerifiedAt == nil {
			user.EmailVerifiedAt = &now
		}
		user.VerificationTokenHash, user.VerificationExpiresAt = "", nil
	})
	if err != nil {
		return err
	}
	s.logAuthEvent(ctx, audit.ActionPasswordReset, user.ID, user.TheatreID, user.ID)
	// Sessions opened with the old password since the first revocation.
	return s.revokeAllSessions(ctx, userID)
}

// revokeSessionsBeforeReset revokes sessions while the token is still usable, so
// that a storage failure can be retried with the same link.
func (s *Service) revokeSessionsBeforeReset(ctx context.Context, userID string, valid func(*User) bool) error {
	user, err := s.repo.FindByID(ctx, userID)
	if errors.Is(err, ErrUserNotFound) {
		return ErrInvalidPasswordReset
	}
	if err != nil {
		return fmt.Errorf("finding account: %w", err)
	}
	if !valid(user) {
		return ErrInvalidPasswordReset
	}
	return s.revokeAllSessions(ctx, userID)
}

func (s *Service) revokeAllSessions(ctx context.Context, userID string) error {
	if s.sessions == nil {
		return nil
	}
	var err error
	for attempt := 0; attempt < sessionRevokeAttempts; attempt++ {
		if err = s.sessions.RevokeAllByUser(ctx, userID, time.Now().UTC()); err == nil {
			return nil
		}
	}
	// %v: a session conflict must not surface as an invalid refresh token.
	return fmt.Errorf("revoking sessions: %v", err)
}
