package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/stageops/backend/internal/audit"
	"github.com/stageops/backend/internal/tenant"
)

// SetUserActive deactivates or reactivates an account of the caller's theatre.
// A deactivated account cannot log in and its sessions are revoked, so that
// reactivating it does not revive them.
func (s *Service) SetUserActive(ctx context.Context, targetID string, active bool, authorID, authorRole string) (*UserPublic, error) {
	if !active && targetID == authorID {
		return nil, ErrSelfDeactivation
	}
	user, changed, err := s.storeActiveState(ctx, targetID, active)
	if err != nil {
		return nil, err
	}
	if !active {
		if err := s.revokeAllSessions(ctx, user.ID); err != nil {
			return nil, err
		}
	}
	if changed {
		action := audit.ActionUserDeactivated
		if active {
			action = audit.ActionUserReactivated
		}
		s.logAccountChange(ctx, action, user, authorID, authorRole)
	}
	return toPublicUser(user), nil
}

func (s *Service) storeActiveState(ctx context.Context, targetID string, active bool) (*User, bool, error) {
	s.rgGuard.Lock()
	defer s.rgGuard.Unlock()
	user, err := s.repo.FindByID(ctx, targetID)
	if err != nil {
		return nil, false, fmt.Errorf("finding account: %w", err)
	}
	if theatreID, ok := tenant.TheatreID(ctx); !ok || user.TheatreID != theatreID {
		return nil, false, ErrForbidden
	}
	if active == (user.DisabledAt == nil) {
		return user, false, nil
	}
	now := time.Now().UTC()
	if active {
		user.DisabledAt = nil
	} else {
		if err := s.requireAnotherRG(ctx, user); err != nil {
			return nil, false, err
		}
		user.DisabledAt = &now
	}
	user.UpdatedAt = now
	if err := s.repo.UpdateUser(ctx, user); err != nil {
		return nil, false, fmt.Errorf("updating account state: %w", err)
	}
	return user, true, nil
}

// requireAnotherRG fails when user is the only RG able to administer the
// theatre. The caller holds rgGuard until the change is stored, which protects
// against simultaneous changes on one API instance.
func (s *Service) requireAnotherRG(ctx context.Context, user *User) error {
	if !user.isActiveRG() {
		return nil
	}
	for offset := 0; ; offset += MaxUserPageSize {
		page, err := s.repo.ListByTheatre(ctx, user.TheatreID, MaxUserPageSize, offset)
		if err != nil {
			return fmt.Errorf("listing theatre administrators: %w", err)
		}
		for i := range page {
			if page[i].ID != user.ID && page[i].isActiveRG() {
				return nil
			}
		}
		if len(page) < MaxUserPageSize {
			return ErrLastRG
		}
	}
}

// isActiveRG reports whether the account can log in and administer its theatre.
func (u *User) isActiveRG() bool {
	verified := !u.EmailVerificationRequired || u.EmailVerifiedAt != nil
	return u.Role == RoleRG && u.DisabledAt == nil && u.PasswordHash != "" && verified
}

// ChangePassword replaces the password of the authenticated user, revokes every
// session and opens a new one. Wrong current passwords count as failed logins.
func (s *Service) ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) (*TokenPair, error) {
	user, err := s.repo.FindByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("finding account: %w", err)
	}
	if user.LockedUntil != nil && time.Now().UTC().Before(*user.LockedUntil) {
		return nil, ErrAccountLocked
	}
	if !comparePassword(user.PasswordHash, currentPassword) {
		s.recordFailedAttempt(ctx, user)
		return nil, ErrInvalidCurrentPassword
	}
	if err := requireValidPassword(newPassword); err != nil {
		return nil, err
	}
	if newPassword == currentPassword {
		return nil, &ValidationError{
			Message: "Le nouveau mot de passe doit être différent de l'actuel.",
			Fields:  map[string]string{"new_password": "Choisissez un autre mot de passe."},
		}
	}
	if err := s.revokeAllSessions(ctx, userID); err != nil {
		return nil, err
	}
	verifiedHash := user.PasswordHash
	user, err = s.setPassword(ctx, userID, newPassword, ErrInvalidCurrentPassword,
		func(stored *User) bool { return stored.PasswordHash == verifiedHash && stored.DisabledAt == nil },
		func(stored *User) {
			// A reset link requested earlier must not undo this change.
			stored.PasswordResetTokenHash, stored.PasswordResetExpiresAt = "", nil
		})
	if err != nil {
		return nil, err
	}
	s.logAuthEvent(ctx, audit.ActionPasswordChanged, user.ID, user.TheatreID, user.ID)
	// Sessions opened with the old password since the first revocation.
	if err := s.revokeAllSessions(ctx, userID); err != nil {
		return nil, err
	}
	return s.issueTokenPair(ctx, user)
}

func (s *Service) logAccountChange(ctx context.Context, action string, user *User, authorID, authorRole string) {
	if s.auditRepo == nil {
		return
	}
	_ = s.auditRepo.Log(ctx, audit.AuditEntry{
		ID: "audit::" + uuid.NewString(), Type: "audit", TheatreID: user.TheatreID, Action: action,
		AuthorID: authorID, AuthorRole: authorRole, TargetID: user.ID, CreatedAt: time.Now().UTC(),
	})
}

// invitedRecently limits how often one mailbox receives an invitation.
func invitedRecently(user *User, now time.Time) bool {
	return user.InvitationExpiresAt != nil &&
		now.Before(user.InvitationExpiresAt.Add(invitationCooldown-invitationTTL))
}

// Account lifecycle errors.
var (
	ErrLastRG                 = errors.New("last active administrator of the theatre")
	ErrSelfDeactivation       = errors.New("administrators cannot deactivate themselves")
	ErrAccountDisabled        = errors.New("account disabled")
	ErrInvalidCurrentPassword = errors.New("invalid current password")
	ErrInvitationTooSoon      = errors.New("invitation sent too recently")
)
