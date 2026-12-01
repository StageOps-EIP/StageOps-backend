package team

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/stageops/backend/internal/audit"
)

// Audit actions recorded by this domain.
const (
	ActionCreated = "MEMBER_CREATED"
	ActionUpdated = "MEMBER_UPDATED"
	ActionDeleted = "MEMBER_DELETED"
)

// Store defines the persistence operations required by the team member service.
// Update applies change to the stored document and saves it at the revision
// that was read; an error returned by change cancels the write.
type Store interface {
	List(ctx context.Context) ([]Member, error)
	FindByID(ctx context.Context, id string) (*Member, error)
	Create(ctx context.Context, input *Input) (*Member, error)
	Update(ctx context.Context, id string, change func(*Input) error) (*Member, error)
	Delete(ctx context.Context, id string) error
}

// TeamService defines the team member use cases exposed to HTTP handlers.
type TeamService interface {
	List(ctx context.Context) ([]Member, error)
	Get(ctx context.Context, id string) (*Member, error)
	Create(ctx context.Context, input *Input, authorID, authorRole string) (*Member, error)
	Update(ctx context.Context, id string, patch UpdateInput, authorID, authorRole string) (*Member, error)
	Delete(ctx context.Context, id, authorID, authorRole string) error
}

// Service owns team member validation and delegates persistence to a Store.
type Service struct {
	store     Store
	auditRepo audit.Repository
}

// NewService creates a Service. auditRepo may be nil to disable audit logging.
func NewService(store Store, auditRepo audit.Repository) *Service {
	return &Service{store: store, auditRepo: auditRepo}
}

func (s *Service) List(ctx context.Context) ([]Member, error) {
	return s.store.List(ctx)
}

func (s *Service) Get(ctx context.Context, id string) (*Member, error) {
	return s.store.FindByID(ctx, id)
}

func (s *Service) Create(ctx context.Context, input *Input, authorID, authorRole string) (*Member, error) {
	if err := validateInput(input); err != nil {
		return nil, err
	}
	item, err := s.store.Create(ctx, input)
	if err != nil {
		return nil, err
	}
	s.log(ctx, ActionCreated, item.ID, authorID, authorRole)
	return item, nil
}

// Update changes only the supplied fields and validates the merged result.
func (s *Service) Update(ctx context.Context, id string, patch UpdateInput, authorID, authorRole string) (*Member, error) {
	if patch == (UpdateInput{}) {
		return s.store.FindByID(ctx, id)
	}
	item, err := s.store.Update(ctx, id, func(current *Input) error {
		patch.applyTo(current)
		return validateInput(current)
	})
	if err != nil {
		return nil, err
	}
	s.log(ctx, ActionUpdated, item.ID, authorID, authorRole)
	return item, nil
}

func (s *Service) Delete(ctx context.Context, id, authorID, authorRole string) error {
	if err := s.store.Delete(ctx, id); err != nil {
		return err
	}
	s.log(ctx, ActionDeleted, id, authorID, authorRole)
	return nil
}

func validateInput(input *Input) error {
	if input.Name == "" {
		return &ValidationError{Message: "Le champ 'name' est requis."}
	}
	if input.Email == "" {
		return &ValidationError{Message: "Le champ 'email' est requis."}
	}
	return nil
}

// applyTo copies the supplied fields.
func (p UpdateInput) applyTo(input *Input) {
	input.Name = valueOr(p.Name, input.Name)
	input.Role = valueOr(p.Role, input.Role)
	input.Avatar = valueOr(p.Avatar, input.Avatar)
	input.Email = valueOr(p.Email, input.Email)
	input.Phone = valueOr(p.Phone, input.Phone)
	input.Permissions = valueOr(p.Permissions, input.Permissions)
}

// log records the action without personal data. Failures never block it.
func (s *Service) log(ctx context.Context, action, targetID, authorID, authorRole string) {
	if s.auditRepo == nil {
		return
	}
	_ = s.auditRepo.Log(ctx, audit.AuditEntry{
		ID: fmt.Sprintf("audit::%s", uuid.NewString()), Type: "audit", Action: action,
		AuthorID: authorID, AuthorRole: authorRole, TargetID: targetID, CreatedAt: time.Now().UTC(),
	})
}
