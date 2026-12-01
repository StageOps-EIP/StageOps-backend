package events

import (
	"cmp"
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/stageops/backend/internal/audit"
)

// Audit actions recorded by this domain.
const (
	ActionCreated = "EVENT_CREATED"
	ActionUpdated = "EVENT_UPDATED"
	ActionDeleted = "EVENT_DELETED"
)

// Store defines the persistence operations required by the event service.
// Update applies change to the stored document and saves it at the revision
// that was read; an error returned by change cancels the write.
type Store interface {
	List(ctx context.Context) ([]Event, error)
	FindByID(ctx context.Context, id string) (*Event, error)
	Create(ctx context.Context, input *Input) (*Event, error)
	Update(ctx context.Context, id string, change func(*Input) error) (*Event, error)
	Delete(ctx context.Context, id string) error
}

// EventService defines the event use cases exposed to HTTP handlers.
type EventService interface {
	List(ctx context.Context) ([]Event, error)
	Get(ctx context.Context, id string) (*Event, error)
	Create(ctx context.Context, input *Input, authorID, authorRole string) (*Event, error)
	Update(ctx context.Context, id string, patch UpdateInput, authorID, authorRole string) (*Event, error)
	Delete(ctx context.Context, id, authorID, authorRole string) error
}

// Service owns event validation and delegates persistence to a Store.
type Service struct {
	store     Store
	auditRepo audit.Repository
}

// NewService creates a Service. auditRepo may be nil to disable audit logging.
func NewService(store Store, auditRepo audit.Repository) *Service {
	return &Service{store: store, auditRepo: auditRepo}
}

func (s *Service) List(ctx context.Context) ([]Event, error) {
	return s.store.List(ctx)
}

func (s *Service) Get(ctx context.Context, id string) (*Event, error) {
	return s.store.FindByID(ctx, id)
}

func (s *Service) Create(ctx context.Context, input *Input, authorID, authorRole string) (*Event, error) {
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
func (s *Service) Update(ctx context.Context, id string, patch UpdateInput, authorID, authorRole string) (*Event, error) {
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
	if input.Title == "" {
		return &ValidationError{Message: "Le champ 'title' est requis."}
	}
	if input.Status != "" && !validStatuses[input.Status] {
		return ErrInvalidStatus
	}
	if input.Status == "" {
		input.Status = "planning"
	}
	return nil
}

// applyTo copies the supplied fields. An empty status keeps the stored one.
func (p UpdateInput) applyTo(input *Input) {
	input.Title = valueOr(p.Title, input.Title)
	input.StartDate = valueOr(p.StartDate, input.StartDate)
	input.EndDate = valueOr(p.EndDate, input.EndDate)
	input.Venue = valueOr(p.Venue, input.Venue)
	input.Stage = valueOr(p.Stage, input.Stage)
	input.ChecklistProgress = valueOr(p.ChecklistProgress, input.ChecklistProgress)
	input.EquipmentIDs = valueOr(p.EquipmentIDs, input.EquipmentIDs)
	input.TeamMembers = valueOr(p.TeamMembers, input.TeamMembers)
	input.Status = cmp.Or(valueOr(p.Status, ""), input.Status)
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
