package equipment

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/stageops/backend/internal/audit"
	"github.com/stageops/backend/internal/tenant"
)

type EquipmentService interface {
	List(ctx context.Context, projectID, module string, filter ListFilter) ([]Equipment, error)
	Get(ctx context.Context, projectID, module, id string) (*Equipment, error)
	Create(ctx context.Context, projectID, module string, input Input, authorID, authorRole string) (*Equipment, error)
	Update(ctx context.Context, projectID, module, id string, patch UpdateInput, authorID, authorRole string) (*Equipment, error)
	Delete(ctx context.Context, projectID, module, id, authorID, authorRole string) error
}

// ProjectCalendar exposes the inclusive operating dates of a project.
type ProjectCalendar interface {
	DateRange(ctx context.Context, projectID string) (time.Time, time.Time, error)
}

// ListFilter narrows a listing. Date (YYYY-MM-DD) keeps only the equipment
// visible on that day: inside the project dates and its own availability window.
type ListFilter struct {
	Date string
}

const incidentStateCASRetries = 3

type Service struct {
	repo      Repository
	auditRepo audit.Repository
	calendar  ProjectCalendar
	scopes    scopeLocks
}

func NewService(repo Repository, auditRepo audit.Repository, calendar ProjectCalendar) *Service {
	return &Service{repo: repo, auditRepo: auditRepo, calendar: calendar}
}

func (s *Service) List(ctx context.Context, projectID, module string, filter ListFilter) ([]Equipment, error) {
	if err := validateScope(projectID, module); err != nil {
		return nil, err
	}
	day := ""
	if filter.Date != "" {
		if _, err := parseDay("date", filter.Date); err != nil {
			return nil, err
		}
		inProject, err := s.withinProject(ctx, projectID, filter.Date)
		if err != nil {
			return nil, err
		}
		if !inProject {
			return []Equipment{}, nil
		}
		day = filter.Date
	}
	docs, err := s.repo.List(ctx)
	if err != nil {
		return nil, err
	}
	filtered := make([]doc, 0)
	for _, item := range docs {
		if item.ProjectID == projectID && item.Module == module && (day == "" || item.visibleOn(day)) {
			filtered = append(filtered, item)
		}
	}
	return toPublicSlice(filtered), nil
}

// visibleOn compares YYYY-MM-DD strings, whose lexical order is chronological.
func (d doc) visibleOn(day string) bool {
	return (d.AvailableFrom == "" || d.AvailableFrom <= day) && (d.AvailableTo == "" || day <= d.AvailableTo)
}

func (s *Service) Get(ctx context.Context, projectID, module, id string) (*Equipment, error) {
	item, err := s.findInScope(ctx, projectID, module, id)
	if err != nil {
		return nil, err
	}
	return toPublic(item), nil
}

func (s *Service) Create(ctx context.Context, projectID, module string, input Input, authorID, authorRole string) (*Equipment, error) {
	if err := validateInput(projectID, module, &input); err != nil {
		return nil, err
	}
	availableFrom, availableTo := resolveAvailability(input, "", "")
	if err := s.validateAvailability(ctx, projectID, availableFrom, availableTo); err != nil {
		return nil, err
	}
	defer s.scopes.acquire(projectID, module)()
	docs, err := s.repo.List(ctx)
	if err != nil {
		return nil, err
	}
	if err := validateUniqueness(docs, "", projectID, module, input); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	theatreID, err := tenant.RequireTheatreID(ctx)
	if err != nil {
		return nil, err
	}
	if input.Status == "" {
		input.Status = "ok"
	}
	if input.LastCheck == nil {
		input.LastCheck = &now
	}
	item := &doc{
		ID: fmt.Sprintf("equipment::%s", uuid.NewString()), Type: docType,
		TheatreID: theatreID,
		ProjectID: projectID, Module: module, Name: strings.TrimSpace(input.Name), Kind: input.Kind,
		QRCode: input.QRCode, Status: input.Status, Location: input.Location, Zone: input.Zone,
		ResponsiblePerson: input.ResponsiblePerson, LastCheck: input.LastCheck, Position: input.Position,
		AvailableFrom: availableFrom, AvailableTo: availableTo,
		DMXUniverse: input.DMXUniverse, DMXAddress: input.DMXAddress, DMXChannels: input.DMXChannels,
		Notes: input.Notes, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.repo.Create(ctx, item); err != nil {
		return nil, err
	}
	s.log(ctx, "EQUIPMENT_CREATED", authorID, authorRole, item)
	return toPublic(item), nil
}

func (s *Service) Update(ctx context.Context, projectID, module, id string, patch UpdateInput, authorID, authorRole string) (*Equipment, error) {
	current, err := s.findInScope(ctx, projectID, module, id)
	if err != nil {
		return nil, err
	}
	if patch == (UpdateInput{}) {
		return toPublic(current), nil
	}
	input := mergeUpdate(current, patch)
	if err := validateInput(projectID, module, &input); err != nil {
		return nil, err
	}
	// An unchanged window stays valid even if the project dates moved since.
	availableFrom, availableTo := resolveAvailability(input, current.AvailableFrom, current.AvailableTo)
	if availableFrom != current.AvailableFrom || availableTo != current.AvailableTo {
		if err := s.validateAvailability(ctx, projectID, availableFrom, availableTo); err != nil {
			return nil, err
		}
	}
	defer s.scopes.acquire(projectID, module)()
	docs, err := s.repo.List(ctx)
	if err != nil {
		return nil, err
	}
	if err := validateUniqueness(docs, id, projectID, module, input); err != nil {
		return nil, err
	}
	current.Name, current.Kind, current.QRCode = strings.TrimSpace(input.Name), input.Kind, input.QRCode
	current.Status, current.Location, current.Zone = input.Status, input.Location, input.Zone
	current.ResponsiblePerson, current.LastCheck, current.Position = input.ResponsiblePerson, input.LastCheck, input.Position
	current.AvailableFrom, current.AvailableTo = availableFrom, availableTo
	current.DMXUniverse, current.DMXAddress, current.DMXChannels = input.DMXUniverse, input.DMXAddress, input.DMXChannels
	current.Notes, current.UpdatedAt = input.Notes, time.Now().UTC()
	if err := s.repo.Update(ctx, current); err != nil {
		return nil, err
	}
	s.log(ctx, audit.ActionMaterialUpdated, authorID, authorRole, current)
	return toPublic(current), nil
}

// mergeUpdate applies the patch on top of the stored equipment, so that the
// result is validated as a whole. A status cannot be cleared: an empty one
// keeps the stored status.
func mergeUpdate(current *doc, patch UpdateInput) Input {
	input := Input{
		Name:              valueOr(patch.Name, current.Name),
		Kind:              valueOr(patch.Kind, current.Kind),
		QRCode:            valueOr(patch.QRCode, current.QRCode),
		Status:            cmp.Or(valueOr(patch.Status, ""), current.Status, "ok"),
		Location:          valueOr(patch.Location, current.Location),
		Zone:              valueOr(patch.Zone, current.Zone),
		ResponsiblePerson: valueOr(patch.ResponsiblePerson, current.ResponsiblePerson),
		LastCheck:         current.LastCheck,
		Position:          current.Position,
		AvailableFrom:     patch.AvailableFrom,
		AvailableTo:       patch.AvailableTo,
		DMXUniverse:       patch.DMXUniverse.or(current.DMXUniverse),
		DMXAddress:        patch.DMXAddress.or(current.DMXAddress),
		DMXChannels:       valueOr(patch.DMXChannels, current.DMXChannels),
		Notes:             valueOr(patch.Notes, current.Notes),
	}
	if patch.LastCheck != nil {
		input.LastCheck = patch.LastCheck
	}
	if patch.Position != nil {
		input.Position = patch.Position
	}
	// Removing the DMX address also removes the stored channel count.
	if input.DMXUniverse == nil && input.DMXAddress == nil && patch.DMXChannels == nil {
		input.DMXChannels = 0
	}
	return input
}

func (s *Service) Delete(ctx context.Context, projectID, module, id, authorID, authorRole string) error {
	current, err := s.findInScope(ctx, projectID, module, id)
	if err != nil {
		return err
	}
	if err := s.repo.Delete(ctx, current.ID, current.Rev); err != nil {
		return err
	}
	s.log(ctx, "EQUIPMENT_DELETED", authorID, authorRole, current)
	return nil
}

// Exists reports whether an equipment item belongs to the given project and module.
func (s *Service) Exists(ctx context.Context, projectID, module, id string) (bool, error) {
	_, err := s.findInScope(ctx, projectID, module, id)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// ApplyIncidentState keeps the equipment status consistent with its incidents,
// with the same rule as the web workspace: an active incident moves an "ok" item
// to "to-check", and the item is "ok" again once its last active incident ends.
// Items marked "hs" or "repair" by a technician are never changed automatically.
//
// CouchDB conflicts are retried from the latest stored revision so a
// concurrent edit of the equipment does not lose the status change.
func (s *Service) ApplyIncidentState(ctx context.Context, projectID, module, id string, hadActive, hasActive bool, authorID, authorRole string) error {
	var err error
	for attempt := 0; attempt < incidentStateCASRetries; attempt++ {
		var current *doc
		current, err = s.findInScope(ctx, projectID, module, id)
		if err != nil {
			return err
		}
		next := current.Status
		switch {
		case current.Status == "hs" || current.Status == "repair":
		case hasActive && current.Status == "ok":
			next = "to-check"
		case !hasActive && hadActive && current.Status == "to-check":
			next = "ok"
		}
		if next == current.Status {
			return nil
		}
		current.Status, current.UpdatedAt = next, time.Now().UTC()
		err = s.repo.Update(ctx, current)
		if err == nil {
			s.log(ctx, audit.ActionMaterialUpdated, authorID, authorRole, current)
			return nil
		}
		if !errors.Is(err, ErrConflict) {
			return err
		}
	}
	return err
}

func (s *Service) withinProject(ctx context.Context, projectID string, days ...string) (bool, error) {
	if s.calendar == nil {
		return true, nil
	}
	start, end, err := s.calendar.DateRange(ctx, projectID)
	if err != nil {
		return false, fmt.Errorf("reading project dates: %w", err)
	}
	first, last := start.Format(time.DateOnly), end.Format(time.DateOnly)
	for _, day := range days {
		if day != "" && (day < first || day > last) {
			return false, nil
		}
	}
	return true, nil
}

// resolveAvailability applies the input on top of the stored window: an
// omitted bound keeps the stored one and an empty string clears it.
func resolveAvailability(input Input, currentFrom, currentTo string) (string, string) {
	from, to := currentFrom, currentTo
	if input.AvailableFrom != nil {
		from = *input.AvailableFrom
	}
	if input.AvailableTo != nil {
		to = *input.AvailableTo
	}
	return from, to
}

func (s *Service) validateAvailability(ctx context.Context, projectID, from, to string) error {
	if from == "" && to == "" {
		return nil
	}
	if err := validateAvailabilityWindow(from, to); err != nil {
		return err
	}
	inProject, err := s.withinProject(ctx, projectID, from, to)
	if err != nil {
		return err
	}
	if !inProject {
		return &ValidationError{Message: "La période de disponibilité doit rester comprise dans les dates du projet."}
	}
	return nil
}

func (s *Service) findInScope(ctx context.Context, projectID, module, id string) (*doc, error) {
	if err := validateScope(projectID, module); err != nil {
		return nil, err
	}
	item, err := s.repo.FindByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if item.ProjectID != projectID || item.Module != module {
		return nil, ErrNotFound
	}
	return item, nil
}

func validateInput(projectID, module string, input *Input) error {
	if err := validateScope(projectID, module); err != nil {
		return err
	}
	if strings.TrimSpace(input.Name) == "" {
		return &ValidationError{Message: "Le champ 'name' est requis."}
	}
	if !validKinds[module][input.Kind] {
		return ErrInvalidKind
	}
	if input.Status != "" && !validStatuses[input.Status] {
		return ErrInvalidStatus
	}
	if input.DMXUniverse != nil || input.DMXAddress != nil || input.DMXChannels != 0 {
		if module != "lighting" {
			return &ValidationError{Message: "L'adressage DMX est réservé au module lighting."}
		}
		if input.DMXUniverse == nil || input.DMXAddress == nil {
			return &ValidationError{Message: "Les champs 'dmx_universe' et 'dmx_address' sont requis ensemble."}
		}
		if *input.DMXUniverse < 0 || *input.DMXAddress < 1 || *input.DMXAddress > 512 {
			return &ValidationError{Message: "Adresse DMX invalide."}
		}
		if input.DMXChannels == 0 {
			input.DMXChannels = 1
		}
		if input.DMXChannels < 1 || *input.DMXAddress+input.DMXChannels-1 > 512 {
			return &ValidationError{Message: "La plage DMX doit rester comprise entre 1 et 512."}
		}
	}
	return nil
}

func validateAvailabilityWindow(from, to string) error {
	if from != "" {
		if _, err := parseDay("available_from", from); err != nil {
			return err
		}
	}
	if to != "" {
		if _, err := parseDay("available_to", to); err != nil {
			return err
		}
	}
	if from != "" && to != "" && to < from {
		return &ValidationError{Message: "Le champ 'available_to' doit être postérieur ou égal à 'available_from'."}
	}
	return nil
}

func parseDay(field, value string) (time.Time, error) {
	day, err := time.Parse(time.DateOnly, value)
	if err != nil {
		return time.Time{}, &ValidationError{Message: fmt.Sprintf("Le champ '%s' doit respecter le format YYYY-MM-DD.", field)}
	}
	return day, nil
}

func validateScope(projectID, module string) error {
	if projectID == "" {
		return &ValidationError{Message: "Identifiant projet manquant."}
	}
	if _, ok := validKinds[module]; !ok {
		return ErrInvalidModule
	}
	return nil
}

func validateUniqueness(docs []doc, currentID, projectID, module string, input Input) error {
	for _, existing := range docs {
		if existing.ID == currentID || existing.ProjectID != projectID || existing.Module != module {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(existing.Name), strings.TrimSpace(input.Name)) {
			return ErrDuplicateName
		}
		if overlapsDMX(existing, input) {
			return ErrDMXConflict
		}
	}
	return nil
}

func overlapsDMX(existing doc, input Input) bool {
	if existing.DMXUniverse == nil || existing.DMXAddress == nil || input.DMXUniverse == nil || input.DMXAddress == nil {
		return false
	}
	if *existing.DMXUniverse != *input.DMXUniverse {
		return false
	}
	existingChannels := existing.DMXChannels
	if existingChannels < 1 {
		existingChannels = 1
	}
	inputChannels := input.DMXChannels
	if inputChannels < 1 {
		inputChannels = 1
	}
	existingEnd := *existing.DMXAddress + existingChannels - 1
	inputEnd := *input.DMXAddress + inputChannels - 1
	return *input.DMXAddress <= existingEnd && *existing.DMXAddress <= inputEnd
}

func (s *Service) log(ctx context.Context, action, authorID, authorRole string, item *doc) {
	if s.auditRepo == nil {
		return
	}
	payload, _ := json.Marshal(map[string]interface{}{"project_id": item.ProjectID, "module": item.Module, "name": item.Name})
	_ = s.auditRepo.Log(ctx, audit.AuditEntry{
		ID: fmt.Sprintf("audit::%s", uuid.NewString()), Type: "audit", Action: action,
		AuthorID: authorID, AuthorRole: authorRole, TargetID: item.ID, Payload: payload, CreatedAt: time.Now().UTC(),
	})
}
