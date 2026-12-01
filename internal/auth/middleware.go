package auth

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/stageops/backend/internal/tenant"
)

// ModuleChecker abstracts module active-state queries for the middleware layer.
// This avoids a direct dependency on the modules package.
type ModuleChecker interface {
	IsActive(ctx context.Context, name string) (bool, error)
}

// ProjectModuleChecker resolves the active state of a module for one project.
// An error with a NotFound method returning true means the project is unknown.
type ProjectModuleChecker interface {
	IsModuleActive(ctx context.Context, projectID, moduleName string) (bool, error)
}

// UserAccessReader retrieves the current server-side authorization state.
type UserAccessReader interface {
	FindByID(ctx context.Context, id string) (*User, error)
}

// JWTMiddleware validates the Bearer token from the Authorization header.
// On success it sets "user_id", "email", and "role" in fiber.Ctx locals.
func JWTMiddleware(secret string, accessReaders ...UserAccessReader) fiber.Handler {
	return JWTMiddlewareWithConfig(defaultJWTConfig(secret), accessReaders...)
}

// JWTMiddlewareWithConfig validates access tokens against issuer and audience.
func JWTMiddlewareWithConfig(cfg JWTConfig, accessReaders ...UserAccessReader) fiber.Handler {
	var userReader UserAccessReader
	if len(accessReaders) > 0 {
		userReader = accessReaders[0]
	}
	return jwtMiddleware(cfg, userReader, nil)
}

// JWTMiddlewareWithSession also enforces server-side session revocation.
func JWTMiddlewareWithSession(cfg JWTConfig, userReader UserAccessReader, sessionReader SessionRepository) fiber.Handler {
	return jwtMiddleware(cfg, userReader, sessionReader)
}

func jwtMiddleware(cfg JWTConfig, userReader UserAccessReader, sessionReader SessionRepository) fiber.Handler {
	return func(c *fiber.Ctx) error {
		header := c.Get("Authorization")
		if header == "" {
			return respondError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "Authentification requise.")
		}

		parts := strings.SplitN(header, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			return respondError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "Format d'autorisation invalide.")
		}

		claims, err := validateAccessToken(parts[1], cfg)
		if err != nil {
			return respondError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "Token invalide ou expiré.")
		}
		if claims.UserID == "" {
			return respondError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "Token invalide ou expiré.")
		}

		email := claims.Email
		role := claims.Role
		assignedModules := claims.AssignedModules
		theatreID := claims.TheatreID

		if sessionReader != nil {
			session, findErr := sessionReader.FindByID(c.UserContext(), claims.ID)
			if errors.Is(findErr, ErrSessionNotFound) {
				return respondError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "Session invalide ou révoquée.")
			}
			if findErr != nil || session == nil {
				return respondError(c, fiber.StatusServiceUnavailable, "AUTH_UNAVAILABLE", "Vérification de la session indisponible.")
			}
			if session.RevokedAt != nil || !time.Now().UTC().Before(session.ExpiresAt) ||
				session.UserID != claims.UserID || session.TheatreID != claims.TheatreID {
				return respondError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "Session invalide ou révoquée.")
			}
		}

		if userReader != nil {
			user, findErr := userReader.FindByID(c.UserContext(), claims.UserID)
			if errors.Is(findErr, ErrUserNotFound) {
				return respondError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "Utilisateur invalide.")
			}
			if findErr != nil {
				return respondError(c, fiber.StatusServiceUnavailable, "AUTH_UNAVAILABLE", "Vérification des autorisations indisponible.")
			}
			if user.DisabledAt != nil {
				return respondError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "Compte désactivé.")
			}
			email = user.Email
			role = user.Role
			assignedModules = user.AssignedModules
			theatreID = user.TheatreID
		}
		if theatreID == "" {
			return respondError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "Théâtre utilisateur manquant.")
		}

		c.Locals("user_id", claims.UserID)
		c.Locals("email", email)
		c.Locals("role", role)
		c.Locals("assigned_modules", assignedModules)
		c.Locals("theatre_id", theatreID)
		c.SetUserContext(tenant.WithTheatreID(c.UserContext(), theatreID))

		return c.Next()
	}
}

// RequireProjectModule enforces module assignment and module state. RG users can
// access every domain. Other users must have the target module assigned. Mutation
// requests are rejected while the module is off in the project or in the theatre.
func RequireProjectModule(moduleName string, checker ProjectModuleChecker, theatreModules ModuleChecker) fiber.Handler {
	return func(c *fiber.Ctx) error {
		targetModule := moduleName
		if targetModule == "" {
			targetModule = c.Params("module")
		}
		role, ok := c.Locals("role").(string)
		if !ok || role == "" {
			return respondError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "Authentification requise.")
		}

		if !isOperationalModule(targetModule) {
			return respondError(c, fiber.StatusBadRequest, "VALIDATION_ERROR", "Module inconnu.")
		}

		if role != RoleRG && !hasAssignedModule(c.Locals("assigned_modules"), targetModule) {
			return respondError(c, fiber.StatusForbidden, "FORBIDDEN", "Accès refusé : module non attribué.")
		}

		if !isMutation(c.Method()) {
			return c.Next()
		}

		projectID := c.Params("projectId")
		if projectID == "" {
			return respondError(c, fiber.StatusBadRequest, "VALIDATION_ERROR", "Identifiant projet manquant.")
		}
		active, err := checker.IsModuleActive(c.UserContext(), projectID, targetModule)
		var missing interface{ NotFound() bool }
		if errors.As(err, &missing) && missing.NotFound() {
			return respondError(c, fiber.StatusNotFound, "NOT_FOUND", "Projet introuvable.")
		}
		if err != nil {
			return respondError(c, fiber.StatusInternalServerError, "INTERNAL_ERROR", "Impossible de vérifier l'état du module du projet.")
		}
		if !active {
			return respondError(c, fiber.StatusForbidden, "MODULE_INACTIVE", "Ce module est inactif pour le projet. Modification refusée.")
		}
		active, err = theatreModules.IsActive(c.UserContext(), normalizeModuleName(targetModule))
		if err != nil {
			return respondError(c, fiber.StatusInternalServerError, "INTERNAL_ERROR", "Impossible de vérifier l'état du module du théâtre.")
		}
		if !active {
			return respondError(c, fiber.StatusForbidden, "MODULE_INACTIVE", "Ce module est désactivé dans le théâtre. Modification refusée.")
		}
		return c.Next()
	}
}

func hasAssignedModule(value interface{}, moduleName string) bool {
	assigned, ok := value.([]string)
	if !ok {
		return false
	}
	wanted := normalizeModuleName(moduleName)
	for _, module := range assigned {
		if normalizeModuleName(module) == wanted {
			return true
		}
	}
	return false
}

func normalizeModuleName(name string) string {
	switch strings.ToLower(name) {
	case "lighting":
		return RoleLumiere
	case "audio":
		return RoleSon
	case "stage":
		return RolePlateau
	default:
		return strings.ToLower(name)
	}
}

func isOperationalModule(name string) bool {
	switch normalizeModuleName(name) {
	case RoleLumiere, RoleSon, RolePlateau:
		return true
	default:
		return false
	}
}

func isMutation(method string) bool {
	switch strings.ToUpper(method) {
	case fiber.MethodPost, fiber.MethodPatch, fiber.MethodDelete:
		return true
	default:
		return false
	}
}

// RequireRole returns a middleware that allows only requests whose JWT role
// is listed in the allowed set. It must run after JWTMiddleware.
// Returns 403 Forbidden for any other valid role, 401 if role is absent.
func RequireRole(roles ...string) fiber.Handler {
	allowed := make(map[string]bool, len(roles))
	for _, r := range roles {
		allowed[r] = true
	}

	return func(c *fiber.Ctx) error {
		role, ok := c.Locals("role").(string)
		if !ok || role == "" {
			return respondError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "Authentification requise.")
		}

		if !allowed[role] {
			return respondError(c, fiber.StatusForbidden, "FORBIDDEN", "Accès refusé : droits insuffisants.")
		}

		return c.Next()
	}
}

// RequireDepartment returns a middleware that enforces department-scoped access
// for both read and write operations.
//
// The target department is read from the ":department" URL parameter.
//   - RG: read access is always granted; write access is delegated to
//     RequireModuleActive on the relevant routes.
//   - Technicians (lumiere, son): read AND write access only on their own
//     department. Cross-department access returns 403.
//
// Must run after JWTMiddleware.
func RequireDepartment() fiber.Handler {
	return func(c *fiber.Ctx) error {
		role, ok := c.Locals("role").(string)
		if !ok || role == "" {
			return respondError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "Authentification requise.")
		}

		// RG has unrestricted department access (write gated by RequireModuleActive).
		if role == RoleRG {
			return c.Next()
		}

		dept := c.Params("department")
		if dept == "" {
			return respondError(c, fiber.StatusBadRequest, "VALIDATION_ERROR", "Département cible non spécifié.")
		}

		if dept != role {
			return respondError(c, fiber.StatusForbidden, "FORBIDDEN", "Accès refusé : ce département ne correspond pas à votre rôle.")
		}

		return c.Next()
	}
}

// RequireModuleActive returns a middleware that blocks mutation requests
// (PATCH, POST, DELETE) when the target module is inactive in CouchDB.
//
// Technicians (lumiere, son) skip this check — their own department is always
// their responsibility. Only the RG role is subject to module-active gating.
// Must run after JWTMiddleware.
func RequireModuleActive(moduleName string, checker ModuleChecker) fiber.Handler {
	return func(c *fiber.Ctx) error {
		role, ok := c.Locals("role").(string)
		if !ok || role == "" {
			return respondError(c, fiber.StatusUnauthorized, "UNAUTHORIZED", "Authentification requise.")
		}

		// Technicians are always allowed to modify their own department.
		if role != RoleRG {
			return c.Next()
		}

		// Only gate mutation methods.
		method := strings.ToUpper(c.Method())
		if method != "PATCH" && method != "POST" && method != "DELETE" {
			return c.Next()
		}

		active, err := checker.IsActive(c.UserContext(), moduleName)
		if err != nil {
			return respondError(c, fiber.StatusInternalServerError, "INTERNAL_ERROR", "Impossible de vérifier l'état du module.")
		}

		if !active {
			return respondError(c, fiber.StatusForbidden, "MODULE_INACTIVE",
				"Le module '"+moduleName+"' est inactif. Modification refusée.")
		}

		return c.Next()
	}
}
