package events

import (
	"errors"

	"github.com/gofiber/fiber/v2"
)

type Handler struct {
	service EventService
}

func NewHandler(service EventService) *Handler {
	return &Handler{service: service}
}

func (h *Handler) List(c *fiber.Ctx) error {
	items, err := h.service.List(c.UserContext())
	if err != nil {
		return respondError(c, fiber.StatusInternalServerError, "INTERNAL_ERROR", "Erreur lors de la récupération des événements.")
	}
	return c.Status(fiber.StatusOK).JSON(items)
}

func (h *Handler) Get(c *fiber.Ctx) error {
	item, err := h.service.Get(c.UserContext(), c.Params("id"))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return respondError(c, fiber.StatusNotFound, "NOT_FOUND", "Événement introuvable.")
		}
		return respondError(c, fiber.StatusInternalServerError, "INTERNAL_ERROR", "Erreur lors de la récupération de l'événement.")
	}
	return c.Status(fiber.StatusOK).JSON(item)
}

func (h *Handler) Create(c *fiber.Ctx) error {
	var input Input
	if err := c.BodyParser(&input); err != nil {
		return respondError(c, fiber.StatusBadRequest, "VALIDATION_ERROR", "Corps de requête invalide.")
	}

	item, err := h.service.Create(c.UserContext(), &input, local(c, "user_id"), local(c, "role"))
	if err != nil {
		return mapError(c, err)
	}
	return c.Status(fiber.StatusCreated).JSON(item)
}

func (h *Handler) Update(c *fiber.Ctx) error {
	var input UpdateInput
	if err := c.BodyParser(&input); err != nil {
		return respondError(c, fiber.StatusBadRequest, "VALIDATION_ERROR", "Corps de requête invalide.")
	}

	item, err := h.service.Update(c.UserContext(), c.Params("id"), input, local(c, "user_id"), local(c, "role"))
	if err != nil {
		return mapError(c, err)
	}
	return c.Status(fiber.StatusOK).JSON(item)
}

func (h *Handler) Delete(c *fiber.Ctx) error {
	if err := h.service.Delete(c.UserContext(), c.Params("id"), local(c, "user_id"), local(c, "role")); err != nil {
		return mapError(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func local(c *fiber.Ctx, key string) string {
	value, _ := c.Locals(key).(string)
	return value
}

func mapError(c *fiber.Ctx, err error) error {
	if errors.Is(err, ErrConflict) {
		return respondError(c, fiber.StatusConflict, "CONFLICT", "L'événement a été modifié par une autre requête.")
	}
	if errors.Is(err, ErrNotFound) {
		return respondError(c, fiber.StatusNotFound, "NOT_FOUND", "Événement introuvable.")
	}
	if errors.Is(err, ErrInvalidStatus) {
		return respondError(c, fiber.StatusBadRequest, "VALIDATION_ERROR", "Statut invalide. Valeurs acceptées : planning, setup, running, strike, completed.")
	}
	var valErr *ValidationError
	if errors.As(err, &valErr) {
		return respondError(c, fiber.StatusBadRequest, "VALIDATION_ERROR", valErr.Message)
	}
	return respondError(c, fiber.StatusInternalServerError, "INTERNAL_ERROR", "Une erreur interne est survenue.")
}

func respondError(c *fiber.Ctx, status int, code, message string) error {
	return c.Status(status).JSON(fiber.Map{
		"error": fiber.Map{"code": code, "message": message},
	})
}
