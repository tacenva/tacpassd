package backup

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	corebackup "github.com/tacenva/tacenva-core/backup"
	"github.com/tacenva/tacenva-core/config"
	"github.com/tacenva/tacpassd/internal/middleware"
)

type Handler struct {
	backupService *corebackup.Service
}

func NewHandler(
	backupService *corebackup.Service,
	cfg *config.Config,
) *Handler {
	return &Handler{
		backupService: backupService,
	}
}

func (h *Handler) StartBackup(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if err := h.backupService.Prepare(authorizedUser); err != nil {
		h.handleServiceError(w, err)
		return
	}

	if _, err := h.backupService.StartBackup(authorizedUser); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) GetBackupStatus(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	status, err := h.backupService.GetStatus(authorizedUser)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(struct {
		Status string `json:"status"`
	}{
		Status: status,
	})
}

func (h *Handler) ListCheckpoints(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var startDate *time.Time
	var endDate *time.Time

	if value := r.URL.Query().Get("start_date"); value != "" {
		parsed, err := time.Parse("2006-01-02", value)
		if err != nil {
			http.Error(
				w,
				"invalid start_date format, expected YYYY-MM-DD",
				http.StatusBadRequest,
			)
			return
		}

		startDate = &parsed
	}

	if value := r.URL.Query().Get("end_date"); value != "" {
		parsed, err := time.Parse("2006-01-02", value)
		if err != nil {
			http.Error(
				w,
				"invalid end_date format, expected YYYY-MM-DD",
				http.StatusBadRequest,
			)
			return
		}

		endDate = &parsed
	}

	if startDate != nil && endDate != nil && startDate.After(*endDate) {
		http.Error(
			w,
			"start_date must not be after end_date",
			http.StatusBadRequest,
		)
		return
	}

	checkpoints, err := h.backupService.List(
		authorizedUser,
		startDate,
		endDate,
	)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	if err := json.NewEncoder(w).Encode(checkpoints); err != nil {
		log.Printf("encode checkpoints: %s", err)
	}
}

func (h *Handler) DeleteCheckpoint(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	checkpointName := r.PathValue("checkpointName")
	if checkpointName == "" {
		http.Error(w, "checkpoint name is required", http.StatusBadRequest)
		return
	}

	if err := h.backupService.DeleteCheckpoint(
		authorizedUser,
		checkpointName,
	); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) StartRestore(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	checkpointName := r.PathValue("checkpointName")
	if checkpointName == "" {
		http.Error(w, "checkpoint name is required", http.StatusBadRequest)
		return
	}

	if err := h.backupService.PrepareRestore(
		authorizedUser,
		checkpointName,
	); err != nil {
		h.handleServiceError(w, err)
		return
	}

	if err := h.backupService.StartRestore(authorizedUser); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) CancelRestore(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if err := h.backupService.CancelRestore(authorizedUser); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleServiceError(
	w http.ResponseWriter,
	err error,
) {
	log.Printf("backup error: %s", err)

	switch {
	case errors.Is(err, corebackup.ErrForbidden):
		http.Error(w, "forbidden", http.StatusForbidden)

	case errors.Is(err, corebackup.ErrBackupInProgress):
		http.Error(
			w,
			"backup or restore operation already in progress",
			http.StatusConflict,
		)

	case errors.Is(err, corebackup.ErrRestoreNotPending),
		errors.Is(err, corebackup.ErrRestoreAlreadyApplied):
		http.Error(w, err.Error(), http.StatusConflict)

	default:
		http.Error(
			w,
			"internal server error",
			http.StatusInternalServerError,
		)
	}
}
