package vault

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/tacenva/tacenva-core/config"
	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	"github.com/tacenva/tacenva-core/genericerror"
	tacpasscontract "github.com/tacenva/tacpass-core/contract"
	"github.com/tacenva/tacpass-core/vault"
	"github.com/tacenva/tacpass-core/vaultrecord"
	"github.com/tacenva/tacpassd/internal/middleware"
	"github.com/tacenva/tacpassd/internal/reqmethod"
)

type Handler struct {
	vaultService       *vault.SotService
	vaultRecordService *vaultrecord.Remote
	vaultDir           string
	sotID              string
}

func NewHandler(
	vaultService *vault.SotService,
	vaultRecordService *vaultrecord.Remote,
	cfg *config.Config,
) *Handler {
	return &Handler{
		vaultService:       vaultService,
		vaultRecordService: vaultRecordService,
		vaultDir:           cfg.VaultDir(nil),
		sotID:              cfg.SotID,
	}
}

func parseSyncQuery(
	r *http.Request,
) (*tacenvacontract.ChangeMetadata, error) {
	startChangeID := strings.TrimSpace(
		r.URL.Query().Get("start_change_id"),
	)

	limitValue := strings.TrimSpace(
		r.URL.Query().Get("limit"),
	)
	if limitValue == "" {
		return nil, errors.New("limit is required")
	}

	limit, err := strconv.ParseInt(limitValue, 10, 64)
	if err != nil || limit < 0 {
		return nil, errors.New("limit must be a non-negative integer")
	}

	metadata := &tacenvacontract.ChangeMetadata{
		ChangeID: startChangeID,
		Count:    limit,
	}

	return metadata, nil
}

func validateChangeRequestVersion(r *http.Request) error {
	switch middleware.GetAPIVersion(r) {
	case "v1":
		if r.Method != http.MethodGet {
			return errors.New("v1 requires GET")
		}

	case middleware.Version:
		if r.Method != reqmethod.Query {
			return errors.New("v2 requires QUERY")
		}

	default:
		return errors.New("unsupported API version")
	}

	return nil
}

func parseChangeMetadata(
	r *http.Request,
) (*tacenvacontract.ChangeMetadata, error) {
	if err := validateChangeRequestVersion(r); err != nil {
		return nil, err
	}

	var metadata tacenvacontract.ChangeMetadata

	if middleware.GetAPIVersion(r) == "v1" {
		return parseSyncQuery(r)
	}

	if err := json.NewDecoder(r.Body).Decode(&metadata); err != nil {
		return nil, err
	}

	return &metadata, nil
}

func parseChangeID(
	r *http.Request,
) (string, error) {
	if err := validateChangeRequestVersion(r); err != nil {
		return "", err
	}

	var changeID string

	if middleware.GetAPIVersion(r) == "v1" {
		changeID = strings.TrimSpace(
			r.URL.Query().Get("start_change_id"),
		)
	} else {
		var metadata tacenvacontract.ChangeMetadata
		if err := json.NewDecoder(r.Body).Decode(&metadata); err != nil {
			return "", err
		}

		changeID = metadata.ChangeID
	}

	return changeID, nil
}

func parsePendingMetadata(
	r *http.Request,
) (*tacenvacontract.ChangeMetadata, error) {
	switch middleware.GetAPIVersion(r) {
	case "v1":
		return parseSyncQuery(r)

	case middleware.Version:
		return nil, nil

	default:
		return nil, errors.New("unsupported API version")
	}
}

func (h *Handler) SyncVault(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !reqmethod.RequireMethod(w, r, http.MethodPost) {
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var pendingChange tacpasscontract.PendingVaultChange
	if err := json.NewDecoder(r.Body).Decode(&pendingChange); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	metadata, err := parsePendingMetadata(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if metadata != nil {
		pendingChange.Metadata = metadata
	}

	allowedChanges, err := h.vaultService.Sync(
		authorizedUser,
		&pendingChange,
	)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(allowedChanges)
}

func (h *Handler) VaultChangeCount(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !reqmethod.RequireMethod(w, r, http.MethodGet, reqmethod.Query) {
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	startChangeID, err := parseChangeID(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	pendingTotalChanges, err := h.vaultService.GetChangeCount(
		authorizedUser,
		startChangeID,
	)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(pendingTotalChanges)
}

func (h *Handler) GetVaultChangesAfter(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !reqmethod.RequireMethod(w, r, http.MethodGet, reqmethod.Query) {
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	req, err := parseChangeMetadata(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	changes, err := h.vaultService.GetChangesAfter(
		authorizedUser,
		req,
	)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(changes)
}

func (h *Handler) GetRecordSyncLatestChangeID(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !reqmethod.RequireMethod(w, r, http.MethodGet) {
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	vaultID, ok := getVaultID(r)
	if !ok {
		http.Error(w, "vault id is required", http.StatusBadRequest)
		return
	}

	lastChangeID, err := h.vaultRecordService.GetSyncLatestChangeId(
		vaultID,
	)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(
		struct {
			LastChangeID string `json:"last_change_id"`
		}{
			LastChangeID: lastChangeID,
		},
	)
}

func (h *Handler) GetRecordBlob(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !reqmethod.RequireMethod(w, r, http.MethodGet) {
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	vaultID, ok := getVaultID(r)
	if !ok {
		http.Error(w, "vault id is required", http.StatusBadRequest)
		return
	}

	data, err := h.vaultRecordService.GetBlob(
		authorizedUser,
		vaultID,
		h.sotID,
	)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)

	_, _ = w.Write(data)
}

func (h *Handler) StoreRecordBlob(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !reqmethod.RequireMethod(w, r, http.MethodPost) {
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	vaultID, ok := getVaultID(r)
	if !ok {
		http.Error(w, "vault id is required", http.StatusBadRequest)
		return
	}

	defer r.Body.Close()

	data, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}

	if len(data) == 0 {
		http.Error(w, "request body cannot be empty", http.StatusBadRequest)
		return
	}

	err = h.vaultRecordService.StoreBlob(
		authorizedUser,
		vaultID,
		data,
	)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) RecordChangeCount(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !reqmethod.RequireMethod(w, r, http.MethodGet, reqmethod.Query) {
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	vaultID, ok := getVaultID(r)
	if !ok {
		http.Error(w, "vault id is required", http.StatusBadRequest)
		return
	}

	startChangeID, err := parseChangeID(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	count, err := h.vaultRecordService.GetChangeCount(
		vaultID,
		startChangeID,
	)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(
		tacenvacontract.ChangeMetadata{
			ChangeID: startChangeID,
			Count:    count,
		},
	)
}

func (h *Handler) GetRecordChangesAfter(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !reqmethod.RequireMethod(w, r, http.MethodGet, reqmethod.Query) {
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	vaultID, ok := getVaultID(r)
	if !ok {
		http.Error(w, "vault id is required", http.StatusBadRequest)
		return
	}

	req, err := parseChangeMetadata(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	changes, err := h.vaultRecordService.GetChangesAfter(
		vaultID,
		req,
	)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(changes)
}

func (h *Handler) SyncRecord(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !reqmethod.RequireMethod(w, r, http.MethodPost) {
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	vaultID, ok := getVaultID(r)
	if !ok {
		http.Error(w, "vault id is required", http.StatusBadRequest)
		return
	}

	var pendingChange tacpasscontract.PendingVaultRecordChange
	if err := json.NewDecoder(r.Body).Decode(&pendingChange); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	metadata, err := parsePendingMetadata(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if metadata != nil {
		pendingChange.Metadata = metadata
	}

	if len(pendingChange.SyncChanges) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	err = h.vaultRecordService.SyncOnSot(
		authorizedUser,
		vaultID,
		&pendingChange,
	)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) AllAccessGroup(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !reqmethod.RequireMethod(w, r, http.MethodGet) {
		return
	}

	authorizedUser := middleware.GetauthorizedUser(r)
	if authorizedUser == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	pendingTotalChanges, err := h.vaultService.AllAccessGroup(
		authorizedUser.AccessUnit.SotID,
	)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(pendingTotalChanges)
}

func (h *Handler) handleServiceError(
	w http.ResponseWriter,
	err error,
) {
	log.Printf("err: %s", err)
	switch {
	case errors.Is(err, genericerror.ErrPermissionDenied):
		http.Error(w, "forbidden", http.StatusForbidden)

	// case errors.Is(err, genericerror):
	// 	http.Error(
	// 		w,
	// 		"vault not found",
	// 		http.StatusNotFound,
	// 	)

	// case errors.Is(err, errormessage.ErrNameEmpty):
	// 	http.Error(
	// 		w,
	// 		"vault name cannot be empty",
	// 		http.StatusBadRequest,
	// 	)

	default:
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}

func getVaultID(
	r *http.Request,
) (string, bool) {
	vaultID := strings.TrimSpace(
		r.PathValue("vaultID"),
	)

	if vaultID == "" {
		return "", false
	}

	return vaultID, true
}
