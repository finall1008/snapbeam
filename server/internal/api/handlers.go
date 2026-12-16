package api

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"snapbeam/server/internal/crypto"
	"snapbeam/server/internal/store"
)

const pairCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, crypto.HealthResponse{
		Status:  "ok",
		Version: "v1",
	})
}

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	if s.bootstrapToken != "" {
		got := r.Header.Get("X-SnapBeam-Bootstrap-Token")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.bootstrapToken)) != 1 {
			writeError(w, http.StatusUnauthorized, "invalid_bootstrap_token", "invalid or missing bootstrap token")
			return
		}
	}

	body, apiErr := readBodyLimited(r.Body, maxJSONBodyBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	var req crypto.BootstrapRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid bootstrap json payload")
		return
	}

	if err := validateBootstrapRequest(req); err != nil {
		writeAPIError(w, err)
		return
	}

	if err := s.store.BootstrapVault(req, s.nowMillis()); err != nil {
		switch {
		case errors.Is(err, store.ErrVaultExists):
			writeError(w, http.StatusConflict, "vault_exists", "vault already exists")
		case errors.Is(err, store.ErrDeviceExists):
			writeError(w, http.StatusConflict, "device_exists", "device already exists")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to bootstrap vault")
		}
		return
	}

	writeJSON(w, http.StatusCreated, crypto.BootstrapResponse{
		VaultID:      req.VaultID,
		DeviceID:     req.Device.DeviceID,
		CurrentEpoch: 1,
	})
}

func validateBootstrapRequest(req crypto.BootstrapRequest) *apiError {
	if !isSafeID(req.VaultID) || !isSafeID(req.Device.DeviceID) {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_id", Message: "invalid vault_id or device_id"}
	}
	if req.Device.Name == "" || !crypto.ValidPlatform(req.Device.Platform) {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_device", Message: "invalid device name or platform"}
	}
	if _, err := crypto.DecodeB64Exact(req.Device.SignPub, 32); err != nil {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_key", Message: "invalid device sign_pub"}
	}
	if _, err := crypto.DecodeB64Exact(req.Device.KxPub, 32); err != nil {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_key", Message: "invalid device kx_pub"}
	}

	cert := req.DeviceCert
	if cert.VaultID != req.VaultID ||
		cert.DeviceID != req.Device.DeviceID ||
		cert.Platform != req.Device.Platform ||
		cert.SignPub != req.Device.SignPub ||
		cert.KxPub != req.Device.KxPub ||
		cert.IssuerDeviceID != req.Device.DeviceID {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_device_cert", Message: "device_cert metadata mismatch"}
	}
	if err := crypto.VerifyEd25519(req.Device.SignPub, crypto.CanonicalDeviceCert(cert), cert.Signature); err != nil {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_signature", Message: "invalid device_cert signature"}
	}

	kw := req.KeyWrap
	if kw.VaultID != req.VaultID ||
		kw.Epoch != 1 ||
		kw.SenderDeviceID != req.Device.DeviceID ||
		kw.TargetDeviceID != req.Device.DeviceID {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_key_wrap", Message: "bootstrap key_wrap metadata mismatch"}
	}
	if err := validateKeyWrapEnvelope(kw, req.Device.SignPub); err != nil {
		return err
	}
	return nil
}

func validateKeyWrapEnvelope(kw crypto.KeyWrap, signerSignPub string) *apiError {
	if _, err := crypto.DecodeB64Exact(kw.EphPub, 32); err != nil {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_key_wrap", Message: "invalid key_wrap eph_pub"}
	}
	if _, err := crypto.DecodeB64Exact(kw.Nonce, 12); err != nil {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_key_wrap", Message: "invalid key_wrap nonce"}
	}
	ct, err := crypto.DecodeB64Exact(kw.Ciphertext, 0)
	if err != nil || len(ct) < 16 {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_key_wrap", Message: "invalid key_wrap ciphertext"}
	}
	if err := crypto.VerifyEd25519(signerSignPub, crypto.CanonicalKeyWrapSig(kw), kw.Signature); err != nil {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_signature", Message: "invalid key_wrap signature"}
	}
	return nil
}

func (s *Server) handleCreatePairing(w http.ResponseWriter, r *http.Request) {
	caller, body, apiErr := s.authenticate(r, authActiveOnly, maxJSONBodyBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	pathVaultID := r.PathValue("vault_id")
	if pathVaultID != caller.VaultID {
		writeError(w, http.StatusForbidden, "forbidden", "vault mismatch")
		return
	}

	var req crypto.CreatePairingRequest
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", "invalid pairing json payload")
			return
		}
	}
	ttl := req.TTLSeconds
	if ttl == 0 {
		ttl = 300
	}
	if ttl < 1 || ttl > 900 {
		writeError(w, http.StatusBadRequest, "invalid_ttl", "ttl_seconds must be between 1 and 900")
		return
	}

	nowMs := s.nowMillis()
	expiresAt := nowMs + ttl*1000

	var pairCode string
	var err error
	for i := 0; i < 5; i++ {
		pairCode, err = generatePairCode(8)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to generate pairing code")
			return
		}
		if err = s.store.CreatePairing(caller.VaultID, caller.DeviceID, pairCode, expiresAt, nowMs); err == nil {
			break
		}
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist pairing code")
		return
	}

	writeJSON(w, http.StatusCreated, crypto.CreatePairingResponse{
		PairCode:  pairCode,
		VaultID:   caller.VaultID,
		ExpiresAt: expiresAt,
	})
}

func (s *Server) handleRegisterDevice(w http.ResponseWriter, r *http.Request) {
	body, apiErr := readBodyLimited(r.Body, maxJSONBodyBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	var req crypto.RegisterDeviceRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid register json payload")
		return
	}

	if req.PairCode == "" || !isSafeID(req.DeviceID) || req.Name == "" || !crypto.ValidPlatform(req.Platform) {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid registration fields")
		return
	}
	if _, err := crypto.DecodeB64Exact(req.SignPub, 32); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_key", "invalid device sign_pub")
		return
	}
	if _, err := crypto.DecodeB64Exact(req.KxPub, 32); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_key", "invalid device kx_pub")
		return
	}
	if err := crypto.VerifyEd25519(req.SignPub, crypto.CanonicalRegister(req), req.Signature); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_signature", "invalid register self-proof signature")
		return
	}

	res, err := s.store.RegisterPendingDevice(req, s.nowMillis())
	if err != nil {
		switch {
		case errors.Is(err, store.ErrInvalidPairCode):
			writeError(w, http.StatusBadRequest, "invalid_pair_code", "invalid or already used pairing code")
		case errors.Is(err, store.ErrPairCodeExpired):
			writeError(w, http.StatusBadRequest, "pair_code_expired", "pairing code has expired")
		case errors.Is(err, store.ErrDeviceExists):
			writeError(w, http.StatusConflict, "device_exists", "device already exists")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to register pending device")
		}
		return
	}

	s.hub.BroadcastVault(res.Response.VaultID, res.Event)
	writeJSON(w, http.StatusCreated, res.Response)
}

func (s *Server) handleDeviceMeStatus(w http.ResponseWriter, r *http.Request) {
	caller, _, apiErr := s.authenticate(r, authAllowAnyStatus, maxJSONBodyBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	statusResp, err := s.store.GetDeviceStatus(caller.DeviceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to fetch device status")
		return
	}
	writeJSON(w, http.StatusOK, statusResp)
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	caller, _, apiErr := s.authenticate(r, authActiveOnly, maxJSONBodyBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	resp, err := s.store.GetDevices(caller.VaultID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list vault devices")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleApproveDevice(w http.ResponseWriter, r *http.Request) {
	caller, body, apiErr := s.authenticate(r, authActiveOnly, maxJSONBodyBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	targetDeviceID := r.PathValue("device_id")
	if !isSafeID(targetDeviceID) {
		writeError(w, http.StatusBadRequest, "invalid_device_id", "invalid target device_id")
		return
	}

	var req crypto.ApproveDeviceRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid approve json payload")
		return
	}

	cert := req.DeviceCert
	if cert.VaultID != caller.VaultID ||
		cert.DeviceID != targetDeviceID ||
		cert.IssuerDeviceID != caller.DeviceID ||
		!crypto.ValidPlatform(cert.Platform) {
		writeError(w, http.StatusBadRequest, "invalid_device_cert", "device_cert fields do not match target or caller")
		return
	}
	if err := crypto.VerifyEd25519(caller.SignPub, crypto.CanonicalDeviceCert(cert), cert.Signature); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_signature", "invalid device_cert signature")
		return
	}

	kw := req.KeyWrap
	if kw.VaultID != caller.VaultID ||
		kw.SenderDeviceID != caller.DeviceID ||
		kw.TargetDeviceID != targetDeviceID {
		writeError(w, http.StatusBadRequest, "invalid_key_wrap", "key_wrap metadata does not match target or caller")
		return
	}
	if err := validateKeyWrapEnvelope(kw, caller.SignPub); err != nil {
		writeAPIError(w, err)
		return
	}

	res, err := s.store.ApproveDevice(caller.VaultID, targetDeviceID, cert, kw, s.nowMillis())
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "device_not_found", "target device not found in vault")
		case errors.Is(err, store.ErrEpochMismatch):
			writeError(w, http.StatusConflict, "epoch_mismatch", "key_wrap epoch does not match vault current_epoch")
		case errors.Is(err, store.ErrDeviceRevoked):
			writeError(w, http.StatusConflict, "device_revoked", "cannot approve a revoked device")
		case errors.Is(err, store.ErrDeviceAlreadyActive):
			writeError(w, http.StatusConflict, "device_already_active", "device is already active")
		case errors.Is(err, store.ErrKeyMismatch):
			writeError(w, http.StatusBadRequest, "key_mismatch", "device_cert keys or platform do not match pending device")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to approve device")
		}
		return
	}

	s.hub.BroadcastVault(caller.VaultID, res.Event)
	s.hub.SendToDevice(caller.VaultID, targetDeviceID, res.Event)

	writeJSON(w, http.StatusOK, crypto.ApproveDeviceResponse{
		DeviceID:     targetDeviceID,
		Status:       crypto.StatusActive,
		CurrentEpoch: res.CurrentEpoch,
	})
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	caller, body, apiErr := s.authenticate(r, authActiveOnly, maxJSONBodyBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	targetDeviceID := r.PathValue("device_id")
	if !isSafeID(targetDeviceID) {
		writeError(w, http.StatusBadRequest, "invalid_device_id", "invalid target device_id")
		return
	}
	if targetDeviceID == caller.DeviceID {
		writeError(w, http.StatusBadRequest, "cannot_revoke_self", "a device cannot revoke itself")
		return
	}

	var req crypto.RevokeDeviceRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid revoke json payload")
		return
	}

	rev := req.Revoke
	if rev.VaultID != caller.VaultID ||
		rev.TargetDeviceID != targetDeviceID ||
		rev.IssuerDeviceID != caller.DeviceID {
		writeError(w, http.StatusBadRequest, "invalid_revoke", "revoke payload does not match target or caller")
		return
	}
	if err := crypto.VerifyEd25519(caller.SignPub, crypto.CanonicalRevoke(rev), rev.Signature); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_signature", "invalid revoke signature")
		return
	}

	verifyWrap := func(kw crypto.KeyWrap) error {
		if err := validateKeyWrapEnvelope(kw, caller.SignPub); err != nil {
			return errors.New(err.Message)
		}
		return nil
	}

	res, err := s.store.RevokeDeviceAndRotateEpoch(
		caller.VaultID, caller.DeviceID, targetDeviceID, rev, req.KeyWraps, verifyWrap, s.nowMillis(),
	)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "device_not_found", "target device not found in vault")
		case errors.Is(err, store.ErrEpochMismatch):
			writeError(w, http.StatusConflict, "epoch_mismatch", "new_epoch must equal current_epoch + 1")
		case errors.Is(err, store.ErrDeviceAlreadyRevoked):
			writeError(w, http.StatusConflict, "already_revoked", "device is already revoked")
		case errors.Is(err, store.ErrCannotRevokeLast):
			writeError(w, http.StatusBadRequest, "cannot_revoke_last_device", "cannot revoke the last active device")
		case errors.Is(err, store.ErrInvalidKeyWraps):
			writeError(w, http.StatusBadRequest, "invalid_key_wraps", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to revoke device")
		}
		return
	}

	// Immediately terminate any live WebSocket connections belonging to the revoked device before broadcasting.
	s.hub.DisconnectDevice(caller.VaultID, targetDeviceID)
	for _, ev := range res.Events {
		s.hub.BroadcastVault(caller.VaultID, ev)
	}

	writeJSON(w, http.StatusOK, crypto.RevokeDeviceResponse{
		RevokedDeviceID: targetDeviceID,
		CurrentEpoch:    res.CurrentEpoch,
	})
}

func (s *Server) handleGetKeyWraps(w http.ResponseWriter, r *http.Request) {
	caller, _, apiErr := s.authenticate(r, authActiveOnly, maxJSONBodyBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	var epochFilter *int64
	if rawEpoch := r.URL.Query().Get("epoch"); rawEpoch != "" {
		v, err := strconv.ParseInt(rawEpoch, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_epoch", "epoch query parameter must be a positive integer")
			return
		}
		epochFilter = &v
	}

	resp, err := s.store.GetKeyWraps(caller.VaultID, caller.DeviceID, epochFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to fetch key wraps")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePutBlob(w http.ResponseWriter, r *http.Request) {
	caller, body, apiErr := s.authenticate(r, authActiveOnly, crypto.MaxBlobBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	blobID := r.PathValue("blob_id")
	if !isSafeID(blobID) {
		writeError(w, http.StatusBadRequest, "invalid_blob_id", "invalid blob_id")
		return
	}
	if len(body) == 0 {
		writeError(w, http.StatusBadRequest, "empty_blob", "blob body must not be empty")
		return
	}

	nowMs := s.nowMillis()
	expiresAt := nowMs + 24*60*60*1000
	if rawExp := r.Header.Get("X-SnapBeam-Expires-At"); rawExp != "" {
		parsed, err := strconv.ParseInt(rawExp, 10, 64)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_expires_at", "X-SnapBeam-Expires-At must be a positive unix ms timestamp")
			return
		}
		expiresAt = parsed
	}

	shaHex := crypto.SHA256Hex(body)
	finalPath := filepath.Join(s.blobsDir, caller.VaultID+"_"+blobID)
	if err := writeFileAtomically(s.blobsDir, finalPath, body); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to write blob file")
		return
	}

	err := s.store.PutBlobMetadata(store.BlobMetadata{
		BlobID:           blobID,
		VaultID:          caller.VaultID,
		UploaderDeviceID: caller.DeviceID,
		Size:             int64(len(body)),
		SHA256:           shaHex,
		FilePath:         finalPath,
		ExpiresAt:        expiresAt,
		CreatedAt:        nowMs,
	})
	if err != nil {
		_ = os.Remove(finalPath)
		if errors.Is(err, store.ErrBlobConflict) {
			writeError(w, http.StatusConflict, "blob_conflict", "blob_id already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to store blob metadata")
		return
	}

	writeJSON(w, http.StatusCreated, crypto.PutBlobResponse{
		BlobID: blobID,
		Size:   int64(len(body)),
		SHA256: shaHex,
	})
}

func (s *Server) handleGetBlob(w http.ResponseWriter, r *http.Request) {
	caller, _, apiErr := s.authenticate(r, authActiveOnly, maxJSONBodyBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	blobID := r.PathValue("blob_id")
	if !isSafeID(blobID) {
		writeError(w, http.StatusBadRequest, "invalid_blob_id", "invalid blob_id")
		return
	}

	meta, err := s.store.GetBlobMetadata(blobID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "blob_not_found", "blob not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to query blob metadata")
		return
	}
	if meta.VaultID != caller.VaultID {
		writeError(w, http.StatusForbidden, "forbidden", "blob belongs to a different vault")
		return
	}
	if meta.ExpiresAt > 0 && meta.ExpiresAt <= s.nowMillis() {
		writeError(w, http.StatusNotFound, "blob_expired", "blob has expired")
		return
	}

	f, err := os.Open(meta.FilePath)
	if err != nil {
		if os.IsNotExist(err) {
			writeError(w, http.StatusNotFound, "blob_not_found", "blob file missing")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to open blob file")
		return
	}
	defer f.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(meta.Size, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) handleCreateItem(w http.ResponseWriter, r *http.Request) {
	caller, body, apiErr := s.authenticate(r, authActiveOnly, maxJSONBodyBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	var item crypto.SyncItem
	if err := json.Unmarshal(body, &item); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid item json payload")
		return
	}

	nowMs := s.nowMillis()
	if err := validateSyncItem(item, caller, nowMs); err != nil {
		writeAPIError(w, err)
		return
	}

	res, err := s.store.CreateItem(item, nowMs)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrEpochMismatch):
			writeError(w, http.StatusBadRequest, "invalid_epoch", "item epoch out of valid range")
		case errors.Is(err, store.ErrItemExists):
			writeError(w, http.StatusConflict, "item_exists", "item_id already exists")
		case errors.Is(err, store.ErrBlobNotFound):
			writeError(w, http.StatusBadRequest, "blob_not_found", "referenced blob_id does not exist")
		case errors.Is(err, store.ErrForbidden):
			writeError(w, http.StatusForbidden, "forbidden", "referenced blob belongs to another vault")
		case errors.Is(err, store.ErrBlobExpired):
			writeError(w, http.StatusBadRequest, "blob_expired", "referenced blob has expired")
		case errors.Is(err, store.ErrBlobMismatch):
			writeError(w, http.StatusBadRequest, "blob_mismatch", "referenced blob size or sha256 mismatch")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to create item")
		}
		return
	}

	s.hub.BroadcastVault(caller.VaultID, res.Event)
	writeJSON(w, http.StatusCreated, crypto.CreateItemResponse{
		ItemID:    item.ItemID,
		Seq:       res.Seq,
		CreatedAt: res.CreatedAt,
	})
}

func validateSyncItem(item crypto.SyncItem, caller *store.AuthDevice, nowMs int64) *apiError {
	if !isSafeID(item.ItemID) {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_item_id", Message: "invalid item_id"}
	}
	if item.VaultID != caller.VaultID {
		return &apiError{Status: http.StatusForbidden, Code: "forbidden", Message: "vault_id mismatch"}
	}
	if item.SenderDeviceID != caller.DeviceID {
		return &apiError{Status: http.StatusForbidden, Code: "forbidden", Message: "sender_device_id must match authenticated caller"}
	}
	if !crypto.ValidItemKind(item.Kind) {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_kind", Message: "kind must be text, image, or file"}
	}
	if _, err := crypto.DecodeB64Exact(item.Nonce, 12); err != nil {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_nonce", Message: "item nonce must decode to 12 bytes"}
	}
	if !crypto.IsValidLowerHexSHA256(item.CiphertextSHA256) {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_hash", Message: "ciphertext_sha256 must be 64-char lowercase hex"}
	}
	if item.ExpiresAt < 0 || (item.ExpiresAt > 0 && item.ExpiresAt <= nowMs) {
		return &apiError{Status: http.StatusBadRequest, Code: "item_expired", Message: "expires_at must be in the future"}
	}

	switch {
	case item.InlinePayload != "":
		if item.BlobID != "" || item.BlobSize != 0 {
			return &apiError{Status: http.StatusBadRequest, Code: "invalid_payload", Message: "inline_payload cannot be combined with blob_id"}
		}
		ct, err := crypto.DecodeB64Exact(item.InlinePayload, 0)
		if err != nil {
			return &apiError{Status: http.StatusBadRequest, Code: "invalid_payload", Message: "invalid inline_payload base64"}
		}
		if len(ct) > crypto.MaxInlineCiphertextBytes {
			return &apiError{Status: http.StatusBadRequest, Code: "inline_too_large", Message: "inline_payload exceeds 64KB limit"}
		}
		if crypto.SHA256Hex(ct) != item.CiphertextSHA256 {
			return &apiError{Status: http.StatusBadRequest, Code: "hash_mismatch", Message: "inline_payload sha256 does not match ciphertext_sha256"}
		}
	case item.BlobID != "":
		if !isSafeID(item.BlobID) || item.BlobSize <= 0 || item.BlobSize > crypto.MaxBlobBytes {
			return &apiError{Status: http.StatusBadRequest, Code: "invalid_blob", Message: "invalid blob_id or blob_size"}
		}
	default:
		return &apiError{Status: http.StatusBadRequest, Code: "missing_payload", Message: "either inline_payload or blob_id must be provided"}
	}

	if err := crypto.VerifyEd25519(caller.SignPub, crypto.CanonicalItem(item), item.Signature); err != nil {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_signature", Message: "item signature verification failed"}
	}
	return nil
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	caller, _, apiErr := s.authenticate(r, authActiveOnly, maxJSONBodyBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	q := r.URL.Query()
	var after int64
	if rawAfter := q.Get("after"); rawAfter != "" {
		v, err := strconv.ParseInt(rawAfter, 10, 64)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "invalid_after", "after must be a non-negative integer")
			return
		}
		after = v
	}

	limit := 100
	if rawLimit := q.Get("limit"); rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit must be a positive integer")
			return
		}
		if v > 500 {
			v = 500
		}
		limit = v
	}

	resp, err := s.store.ListEventsAfter(caller.VaultID, after, limit, s.nowMillis())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list events")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteItem(w http.ResponseWriter, r *http.Request) {
	caller, _, apiErr := s.authenticate(r, authActiveOnly, maxJSONBodyBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	itemID := r.PathValue("item_id")
	if !isSafeID(itemID) {
		writeError(w, http.StatusBadRequest, "invalid_item_id", "invalid item_id")
		return
	}

	res, err := s.store.DeleteItem(caller.VaultID, itemID, s.nowMillis())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "item_not_found", "item not found in vault")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to delete item")
		return
	}

	if res.BlobFilePath != "" {
		_ = os.Remove(res.BlobFilePath)
	}
	s.hub.BroadcastVault(caller.VaultID, res.Event)

	writeJSON(w, http.StatusOK, crypto.DeleteItemResponse{
		Deleted: true,
		ItemID:  itemID,
	})
}

func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	caller, _, apiErr := s.authenticate(r, authWebSocket, maxJSONBodyBytes)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	client := s.hub.Register(caller.VaultID, caller.DeviceID, conn)
	client.ReadPump()
}

func generatePairCode(length int) (string, error) {
	buf := make([]byte, length)
	max := big.NewInt(int64(len(pairCodeAlphabet)))
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		buf[i] = pairCodeAlphabet[n.Int64()]
	}
	return string(buf), nil
}

func writeFileAtomically(dir, targetPath string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
