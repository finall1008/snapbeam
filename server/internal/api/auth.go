package api

import (
	"errors"
	"io"
	"net/http"
	"strconv"

	"snapbeam/server/internal/crypto"
	"snapbeam/server/internal/store"
)

const maxJSONBodyBytes int64 = 4 * 1024 * 1024

type authMode int

const (
	authActiveOnly authMode = iota
	authAllowAnyStatus
	authWebSocket
)

func (s *Server) authenticate(r *http.Request, mode authMode, maxBodyBytes int64) (*store.AuthDevice, []byte, *apiError) {
	deviceID := r.Header.Get("X-SnapBeam-Device")
	tsStr := r.Header.Get("X-SnapBeam-Timestamp")
	nonce := r.Header.Get("X-SnapBeam-Nonce")
	sigB64 := r.Header.Get("X-SnapBeam-Signature")

	usingWSQuery := false
	if mode == authWebSocket && (deviceID == "" && tsStr == "" && nonce == "" && sigB64 == "") {
		q := r.URL.Query()
		deviceID = q.Get("device")
		tsStr = q.Get("ts")
		nonce = q.Get("nonce")
		sigB64 = q.Get("sig")
		usingWSQuery = true
	}

	if deviceID == "" || tsStr == "" || nonce == "" || sigB64 == "" {
		return nil, nil, &apiError{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "missing authentication credentials"}
	}

	var body []byte
	var bodySHA string
	var canonicalPath string
	if usingWSQuery {
		bodySHA = crypto.EmptySHA256Hex
		canonicalPath = "/v1/ws"
	} else {
		var err *apiError
		body, err = readBodyLimited(r.Body, maxBodyBytes)
		if err != nil {
			return nil, nil, err
		}
		bodySHA = crypto.SHA256Hex(body)
		canonicalPath = r.URL.RequestURI()
	}

	timestampMs, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return nil, nil, &apiError{Status: http.StatusUnauthorized, Code: "invalid_timestamp", Message: "invalid timestamp header"}
	}
	nowMs := s.nowMillis()
	diff := nowMs - timestampMs
	if diff < 0 {
		diff = -diff
	}
	if diff > crypto.AuthWindowMillis {
		return nil, nil, &apiError{Status: http.StatusUnauthorized, Code: "timestamp_expired", Message: "request timestamp outside 5 minute replay window"}
	}

	if len(nonce) < 8 || len(nonce) > 128 {
		return nil, nil, &apiError{Status: http.StatusUnauthorized, Code: "invalid_nonce", Message: "nonce length must be between 8 and 128 characters"}
	}

	dev, storeErr := s.store.GetAuthDevice(deviceID)
	if errors.Is(storeErr, store.ErrNotFound) {
		return nil, nil, &apiError{Status: http.StatusUnauthorized, Code: "unknown_device", Message: "device not found"}
	}
	if storeErr != nil {
		return nil, nil, &apiError{Status: http.StatusInternalServerError, Code: "internal_error", Message: "failed to load device"}
	}

	canonical := crypto.CanonicalAuth(r.Method, canonicalPath, bodySHA, timestampMs, nonce)
	if err := crypto.VerifyEd25519(dev.SignPub, canonical, sigB64); err != nil {
		return nil, nil, &apiError{Status: http.StatusUnauthorized, Code: "invalid_signature", Message: "request signature verification failed"}
	}

	nonceExpiresAt := timestampMs + crypto.AuthWindowMillis
	if err := s.store.CheckAndInsertNonce(deviceID, nonce, nonceExpiresAt, nowMs); err != nil {
		if errors.Is(err, store.ErrNonceReused) {
			return nil, nil, &apiError{Status: http.StatusUnauthorized, Code: "nonce_reused", Message: "nonce already used within replay window"}
		}
		return nil, nil, &apiError{Status: http.StatusInternalServerError, Code: "internal_error", Message: "failed to record nonce"}
	}

	if mode != authAllowAnyStatus {
		if dev.Status == crypto.StatusRevoked {
			return nil, nil, &apiError{Status: http.StatusForbidden, Code: "device_revoked", Message: "device has been revoked"}
		}
		if dev.Status != crypto.StatusActive {
			return nil, nil, &apiError{Status: http.StatusForbidden, Code: "device_pending", Message: "device is not active"}
		}
	}

	return dev, body, nil
}

func readBodyLimited(rc io.ReadCloser, maxBytes int64) ([]byte, *apiError) {
	if rc == nil {
		return nil, nil
	}
	limited := io.LimitReader(rc, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, &apiError{Status: http.StatusBadRequest, Code: "invalid_body", Message: "failed to read request body"}
	}
	if int64(len(data)) > maxBytes {
		return nil, &apiError{Status: http.StatusRequestEntityTooLarge, Code: "payload_too_large", Message: "request body exceeds maximum allowed size"}
	}
	return data, nil
}
