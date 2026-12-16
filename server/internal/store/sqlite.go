package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	_ "modernc.org/sqlite"

	"snapbeam/server/internal/crypto"
)

var (
	ErrNotFound             = errors.New("not found")
	ErrVaultExists          = errors.New("vault already exists")
	ErrDeviceExists         = errors.New("device already exists")
	ErrInvalidPairCode      = errors.New("invalid pairing code")
	ErrPairCodeExpired      = errors.New("pairing code expired")
	ErrNonceReused          = errors.New("nonce already used")
	ErrEpochMismatch        = errors.New("epoch mismatch")
	ErrDeviceRevoked        = errors.New("device revoked")
	ErrDeviceAlreadyActive  = errors.New("device already active")
	ErrDeviceAlreadyRevoked = errors.New("device already revoked")
	ErrKeyMismatch          = errors.New("device key or platform mismatch")
	ErrInvalidKeyWraps      = errors.New("key wraps do not cover all remaining active devices")
	ErrCannotRevokeLast     = errors.New("cannot revoke the last active device")
	ErrBlobConflict         = errors.New("blob id conflict")
	ErrBlobNotFound         = errors.New("blob not found")
	ErrBlobExpired          = errors.New("blob expired")
	ErrBlobMismatch         = errors.New("blob metadata mismatch")
	ErrForbidden            = errors.New("forbidden")
	ErrItemExists           = errors.New("item already exists")
)

// AuthDevice holds the authenticated device record needed by HTTP/WS auth middleware.
type AuthDevice struct {
	DeviceID string
	VaultID  string
	Status   string
	SignPub  string
	KxPub    string
}

// BlobMetadata represents stored metadata for an encrypted binary blob on disk.
type BlobMetadata struct {
	BlobID           string
	VaultID          string
	UploaderDeviceID string
	Size             int64
	SHA256           string
	FilePath         string
	ExpiresAt        int64
	CreatedAt        int64
}

// RegisterResult holds the database output and generated event for pending device registration.
type RegisterResult struct {
	Response crypto.RegisterDeviceResponse
	Event    crypto.Event
}

// ApproveResult holds the current epoch and generated event after device approval.
type ApproveResult struct {
	CurrentEpoch int64
	Event        crypto.Event
}

// RevokeResult holds the new epoch and generated events after device revocation.
type RevokeResult struct {
	CurrentEpoch int64
	Events       []crypto.Event
}

// CreateItemResult holds the assigned sequence number, creation time, and event for a new item.
type CreateItemResult struct {
	Seq       int64
	CreatedAt int64
	Event     crypto.Event
}

// DeleteItemResult holds the deleted blob path (if any) and item_deleted event.
type DeleteItemResult struct {
	BlobFilePath string
	Event        crypto.Event
}

// Store provides transactional SQLite persistence for SnapBeam vaults, devices, keys, blobs, items, and events.
type Store struct {
	db *sql.DB
}

// Open opens or creates the SQLite database at dbPath, enables WAL and foreign keys, and runs schema migrations.
func Open(dbPath string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single writer connection prevents SQLITE_BUSY under concurrent HTTP/WS handlers while keeping WAL durability.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if _, err := db.Exec("PRAGMA journal_mode = WAL;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("enable WAL: %w", err)
	}
	if _, err := db.Exec("PRAGMA foreign_keys = ON;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("enable foreign_keys: %w", err)
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying database connection.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS vaults (
	vault_id TEXT PRIMARY KEY,
	current_epoch INTEGER NOT NULL,
	last_seq INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
	device_id TEXT PRIMARY KEY,
	vault_id TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	platform TEXT NOT NULL,
	status TEXT NOT NULL,
	sign_pub TEXT NOT NULL,
	kx_pub TEXT NOT NULL,
	sas_code TEXT NOT NULL,
	device_cert_json TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	revoked_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_devices_vault ON devices(vault_id, status);

CREATE TABLE IF NOT EXISTS pairings (
	pair_code TEXT PRIMARY KEY,
	vault_id TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
	created_by_device_id TEXT NOT NULL REFERENCES devices(device_id),
	expires_at INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	used_by_device_id TEXT NOT NULL DEFAULT '',
	used_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_pairings_expires ON pairings(expires_at);

CREATE TABLE IF NOT EXISTS key_wraps (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	vault_id TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
	epoch INTEGER NOT NULL,
	sender_device_id TEXT NOT NULL REFERENCES devices(device_id),
	target_device_id TEXT NOT NULL REFERENCES devices(device_id),
	eph_pub TEXT NOT NULL,
	nonce TEXT NOT NULL,
	ciphertext TEXT NOT NULL,
	signature TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	UNIQUE(vault_id, epoch, target_device_id)
);
CREATE INDEX IF NOT EXISTS idx_key_wraps_target ON key_wraps(vault_id, target_device_id, epoch);

CREATE TABLE IF NOT EXISTS blobs (
	blob_id TEXT PRIMARY KEY,
	vault_id TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
	uploader_device_id TEXT NOT NULL REFERENCES devices(device_id),
	size INTEGER NOT NULL,
	sha256 TEXT NOT NULL,
	file_path TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_blobs_expires ON blobs(expires_at);

CREATE TABLE IF NOT EXISTS items (
	item_id TEXT PRIMARY KEY,
	vault_id TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
	sender_device_id TEXT NOT NULL REFERENCES devices(device_id),
	epoch INTEGER NOT NULL,
	kind TEXT NOT NULL,
	blob_id TEXT NOT NULL DEFAULT '',
	blob_size INTEGER NOT NULL DEFAULT 0,
	inline_payload TEXT NOT NULL DEFAULT '',
	nonce TEXT NOT NULL,
	ciphertext_sha256 TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	burn_after_read INTEGER NOT NULL DEFAULT 0,
	signature TEXT NOT NULL,
	seq INTEGER NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_items_vault_expires ON items(vault_id, expires_at);

CREATE TABLE IF NOT EXISTS events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	vault_id TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
	seq INTEGER NOT NULL,
	type TEXT NOT NULL,
	ref_item_id TEXT NOT NULL DEFAULT '',
	payload_json TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	UNIQUE(vault_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_events_vault_seq ON events(vault_id, seq);

CREATE TABLE IF NOT EXISTS nonces (
	device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
	nonce TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	PRIMARY KEY(device_id, nonce)
);
CREATE INDEX IF NOT EXISTS idx_nonces_expires ON nonces(expires_at);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("run sqlite migrations: %w", err)
	}
	return nil
}

// GetAuthDevice fetches device authentication details by deviceID.
func (s *Store) GetAuthDevice(deviceID string) (*AuthDevice, error) {
	var d AuthDevice
	err := s.db.QueryRow(
		`SELECT device_id, vault_id, status, sign_pub, kx_pub FROM devices WHERE device_id = ?`,
		deviceID,
	).Scan(&d.DeviceID, &d.VaultID, &d.Status, &d.SignPub, &d.KxPub)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// CheckAndInsertNonce records a request nonce and returns ErrNonceReused if it is active within the replay window.
func (s *Store) CheckAndInsertNonce(deviceID, nonce string, expiresAt, nowMs int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackQuietly(tx)

	var existingExpires int64
	err = tx.QueryRow(
		`SELECT expires_at FROM nonces WHERE device_id = ? AND nonce = ?`,
		deviceID, nonce,
	).Scan(&existingExpires)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.Exec(
			`INSERT INTO nonces(device_id, nonce, expires_at) VALUES (?, ?, ?)`,
			deviceID, nonce, expiresAt,
		); err != nil {
			return err
		}
	case err != nil:
		return err
	case existingExpires > nowMs:
		return ErrNonceReused
	default:
		if _, err := tx.Exec(
			`UPDATE nonces SET expires_at = ? WHERE device_id = ? AND nonce = ?`,
			expiresAt, deviceID, nonce,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BootstrapVault creates a new vault along with its genesis active device, device certificate, and epoch-1 key wrap.
func (s *Store) BootstrapVault(req crypto.BootstrapRequest, nowMs int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackQuietly(tx)

	var dummy string
	if err := tx.QueryRow(`SELECT vault_id FROM vaults WHERE vault_id = ?`, req.VaultID).Scan(&dummy); err == nil {
		return ErrVaultExists
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	if err := tx.QueryRow(`SELECT device_id FROM devices WHERE device_id = ?`, req.Device.DeviceID).Scan(&dummy); err == nil {
		return ErrDeviceExists
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	if _, err := tx.Exec(
		`INSERT INTO vaults(vault_id, current_epoch, last_seq, created_at) VALUES (?, 1, 0, ?)`,
		req.VaultID, nowMs,
	); err != nil {
		return err
	}

	certJSON, err := json.Marshal(req.DeviceCert)
	if err != nil {
		return err
	}
	sasCode := crypto.ComputeSASCode(req.VaultID, req.Device.DeviceID, req.Device.SignPub, req.Device.KxPub)
	if _, err := tx.Exec(
		`INSERT INTO devices(device_id, vault_id, name, platform, status, sign_pub, kx_pub, sas_code, device_cert_json, created_at, revoked_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		req.Device.DeviceID, req.VaultID, req.Device.Name, req.Device.Platform, crypto.StatusActive,
		req.Device.SignPub, req.Device.KxPub, sasCode, string(certJSON), nowMs,
	); err != nil {
		return err
	}

	if err := insertKeyWrapTx(tx, req.KeyWrap, nowMs); err != nil {
		return err
	}
	return tx.Commit()
}

// CreatePairing persists a short-lived pairing code for a vault.
func (s *Store) CreatePairing(vaultID, createdByDeviceID, pairCode string, expiresAt, nowMs int64) error {
	_, err := s.db.Exec(
		`INSERT INTO pairings(pair_code, vault_id, created_by_device_id, expires_at, created_at, used_by_device_id, used_at)
		 VALUES (?, ?, ?, ?, ?, '', 0)`,
		pairCode, vaultID, createdByDeviceID, expiresAt, nowMs,
	)
	return err
}

// RegisterPendingDevice consumes a valid pairing code, creates a pending device, and logs a device_pending event.
func (s *Store) RegisterPendingDevice(req crypto.RegisterDeviceRequest, nowMs int64) (*RegisterResult, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer rollbackQuietly(tx)

	var vaultID, usedBy string
	var expiresAt int64
	err = tx.QueryRow(
		`SELECT vault_id, expires_at, used_by_device_id FROM pairings WHERE pair_code = ?`,
		req.PairCode,
	).Scan(&vaultID, &expiresAt, &usedBy)
	if errors.Is(err, sql.ErrNoRows) || usedBy != "" {
		return nil, ErrInvalidPairCode
	}
	if err != nil {
		return nil, err
	}
	if expiresAt <= nowMs {
		return nil, ErrPairCodeExpired
	}

	var existingDevice string
	if err := tx.QueryRow(`SELECT device_id FROM devices WHERE device_id = ?`, req.DeviceID).Scan(&existingDevice); err == nil {
		return nil, ErrDeviceExists
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	sasCode := crypto.ComputeSASCode(vaultID, req.DeviceID, req.SignPub, req.KxPub)
	if _, err := tx.Exec(
		`INSERT INTO devices(device_id, vault_id, name, platform, status, sign_pub, kx_pub, sas_code, device_cert_json, created_at, revoked_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', ?, 0)`,
		req.DeviceID, vaultID, req.Name, req.Platform, crypto.StatusPending,
		req.SignPub, req.KxPub, sasCode, nowMs,
	); err != nil {
		return nil, err
	}

	if _, err := tx.Exec(
		`UPDATE pairings SET used_by_device_id = ?, used_at = ? WHERE pair_code = ?`,
		req.DeviceID, nowMs, req.PairCode,
	); err != nil {
		return nil, err
	}

	payload := struct {
		VaultID   string `json:"vault_id"`
		DeviceID  string `json:"device_id"`
		Name      string `json:"name"`
		Platform  string `json:"platform"`
		Status    string `json:"status"`
		SignPub   string `json:"sign_pub"`
		KxPub     string `json:"kx_pub"`
		SASCode   string `json:"sas_code"`
		CreatedAt int64  `json:"created_at"`
	}{
		VaultID:   vaultID,
		DeviceID:  req.DeviceID,
		Name:      req.Name,
		Platform:  req.Platform,
		Status:    crypto.StatusPending,
		SignPub:   req.SignPub,
		KxPub:     req.KxPub,
		SASCode:   sasCode,
		CreatedAt: nowMs,
	}
	ev, err := appendEventTx(tx, vaultID, "device_pending", "", payload, nowMs)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &RegisterResult{
		Response: crypto.RegisterDeviceResponse{
			VaultID:  vaultID,
			DeviceID: req.DeviceID,
			Status:   crypto.StatusPending,
			SASCode:  sasCode,
		},
		Event: ev,
	}, nil
}

// GetDeviceStatus returns status, vault epoch, optional DeviceCert, and KeyWraps addressed to deviceID.
func (s *Store) GetDeviceStatus(deviceID string) (*crypto.DeviceStatusResponse, error) {
	var vaultID, status, certJSON string
	var currentEpoch int64
	err := s.db.QueryRow(
		`SELECT d.vault_id, d.status, d.device_cert_json, v.current_epoch
		 FROM devices d
		 JOIN vaults v ON v.vault_id = d.vault_id
		 WHERE d.device_id = ?`,
		deviceID,
	).Scan(&vaultID, &status, &certJSON, &currentEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	var certPtr *crypto.DeviceCert
	if certJSON != "" {
		var cert crypto.DeviceCert
		if err := json.Unmarshal([]byte(certJSON), &cert); err != nil {
			return nil, err
		}
		certPtr = &cert
	}

	wraps, err := s.queryKeyWraps(vaultID, deviceID, nil)
	if err != nil {
		return nil, err
	}

	return &crypto.DeviceStatusResponse{
		VaultID:      vaultID,
		DeviceID:     deviceID,
		Status:       status,
		CurrentEpoch: currentEpoch,
		DeviceCert:   certPtr,
		KeyWraps:     wraps,
	}, nil
}

// GetDevices returns all devices registered in vaultID along with current_epoch.
func (s *Store) GetDevices(vaultID string) (*crypto.ListDevicesResponse, error) {
	var currentEpoch int64
	err := s.db.QueryRow(`SELECT current_epoch FROM vaults WHERE vault_id = ?`, vaultID).Scan(&currentEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	rows, err := s.db.Query(
		`SELECT device_id, name, platform, status, sign_pub, kx_pub, sas_code, created_at, device_cert_json
		 FROM devices WHERE vault_id = ? ORDER BY created_at ASC, device_id ASC`,
		vaultID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	devices := make([]crypto.DeviceRecord, 0)
	for rows.Next() {
		var rec crypto.DeviceRecord
		var certJSON string
		if err := rows.Scan(
			&rec.DeviceID, &rec.Name, &rec.Platform, &rec.Status,
			&rec.SignPub, &rec.KxPub, &rec.SASCode, &rec.CreatedAt, &certJSON,
		); err != nil {
			return nil, err
		}
		if certJSON != "" {
			var cert crypto.DeviceCert
			if err := json.Unmarshal([]byte(certJSON), &cert); err != nil {
				return nil, err
			}
			rec.DeviceCert = &cert
		}
		devices = append(devices, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return &crypto.ListDevicesResponse{
		VaultID:      vaultID,
		CurrentEpoch: currentEpoch,
		Devices:      devices,
	}, nil
}

// ApproveDevice activates a pending device, stores its certificate and epoch KeyWrap, and logs device_approved.
func (s *Store) ApproveDevice(
	vaultID, targetDeviceID string,
	cert crypto.DeviceCert,
	kw crypto.KeyWrap,
	nowMs int64,
) (*ApproveResult, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer rollbackQuietly(tx)

	var currentEpoch int64
	err = tx.QueryRow(`SELECT current_epoch FROM vaults WHERE vault_id = ?`, vaultID).Scan(&currentEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if kw.Epoch != currentEpoch {
		return nil, ErrEpochMismatch
	}

	var status, platform, signPub, kxPub string
	err = tx.QueryRow(
		`SELECT status, platform, sign_pub, kx_pub FROM devices WHERE device_id = ? AND vault_id = ?`,
		targetDeviceID, vaultID,
	).Scan(&status, &platform, &signPub, &kxPub)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	switch status {
	case crypto.StatusRevoked:
		return nil, ErrDeviceRevoked
	case crypto.StatusActive:
		return nil, ErrDeviceAlreadyActive
	}
	if cert.Platform != platform || cert.SignPub != signPub || cert.KxPub != kxPub {
		return nil, ErrKeyMismatch
	}

	certJSON, err := json.Marshal(cert)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(
		`UPDATE devices SET status = ?, device_cert_json = ? WHERE device_id = ? AND vault_id = ?`,
		crypto.StatusActive, string(certJSON), targetDeviceID, vaultID,
	); err != nil {
		return nil, err
	}

	if err := insertKeyWrapTx(tx, kw, nowMs); err != nil {
		return nil, err
	}

	payload := struct {
		VaultID      string            `json:"vault_id"`
		DeviceID     string            `json:"device_id"`
		Status       string            `json:"status"`
		CurrentEpoch int64             `json:"current_epoch"`
		DeviceCert   crypto.DeviceCert `json:"device_cert"`
	}{
		VaultID:      vaultID,
		DeviceID:     targetDeviceID,
		Status:       crypto.StatusActive,
		CurrentEpoch: currentEpoch,
		DeviceCert:   cert,
	}
	ev, err := appendEventTx(tx, vaultID, "device_approved", "", payload, nowMs)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &ApproveResult{CurrentEpoch: currentEpoch, Event: ev}, nil
}

// RevokeDeviceAndRotateEpoch revokes targetDeviceID, rotates vault epoch, stores new KeyWraps, and logs events.
func (s *Store) RevokeDeviceAndRotateEpoch(
	vaultID, issuerDeviceID, targetDeviceID string,
	rev crypto.RevokeStatement,
	keyWraps []crypto.KeyWrap,
	verifyWrap func(crypto.KeyWrap) error,
	nowMs int64,
) (*RevokeResult, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer rollbackQuietly(tx)

	var currentEpoch int64
	err = tx.QueryRow(`SELECT current_epoch FROM vaults WHERE vault_id = ?`, vaultID).Scan(&currentEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if rev.NewEpoch != currentEpoch+1 {
		return nil, ErrEpochMismatch
	}

	var targetStatus string
	err = tx.QueryRow(
		`SELECT status FROM devices WHERE device_id = ? AND vault_id = ?`,
		targetDeviceID, vaultID,
	).Scan(&targetStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if targetStatus == crypto.StatusRevoked {
		return nil, ErrDeviceAlreadyRevoked
	}

	rows, err := tx.Query(
		`SELECT device_id FROM devices WHERE vault_id = ? AND status = ? AND device_id != ?`,
		vaultID, crypto.StatusActive, targetDeviceID,
	)
	if err != nil {
		return nil, err
	}
	expectedTargets := make(map[string]bool)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		expectedTargets[id] = false
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	if len(expectedTargets) == 0 {
		return nil, ErrCannotRevokeLast
	}
	if len(keyWraps) != len(expectedTargets) {
		return nil, ErrInvalidKeyWraps
	}

	for _, kw := range keyWraps {
		if kw.VaultID != vaultID || kw.Epoch != rev.NewEpoch || kw.SenderDeviceID != issuerDeviceID {
			return nil, ErrInvalidKeyWraps
		}
		seen, ok := expectedTargets[kw.TargetDeviceID]
		if !ok || seen {
			return nil, ErrInvalidKeyWraps
		}
		if err := verifyWrap(kw); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidKeyWraps, err)
		}
		expectedTargets[kw.TargetDeviceID] = true
	}

	if _, err := tx.Exec(
		`UPDATE devices SET status = ?, revoked_at = ? WHERE device_id = ? AND vault_id = ?`,
		crypto.StatusRevoked, nowMs, targetDeviceID, vaultID,
	); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(
		`UPDATE vaults SET current_epoch = ? WHERE vault_id = ?`,
		rev.NewEpoch, vaultID,
	); err != nil {
		return nil, err
	}
	for _, kw := range keyWraps {
		if err := insertKeyWrapTx(tx, kw, nowMs); err != nil {
			return nil, err
		}
	}

	revPayload := struct {
		VaultID         string `json:"vault_id"`
		DeviceID        string `json:"device_id"`
		RevokedDeviceID string `json:"revoked_device_id"`
		IssuerDeviceID  string `json:"issuer_device_id"`
		NewEpoch        int64  `json:"new_epoch"`
		IssuedAt        int64  `json:"issued_at"`
	}{
		VaultID:         vaultID,
		DeviceID:        targetDeviceID,
		RevokedDeviceID: targetDeviceID,
		IssuerDeviceID:  issuerDeviceID,
		NewEpoch:        rev.NewEpoch,
		IssuedAt:        rev.IssuedAt,
	}
	revEvent, err := appendEventTx(tx, vaultID, "device_revoked", "", revPayload, nowMs)
	if err != nil {
		return nil, err
	}

	rotPayload := struct {
		VaultID         string `json:"vault_id"`
		CurrentEpoch    int64  `json:"current_epoch"`
		PreviousEpoch   int64  `json:"previous_epoch"`
		RevokedDeviceID string `json:"revoked_device_id"`
	}{
		VaultID:         vaultID,
		CurrentEpoch:    rev.NewEpoch,
		PreviousEpoch:   currentEpoch,
		RevokedDeviceID: targetDeviceID,
	}
	rotEvent, err := appendEventTx(tx, vaultID, "epoch_rotated", "", rotPayload, nowMs)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &RevokeResult{
		CurrentEpoch: rev.NewEpoch,
		Events:       []crypto.Event{revEvent, rotEvent},
	}, nil
}

// GetKeyWraps returns KeyWraps addressed to targetDeviceID, optionally filtered by epoch.
func (s *Store) GetKeyWraps(vaultID, targetDeviceID string, epoch *int64) (*crypto.ListKeyWrapsResponse, error) {
	var currentEpoch int64
	err := s.db.QueryRow(`SELECT current_epoch FROM vaults WHERE vault_id = ?`, vaultID).Scan(&currentEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	wraps, err := s.queryKeyWraps(vaultID, targetDeviceID, epoch)
	if err != nil {
		return nil, err
	}
	return &crypto.ListKeyWrapsResponse{
		VaultID:      vaultID,
		CurrentEpoch: currentEpoch,
		KeyWraps:     wraps,
	}, nil
}

func (s *Store) queryKeyWraps(vaultID, targetDeviceID string, epoch *int64) ([]crypto.KeyWrap, error) {
	var rows *sql.Rows
	var err error
	if epoch != nil {
		rows, err = s.db.Query(
			`SELECT vault_id, epoch, sender_device_id, target_device_id, eph_pub, nonce, ciphertext, signature
			 FROM key_wraps
			 WHERE vault_id = ? AND target_device_id = ? AND epoch = ?
			 ORDER BY epoch ASC, id ASC`,
			vaultID, targetDeviceID, *epoch,
		)
	} else {
		rows, err = s.db.Query(
			`SELECT vault_id, epoch, sender_device_id, target_device_id, eph_pub, nonce, ciphertext, signature
			 FROM key_wraps
			 WHERE vault_id = ? AND target_device_id = ?
			 ORDER BY epoch ASC, id ASC`,
			vaultID, targetDeviceID,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	wraps := make([]crypto.KeyWrap, 0)
	for rows.Next() {
		var kw crypto.KeyWrap
		if err := rows.Scan(
			&kw.VaultID, &kw.Epoch, &kw.SenderDeviceID, &kw.TargetDeviceID,
			&kw.EphPub, &kw.Nonce, &kw.Ciphertext, &kw.Signature,
		); err != nil {
			return nil, err
		}
		wraps = append(wraps, kw)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return wraps, nil
}

// PutBlobMetadata inserts or updates metadata for an uploaded blob, enforcing single-vault ownership.
func (s *Store) PutBlobMetadata(meta BlobMetadata) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackQuietly(tx)

	var existingVault string
	err = tx.QueryRow(`SELECT vault_id FROM blobs WHERE blob_id = ?`, meta.BlobID).Scan(&existingVault)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.Exec(
			`INSERT INTO blobs(blob_id, vault_id, uploader_device_id, size, sha256, file_path, expires_at, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			meta.BlobID, meta.VaultID, meta.UploaderDeviceID, meta.Size, meta.SHA256, meta.FilePath, meta.ExpiresAt, meta.CreatedAt,
		); err != nil {
			return err
		}
	case err != nil:
		return err
	case existingVault != meta.VaultID:
		return ErrBlobConflict
	default:
		var refCount int
		if err := tx.QueryRow(
			`SELECT COUNT(*) FROM items WHERE vault_id = ? AND blob_id = ?`,
			meta.VaultID, meta.BlobID,
		).Scan(&refCount); err != nil {
			return err
		}
		if refCount > 0 {
			return ErrBlobConflict
		}
		if _, err := tx.Exec(
			`UPDATE blobs SET uploader_device_id = ?, size = ?, sha256 = ?, file_path = ?, expires_at = ?, created_at = ?
			 WHERE blob_id = ? AND vault_id = ?`,
			meta.UploaderDeviceID, meta.Size, meta.SHA256, meta.FilePath, meta.ExpiresAt, meta.CreatedAt, meta.BlobID, meta.VaultID,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetBlobMetadata retrieves metadata for blobID.
func (s *Store) GetBlobMetadata(blobID string) (*BlobMetadata, error) {
	var m BlobMetadata
	err := s.db.QueryRow(
		`SELECT blob_id, vault_id, uploader_device_id, size, sha256, file_path, expires_at, created_at
		 FROM blobs WHERE blob_id = ?`,
		blobID,
	).Scan(&m.BlobID, &m.VaultID, &m.UploaderDeviceID, &m.Size, &m.SHA256, &m.FilePath, &m.ExpiresAt, &m.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// CreateItem validates blob references and epoch bounds, persists the item, assigns a monotonic seq, and logs item_created.
func (s *Store) CreateItem(item crypto.SyncItem, nowMs int64) (*CreateItemResult, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer rollbackQuietly(tx)

	var currentEpoch int64
	err = tx.QueryRow(`SELECT current_epoch FROM vaults WHERE vault_id = ?`, item.VaultID).Scan(&currentEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if item.Epoch <= 0 || item.Epoch > currentEpoch {
		return nil, ErrEpochMismatch
	}

	var existingID string
	if err := tx.QueryRow(`SELECT item_id FROM items WHERE item_id = ?`, item.ItemID).Scan(&existingID); err == nil {
		return nil, ErrItemExists
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	if item.BlobID != "" {
		var blobVault, blobSHA string
		var blobSize, blobExpires int64
		err := tx.QueryRow(
			`SELECT vault_id, size, sha256, expires_at FROM blobs WHERE blob_id = ?`,
			item.BlobID,
		).Scan(&blobVault, &blobSize, &blobSHA, &blobExpires)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrBlobNotFound
		}
		if err != nil {
			return nil, err
		}
		if blobVault != item.VaultID {
			return nil, ErrForbidden
		}
		if blobExpires > 0 && blobExpires <= nowMs {
			return nil, ErrBlobExpired
		}
		if blobSHA != item.CiphertextSHA256 || blobSize != item.BlobSize {
			return nil, ErrBlobMismatch
		}
	}

	ev, err := appendEventTx(tx, item.VaultID, "item_created", item.ItemID, item, nowMs)
	if err != nil {
		return nil, err
	}

	burnInt := 0
	if item.BurnAfterRead {
		burnInt = 1
	}
	if _, err := tx.Exec(
		`INSERT INTO items(item_id, vault_id, sender_device_id, epoch, kind, blob_id, blob_size, inline_payload, nonce, ciphertext_sha256, expires_at, burn_after_read, signature, seq, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.ItemID, item.VaultID, item.SenderDeviceID, item.Epoch, item.Kind,
		item.BlobID, item.BlobSize, item.InlinePayload, item.Nonce,
		item.CiphertextSHA256, item.ExpiresAt, burnInt, item.Signature, ev.Seq, nowMs,
	); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &CreateItemResult{
		Seq:       ev.Seq,
		CreatedAt: nowMs,
		Event:     ev,
	}, nil
}

// ListEventsAfter returns vault events with seq > after, filtering out deleted or expired item_created events.
func (s *Store) ListEventsAfter(vaultID string, after int64, limit int, nowMs int64) (*crypto.ListEventsResponse, error) {
	var latestSeq int64
	err := s.db.QueryRow(`SELECT last_seq FROM vaults WHERE vault_id = ?`, vaultID).Scan(&latestSeq)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	rows, err := s.db.Query(
		`SELECT e.seq, e.type, e.vault_id, e.created_at, e.payload_json
		 FROM events e
		 LEFT JOIN items i
		   ON e.type = 'item_created' AND i.vault_id = e.vault_id AND i.item_id = e.ref_item_id
		 WHERE e.vault_id = ? AND e.seq > ?
		   AND (e.type != 'item_created' OR (i.item_id IS NOT NULL AND (i.expires_at = 0 OR i.expires_at > ?)))
		 ORDER BY e.seq ASC
		 LIMIT ?`,
		vaultID, after, nowMs, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	events := make([]crypto.Event, 0)
	for rows.Next() {
		var ev crypto.Event
		var payloadJSON string
		if err := rows.Scan(&ev.Seq, &ev.Type, &ev.VaultID, &ev.CreatedAt, &payloadJSON); err != nil {
			return nil, err
		}
		ev.Payload = json.RawMessage(payloadJSON)
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return &crypto.ListEventsResponse{
		LatestSeq: latestSeq,
		Events:    events,
	}, nil
}

// DeleteItem removes an item and its associated blob metadata inside a transaction and logs item_deleted.
func (s *Store) DeleteItem(vaultID, itemID string, nowMs int64) (*DeleteItemResult, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer rollbackQuietly(tx)

	var blobID string
	err = tx.QueryRow(
		`SELECT blob_id FROM items WHERE item_id = ? AND vault_id = ?`,
		itemID, vaultID,
	).Scan(&blobID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	if _, err := tx.Exec(`DELETE FROM items WHERE item_id = ? AND vault_id = ?`, itemID, vaultID); err != nil {
		return nil, err
	}

	var blobFilePath string
	if blobID != "" {
		err = tx.QueryRow(
			`SELECT file_path FROM blobs WHERE blob_id = ? AND vault_id = ?`,
			blobID, vaultID,
		).Scan(&blobFilePath)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			if _, err := tx.Exec(`DELETE FROM blobs WHERE blob_id = ? AND vault_id = ?`, blobID, vaultID); err != nil {
				return nil, err
			}
		}
	}

	payload := struct {
		ItemID string `json:"item_id"`
	}{ItemID: itemID}
	ev, err := appendEventTx(tx, vaultID, "item_deleted", itemID, payload, nowMs)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &DeleteItemResult{
		BlobFilePath: blobFilePath,
		Event:        ev,
	}, nil
}

// PurgeExpired removes expired pairings, nonces, items, and blobs, returning file paths of deleted blobs.
func (s *Store) PurgeExpired(nowMs int64) ([]string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer rollbackQuietly(tx)

	if _, err := tx.Exec(`DELETE FROM pairings WHERE expires_at <= ?`, nowMs); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM nonces WHERE expires_at <= ?`, nowMs); err != nil {
		return nil, err
	}

	rows, err := tx.Query(
		`SELECT DISTINCT blob_id FROM items WHERE expires_at > 0 AND expires_at <= ? AND blob_id != ''`,
		nowMs,
	)
	if err != nil {
		return nil, err
	}
	expiredItemBlobs := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		expiredItemBlobs = append(expiredItemBlobs, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	if _, err := tx.Exec(`DELETE FROM items WHERE expires_at > 0 AND expires_at <= ?`, nowMs); err != nil {
		return nil, err
	}

	var blobQuery strings.Builder
	args := []any{nowMs}
	blobQuery.WriteString(`SELECT blob_id, file_path FROM blobs WHERE (expires_at > 0 AND expires_at <= ?)`)
	if len(expiredItemBlobs) > 0 {
		blobQuery.WriteString(` OR (blob_id IN (`)
		for i, id := range expiredItemBlobs {
			if i > 0 {
				blobQuery.WriteByte(',')
			}
			blobQuery.WriteByte('?')
			args = append(args, id)
		}
		blobQuery.WriteString(`) AND NOT EXISTS (SELECT 1 FROM items WHERE items.blob_id = blobs.blob_id))`)
	}

	blobRows, err := tx.Query(blobQuery.String(), args...)
	if err != nil {
		return nil, err
	}
	blobIDs := make([]string, 0)
	filePaths := make([]string, 0)
	for blobRows.Next() {
		var id, path string
		if err := blobRows.Scan(&id, &path); err != nil {
			_ = blobRows.Close()
			return nil, err
		}
		blobIDs = append(blobIDs, id)
		if path != "" {
			filePaths = append(filePaths, path)
		}
	}
	if err := blobRows.Err(); err != nil {
		_ = blobRows.Close()
		return nil, err
	}
	_ = blobRows.Close()

	if len(blobIDs) > 0 {
		var delQuery strings.Builder
		delArgs := make([]any, 0, len(blobIDs))
		delQuery.WriteString(`DELETE FROM blobs WHERE blob_id IN (`)
		for i, id := range blobIDs {
			if i > 0 {
				delQuery.WriteByte(',')
			}
			delQuery.WriteByte('?')
			delArgs = append(delArgs, id)
		}
		delQuery.WriteByte(')')
		if _, err := tx.Exec(delQuery.String(), delArgs...); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return filePaths, nil
}

func insertKeyWrapTx(tx *sql.Tx, kw crypto.KeyWrap, nowMs int64) error {
	_, err := tx.Exec(
		`INSERT INTO key_wraps(vault_id, epoch, sender_device_id, target_device_id, eph_pub, nonce, ciphertext, signature, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(vault_id, epoch, target_device_id) DO UPDATE SET
		   sender_device_id = excluded.sender_device_id,
		   eph_pub = excluded.eph_pub,
		   nonce = excluded.nonce,
		   ciphertext = excluded.ciphertext,
		   signature = excluded.signature,
		   created_at = excluded.created_at`,
		kw.VaultID, kw.Epoch, kw.SenderDeviceID, kw.TargetDeviceID,
		kw.EphPub, kw.Nonce, kw.Ciphertext, kw.Signature, nowMs,
	)
	return err
}

func appendEventTx(tx *sql.Tx, vaultID, eventType, refItemID string, payload any, nowMs int64) (crypto.Event, error) {
	var seq int64
	if err := tx.QueryRow(
		`UPDATE vaults SET last_seq = last_seq + 1 WHERE vault_id = ? RETURNING last_seq`,
		vaultID,
	).Scan(&seq); err != nil {
		return crypto.Event{}, err
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return crypto.Event{}, err
	}
	if _, err := tx.Exec(
		`INSERT INTO events(vault_id, seq, type, ref_item_id, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		vaultID, seq, eventType, refItemID, string(payloadBytes), nowMs,
	); err != nil {
		return crypto.Event{}, err
	}

	return crypto.Event{
		Seq:       seq,
		Type:      eventType,
		VaultID:   vaultID,
		CreatedAt: nowMs,
		Payload:   json.RawMessage(payloadBytes),
	}, nil
}

func rollbackQuietly(tx *sql.Tx) {
	_ = tx.Rollback()
}
