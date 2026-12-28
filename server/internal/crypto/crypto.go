package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	// EmptySHA256Hex is the lowercase hex SHA-256 digest of an empty byte slice.
	EmptySHA256Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	// MaxInlineCiphertextBytes is the maximum raw ciphertext length allowed in inline_payload (64 KiB).
	MaxInlineCiphertextBytes = 65536

	// MaxBlobBytes is the maximum allowed raw blob upload size (25 MiB).
	MaxBlobBytes = 26214400

	// AuthWindowMillis is the anti-replay timestamp tolerance window (5 minutes).
	AuthWindowMillis int64 = 300000

	keyWrapSalt = "snapbeam-keywrap-salt-v1"
	itemKeySalt = "snapbeam-item-salt-v1"
)

const (
	StatusPending = "pending"
	StatusActive  = "active"
	StatusRevoked = "revoked"
)

// ErrorDetail represents the inner error payload in API error responses.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ErrorResponse is the standard JSON error envelope returned by all HTTP endpoints.
type ErrorResponse struct {
	Error ErrorDetail `json:"error"`
}

// HealthResponse represents GET /healthz output.
type HealthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

// DeviceInput represents device metadata submitted during vault bootstrap.
type DeviceInput struct {
	DeviceID string `json:"device_id"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
	SignPub  string `json:"sign_pub"`
	KxPub    string `json:"kx_pub"`
}

// DeviceCert represents an Ed25519 trust endorsement for a device in a vault.
type DeviceCert struct {
	VaultID        string `json:"vault_id"`
	DeviceID       string `json:"device_id"`
	Platform       string `json:"platform"`
	SignPub        string `json:"sign_pub"`
	KxPub          string `json:"kx_pub"`
	IssuerDeviceID string `json:"issuer_device_id"`
	IssuedAt       int64  `json:"issued_at"`
	Signature      string `json:"signature"`
}

// KeyWrap represents an X25519+HKDF+AES-256-GCM wrapped epoch key signed by the sender.
type KeyWrap struct {
	VaultID        string `json:"vault_id"`
	Epoch          int64  `json:"epoch"`
	SenderDeviceID string `json:"sender_device_id"`
	TargetDeviceID string `json:"target_device_id"`
	EphPub         string `json:"eph_pub"`
	Nonce          string `json:"nonce"`
	Ciphertext     string `json:"ciphertext"`
	Signature      string `json:"signature"`
}

// BootstrapRequest represents POST /v1/vaults/bootstrap payload.
type BootstrapRequest struct {
	VaultID    string      `json:"vault_id"`
	Device     DeviceInput `json:"device"`
	DeviceCert DeviceCert  `json:"device_cert"`
	KeyWrap    KeyWrap     `json:"key_wrap"`
}

// BootstrapResponse represents POST /v1/vaults/bootstrap response.
type BootstrapResponse struct {
	VaultID      string `json:"vault_id"`
	DeviceID     string `json:"device_id"`
	CurrentEpoch int64  `json:"current_epoch"`
}

// CreatePairingRequest represents POST /v1/vaults/{vault_id}/pairings payload.
type CreatePairingRequest struct {
	TTLSeconds int64 `json:"ttl_seconds"`
}

// CreatePairingResponse represents POST /v1/vaults/{vault_id}/pairings response.
type CreatePairingResponse struct {
	PairCode  string `json:"pair_code"`
	VaultID   string `json:"vault_id"`
	ExpiresAt int64  `json:"expires_at"`
}

// RegisterDeviceRequest represents POST /v1/devices/register payload.
type RegisterDeviceRequest struct {
	PairCode  string `json:"pair_code"`
	DeviceID  string `json:"device_id"`
	Name      string `json:"name"`
	Platform  string `json:"platform"`
	SignPub   string `json:"sign_pub"`
	KxPub     string `json:"kx_pub"`
	IssuedAt  int64  `json:"issued_at"`
	Signature string `json:"signature"`
}

// RegisterDeviceResponse represents POST /v1/devices/register response.
type RegisterDeviceResponse struct {
	VaultID  string `json:"vault_id"`
	DeviceID string `json:"device_id"`
	Status   string `json:"status"`
	SASCode  string `json:"sas_code"`
}

// DeviceStatusResponse represents GET /v1/devices/me/status response.
type DeviceStatusResponse struct {
	VaultID      string      `json:"vault_id"`
	DeviceID     string      `json:"device_id"`
	Status       string      `json:"status"`
	CurrentEpoch int64       `json:"current_epoch"`
	DeviceCert   *DeviceCert `json:"device_cert,omitempty"`
	KeyWraps     []KeyWrap   `json:"key_wraps"`
}

// DeviceRecord represents a device entry returned by GET /v1/devices.
type DeviceRecord struct {
	DeviceID   string      `json:"device_id"`
	Name       string      `json:"name"`
	Platform   string      `json:"platform"`
	Status     string      `json:"status"`
	SignPub    string      `json:"sign_pub"`
	KxPub      string      `json:"kx_pub"`
	SASCode    string      `json:"sas_code"`
	CreatedAt  int64       `json:"created_at"`
	DeviceCert *DeviceCert `json:"device_cert,omitempty"`
}

// ListDevicesResponse represents GET /v1/devices response.
type ListDevicesResponse struct {
	VaultID      string         `json:"vault_id"`
	CurrentEpoch int64          `json:"current_epoch"`
	Devices      []DeviceRecord `json:"devices"`
}

// ApproveDeviceRequest represents POST /v1/devices/{device_id}/approve payload.
type ApproveDeviceRequest struct {
	DeviceCert DeviceCert `json:"device_cert"`
	KeyWrap    KeyWrap    `json:"key_wrap"`
}

// ApproveDeviceResponse represents POST /v1/devices/{device_id}/approve response.
type ApproveDeviceResponse struct {
	DeviceID     string `json:"device_id"`
	Status       string `json:"status"`
	CurrentEpoch int64  `json:"current_epoch"`
}

// RevokeStatement represents the signed revocation declaration for epoch rotation.
type RevokeStatement struct {
	VaultID        string `json:"vault_id"`
	TargetDeviceID string `json:"target_device_id"`
	NewEpoch       int64  `json:"new_epoch"`
	IssuerDeviceID string `json:"issuer_device_id"`
	IssuedAt       int64  `json:"issued_at"`
	Signature      string `json:"signature"`
}

// RevokeDeviceRequest represents POST /v1/devices/{device_id}/revoke payload.
type RevokeDeviceRequest struct {
	Revoke   RevokeStatement `json:"revoke"`
	KeyWraps []KeyWrap       `json:"key_wraps"`
}

// RevokeDeviceResponse represents POST /v1/devices/{device_id}/revoke response.
type RevokeDeviceResponse struct {
	RevokedDeviceID string `json:"revoked_device_id"`
	CurrentEpoch    int64  `json:"current_epoch"`
}

// ListKeyWrapsResponse represents GET /v1/keys/wraps response.
type ListKeyWrapsResponse struct {
	VaultID      string    `json:"vault_id"`
	CurrentEpoch int64     `json:"current_epoch"`
	KeyWraps     []KeyWrap `json:"key_wraps"`
}

// PutBlobResponse represents PUT /v1/blobs/{blob_id} response.
type PutBlobResponse struct {
	BlobID string `json:"blob_id"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// SyncItem represents an encrypted sync item submitted to POST /v1/items.
type SyncItem struct {
	ItemID           string `json:"item_id"`
	VaultID          string `json:"vault_id"`
	SenderDeviceID   string `json:"sender_device_id"`
	Epoch            int64  `json:"epoch"`
	Kind             string `json:"kind"`
	BlobID           string `json:"blob_id"`
	BlobSize         int64  `json:"blob_size"`
	InlinePayload    string `json:"inline_payload"`
	Nonce            string `json:"nonce"`
	CiphertextSHA256 string `json:"ciphertext_sha256"`
	ExpiresAt        int64  `json:"expires_at"`
	BurnAfterRead    bool   `json:"burn_after_read"`
	Signature        string `json:"signature"`
}

// CreateItemResponse represents POST /v1/items response.
type CreateItemResponse struct {
	ItemID    string `json:"item_id"`
	Seq       int64  `json:"seq"`
	CreatedAt int64  `json:"created_at"`
}

// Event represents a persisted and WebSocket-broadcast vault event.
type Event struct {
	Seq       int64           `json:"seq"`
	Type      string          `json:"type"`
	VaultID   string          `json:"vault_id"`
	CreatedAt int64           `json:"created_at"`
	Payload   json.RawMessage `json:"payload"`
}

// ListEventsResponse represents GET /v1/events response.
type ListEventsResponse struct {
	LatestSeq int64   `json:"latest_seq"`
	Events    []Event `json:"events"`
}

// DeleteItemResponse represents DELETE /v1/items/{item_id} response.
type DeleteItemResponse struct {
	Deleted bool   `json:"deleted"`
	ItemID  string `json:"item_id"`
}

// ItemMeta represents the plaintext metadata header packed inside SyncItem ciphertext frames.
type ItemMeta struct {
	MIME          string `json:"mime"`
	Filename      string `json:"filename"`
	OriginApp     string `json:"origin_app"`
	ContentSHA256 string `json:"content_sha256"`
	Route         string `json:"route"`
	BurnAfterRead bool   `json:"burn_after_read"`
}

// ValidPlatform reports whether platform is one of the supported device platforms.
func ValidPlatform(platform string) bool {
	switch platform {
	case "macos", "android", "linux", "windows", "cli":
		return true
	default:
		return false
	}
}

// ValidItemKind reports whether kind is one of text, image, or file.
func ValidItemKind(kind string) bool {
	switch kind {
	case "text", "image", "file":
		return true
	default:
		return false
	}
}

// ValidRoute reports whether route is one of clipboard, inbox, or agent.
func ValidRoute(route string) bool {
	switch route {
	case "clipboard", "inbox", "agent":
		return true
	default:
		return false
	}
}

// IsValidLowerHexSHA256 verifies that s is a 64-character lowercase hexadecimal digest.
func IsValidLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// SHA256Hex returns the lowercase hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// DecodeB64Exact decodes standard Base64 and validates exact length if expectedLen > 0.
func DecodeB64Exact(s string, expectedLen int) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid base64: %w", err)
	}
	if expectedLen > 0 && len(raw) != expectedLen {
		return nil, fmt.Errorf("unexpected byte length: got %d, want %d", len(raw), expectedLen)
	}
	return raw, nil
}

// CanonicalAuth builds the 6-line request authentication canonical string.
func CanonicalAuth(methodUpper, pathWithQueryOrWSPath, bodySHA256Hex string, timestampMs int64, nonce string) string {
	return strings.Join([]string{
		"snapbeam-auth-v1",
		strings.ToUpper(methodUpper),
		pathWithQueryOrWSPath,
		bodySHA256Hex,
		strconv.FormatInt(timestampMs, 10),
		nonce,
	}, "\n")
}

// CanonicalDeviceCert builds the 8-line DeviceCert canonical string.
func CanonicalDeviceCert(cert DeviceCert) string {
	return strings.Join([]string{
		"snapbeam-device-cert-v1",
		cert.VaultID,
		cert.DeviceID,
		cert.Platform,
		cert.SignPub,
		cert.KxPub,
		cert.IssuerDeviceID,
		strconv.FormatInt(cert.IssuedAt, 10),
	}, "\n")
}

// CanonicalRegister builds the 8-line pending device registration self-proof string.
func CanonicalRegister(req RegisterDeviceRequest) string {
	return strings.Join([]string{
		"snapbeam-register-v1",
		req.PairCode,
		req.DeviceID,
		req.Platform,
		req.Name,
		req.SignPub,
		req.KxPub,
		strconv.FormatInt(req.IssuedAt, 10),
	}, "\n")
}

// CanonicalKeyWrapSig builds the 8-line KeyWrap signature canonical string.
func CanonicalKeyWrapSig(kw KeyWrap) string {
	return strings.Join([]string{
		"snapbeam-keywrap-sig-v1",
		kw.VaultID,
		strconv.FormatInt(kw.Epoch, 10),
		kw.SenderDeviceID,
		kw.TargetDeviceID,
		kw.EphPub,
		kw.Nonce,
		kw.Ciphertext,
	}, "\n")
}

// CanonicalItem builds the 11-line SyncItem signature canonical string.
func CanonicalItem(item SyncItem) string {
	return strings.Join([]string{
		"snapbeam-item-v1",
		item.VaultID,
		item.ItemID,
		item.SenderDeviceID,
		strconv.FormatInt(item.Epoch, 10),
		item.Kind,
		item.BlobID,
		item.Nonce,
		item.CiphertextSHA256,
		strconv.FormatInt(item.ExpiresAt, 10),
		strconv.FormatBool(item.BurnAfterRead),
	}, "\n")
}

// CanonicalRevoke builds the 6-line revocation declaration canonical string.
func CanonicalRevoke(rev RevokeStatement) string {
	return strings.Join([]string{
		"snapbeam-revoke-v1",
		rev.VaultID,
		rev.TargetDeviceID,
		strconv.FormatInt(rev.NewEpoch, 10),
		rev.IssuerDeviceID,
		strconv.FormatInt(rev.IssuedAt, 10),
	}, "\n")
}

// SASInput builds the SAS safety number hash input string.
func SASInput(vaultID, deviceID, signPubB64, kxPubB64 string) string {
	return strings.Join([]string{
		"snapbeam-sas-v1",
		vaultID,
		deviceID,
		signPubB64,
		kxPubB64,
	}, "\n")
}

// ComputeSASCode computes the deterministic 6-digit SAS verification code.
func ComputeSASCode(vaultID, deviceID, signPubB64, kxPubB64 string) string {
	sum := sha256.Sum256([]byte(SASInput(vaultID, deviceID, signPubB64, kxPubB64)))
	num := binary.BigEndian.Uint32(sum[:4]) % 1000000
	return fmt.Sprintf("%06d", num)
}

// SignEd25519 signs canonical UTF-8 bytes using a base64-encoded 32-byte Ed25519 seed.
func SignEd25519(seedB64, canonical string) (string, error) {
	seed, err := DecodeB64Exact(seedB64, ed25519.SeedSize)
	if err != nil {
		return "", fmt.Errorf("decode ed25519 seed: %w", err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	sig := ed25519.Sign(priv, []byte(canonical))
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyEd25519 verifies an Ed25519 signature over canonical UTF-8 bytes.
func VerifyEd25519(pubB64, canonical, sigB64 string) error {
	pub, err := DecodeB64Exact(pubB64, ed25519.PublicKeySize)
	if err != nil {
		return fmt.Errorf("decode ed25519 public key: %w", err)
	}
	sig, err := DecodeB64Exact(sigB64, ed25519.SignatureSize)
	if err != nil {
		return fmt.Errorf("decode ed25519 signature: %w", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte(canonical), sig) {
		return errors.New("ed25519 signature verification failed")
	}
	return nil
}

// KeyWrapAAD builds the AES-GCM associated data for KeyWrap encryption/decryption.
func KeyWrapAAD(vaultID string, epoch int64, senderDeviceID, targetDeviceID string) []byte {
	return []byte(fmt.Sprintf("keywrap:%s:%d:%s:%s", vaultID, epoch, senderDeviceID, targetDeviceID))
}

// DeriveKeyWrapKey derives the 32-byte AES-256-GCM wrapping key via HKDF-SHA256.
func DeriveKeyWrapKey(sharedSecret []byte, vaultID string, epoch int64, targetDeviceID string) ([]byte, error) {
	info := fmt.Sprintf("snapbeam-keywrap-v1:%s:%d:%s", vaultID, epoch, targetDeviceID)
	return hkdf.Key(sha256.New, sharedSecret, []byte(keyWrapSalt), info, 32)
}

// X25519SharedSecret computes the 32-byte X25519 ECDH shared secret from raw 32-byte keys.
func X25519SharedSecret(privRaw, pubRaw []byte) ([]byte, error) {
	curve := ecdh.X25519()
	priv, err := curve.NewPrivateKey(privRaw)
	if err != nil {
		return nil, fmt.Errorf("invalid x25519 private key: %w", err)
	}
	pub, err := curve.NewPublicKey(pubRaw)
	if err != nil {
		return nil, fmt.Errorf("invalid x25519 public key: %w", err)
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("x25519 ecdh failed: %w", err)
	}
	return shared, nil
}

// WrapEpochKeyWithEphemeral wraps an epoch key using caller-supplied ephemeral key and nonce.
// It returns the signed KeyWrap along with intermediate sharedSecret and wrapKey for deterministic testing.
func WrapEpochKeyWithEphemeral(
	epochKey, ephPrivRaw, targetKxPubRaw, nonce12 []byte,
	vaultID string, epoch int64,
	senderDeviceID, targetDeviceID, senderSignPrivB64 string,
) (KeyWrap, []byte, []byte, error) {
	if len(epochKey) != 32 {
		return KeyWrap{}, nil, nil, fmt.Errorf("epoch key must be 32 bytes, got %d", len(epochKey))
	}
	if len(nonce12) != 12 {
		return KeyWrap{}, nil, nil, fmt.Errorf("nonce must be 12 bytes, got %d", len(nonce12))
	}

	curve := ecdh.X25519()
	ephPriv, err := curve.NewPrivateKey(ephPrivRaw)
	if err != nil {
		return KeyWrap{}, nil, nil, fmt.Errorf("invalid ephemeral x25519 private key: %w", err)
	}
	targetPub, err := curve.NewPublicKey(targetKxPubRaw)
	if err != nil {
		return KeyWrap{}, nil, nil, fmt.Errorf("invalid target x25519 public key: %w", err)
	}
	sharedSecret, err := ephPriv.ECDH(targetPub)
	if err != nil {
		return KeyWrap{}, nil, nil, fmt.Errorf("x25519 ecdh failed: %w", err)
	}

	wrapKey, err := DeriveKeyWrapKey(sharedSecret, vaultID, epoch, targetDeviceID)
	if err != nil {
		return KeyWrap{}, nil, nil, fmt.Errorf("derive keywrap key: %w", err)
	}

	aad := KeyWrapAAD(vaultID, epoch, senderDeviceID, targetDeviceID)
	ciphertext, err := sealAESGCM(wrapKey, nonce12, epochKey, aad)
	if err != nil {
		return KeyWrap{}, nil, nil, err
	}

	kw := KeyWrap{
		VaultID:        vaultID,
		Epoch:          epoch,
		SenderDeviceID: senderDeviceID,
		TargetDeviceID: targetDeviceID,
		EphPub:         base64.StdEncoding.EncodeToString(ephPriv.PublicKey().Bytes()),
		Nonce:          base64.StdEncoding.EncodeToString(nonce12),
		Ciphertext:     base64.StdEncoding.EncodeToString(ciphertext),
	}
	sig, err := SignEd25519(senderSignPrivB64, CanonicalKeyWrapSig(kw))
	if err != nil {
		return KeyWrap{}, nil, nil, err
	}
	kw.Signature = sig
	return kw, sharedSecret, wrapKey, nil
}

// WrapEpochKey generates a fresh ephemeral X25519 key pair and random 12-byte nonce to wrap an epoch key.
func WrapEpochKey(
	epochKey []byte,
	targetKxPubB64 string,
	vaultID string, epoch int64,
	senderDeviceID, targetDeviceID, senderSignPrivB64 string,
) (KeyWrap, error) {
	targetKxPubRaw, err := DecodeB64Exact(targetKxPubB64, 32)
	if err != nil {
		return KeyWrap{}, fmt.Errorf("decode target kx_pub: %w", err)
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return KeyWrap{}, fmt.Errorf("generate ephemeral x25519 key: %w", err)
	}
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return KeyWrap{}, fmt.Errorf("generate keywrap nonce: %w", err)
	}
	kw, _, _, err := WrapEpochKeyWithEphemeral(
		epochKey, ephPriv.Bytes(), targetKxPubRaw, nonce,
		vaultID, epoch, senderDeviceID, targetDeviceID, senderSignPrivB64,
	)
	return kw, err
}

// UnwrapEpochKey verifies a KeyWrap signature and decrypts the 32-byte epoch key.
func UnwrapEpochKey(kw KeyWrap, myKxPrivB64, senderSignPubB64 string) ([]byte, error) {
	if err := VerifyEd25519(senderSignPubB64, CanonicalKeyWrapSig(kw), kw.Signature); err != nil {
		return nil, fmt.Errorf("verify keywrap signature: %w", err)
	}
	myKxPrivRaw, err := DecodeB64Exact(myKxPrivB64, 32)
	if err != nil {
		return nil, fmt.Errorf("decode my kx_priv: %w", err)
	}
	ephPubRaw, err := DecodeB64Exact(kw.EphPub, 32)
	if err != nil {
		return nil, fmt.Errorf("decode eph_pub: %w", err)
	}
	nonce, err := DecodeB64Exact(kw.Nonce, 12)
	if err != nil {
		return nil, fmt.Errorf("decode keywrap nonce: %w", err)
	}
	ciphertext, err := DecodeB64Exact(kw.Ciphertext, 0)
	if err != nil {
		return nil, fmt.Errorf("decode keywrap ciphertext: %w", err)
	}

	sharedSecret, err := X25519SharedSecret(myKxPrivRaw, ephPubRaw)
	if err != nil {
		return nil, err
	}
	wrapKey, err := DeriveKeyWrapKey(sharedSecret, kw.VaultID, kw.Epoch, kw.TargetDeviceID)
	if err != nil {
		return nil, fmt.Errorf("derive keywrap key: %w", err)
	}
	aad := KeyWrapAAD(kw.VaultID, kw.Epoch, kw.SenderDeviceID, kw.TargetDeviceID)
	epochKey, err := openAESGCM(wrapKey, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt keywrap: %w", err)
	}
	if len(epochKey) != 32 {
		return nil, fmt.Errorf("unwrapped epoch key length %d, want 32", len(epochKey))
	}
	return epochKey, nil
}

// DeriveItemKey derives the 32-byte per-item encryption key from epochKey via HKDF-SHA256.
func DeriveItemKey(epochKey []byte, vaultID, itemID string) ([]byte, error) {
	info := fmt.Sprintf("snapbeam-item-key-v1:%s:%s", vaultID, itemID)
	return hkdf.Key(sha256.New, epochKey, []byte(itemKeySalt), info, 32)
}

// ItemAAD builds the AES-GCM associated data for SyncItem encryption/decryption.
func ItemAAD(vaultID, itemID, senderDeviceID string, epoch int64, kind string) []byte {
	return []byte(fmt.Sprintf("item:%s:%s:%s:%d:%s", vaultID, itemID, senderDeviceID, epoch, kind))
}

// EncodePlaintextFrame encodes ItemMeta and rawContent into uint32_be(len(meta)) || meta || rawContent.
func EncodePlaintextFrame(meta ItemMeta, rawContent []byte) ([]byte, error) {
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("marshal item meta: %w", err)
	}
	frame := make([]byte, 4+len(metaBytes)+len(rawContent))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(metaBytes)))
	copy(frame[4:], metaBytes)
	copy(frame[4+len(metaBytes):], rawContent)
	return frame, nil
}

// DecodePlaintextFrame splits a SyncItem plaintext frame into ItemMeta and rawContent bytes.
func DecodePlaintextFrame(frame []byte) (ItemMeta, []byte, error) {
	if len(frame) < 4 {
		return ItemMeta{}, nil, errors.New("plaintext frame too short")
	}
	metaLen := binary.BigEndian.Uint32(frame[:4])
	if uint64(4)+uint64(metaLen) > uint64(len(frame)) {
		return ItemMeta{}, nil, errors.New("plaintext frame meta length exceeds frame size")
	}
	var meta ItemMeta
	if err := json.Unmarshal(frame[4:4+metaLen], &meta); err != nil {
		return ItemMeta{}, nil, fmt.Errorf("unmarshal item meta: %w", err)
	}
	rawContent := make([]byte, len(frame)-4-int(metaLen))
	copy(rawContent, frame[4+metaLen:])
	return meta, rawContent, nil
}

// EncryptSyncItemWithNonce encodes, encrypts, and signs a SyncItem with a caller-supplied 12-byte nonce.
// It returns the signed SyncItem, raw ciphertext bytes, derived itemKey, and plaintextFrame.
func EncryptSyncItemWithNonce(
	epochKey []byte,
	vaultID, itemID, senderDeviceID string,
	epoch int64,
	kind, blobID string,
	meta ItemMeta,
	rawContent, nonce12 []byte,
	expiresAt int64,
	senderSignPrivB64 string,
) (SyncItem, []byte, []byte, []byte, error) {
	if len(nonce12) != 12 {
		return SyncItem{}, nil, nil, nil, fmt.Errorf("nonce must be 12 bytes, got %d", len(nonce12))
	}
	if meta.ContentSHA256 == "" {
		meta.ContentSHA256 = SHA256Hex(rawContent)
	}

	itemKey, err := DeriveItemKey(epochKey, vaultID, itemID)
	if err != nil {
		return SyncItem{}, nil, nil, nil, fmt.Errorf("derive item key: %w", err)
	}

	frame, err := EncodePlaintextFrame(meta, rawContent)
	if err != nil {
		return SyncItem{}, nil, nil, nil, err
	}

	aad := ItemAAD(vaultID, itemID, senderDeviceID, epoch, kind)
	ciphertext, err := sealAESGCM(itemKey, nonce12, frame, aad)
	if err != nil {
		return SyncItem{}, nil, nil, nil, err
	}

	item := SyncItem{
		ItemID:           itemID,
		VaultID:          vaultID,
		SenderDeviceID:   senderDeviceID,
		Epoch:            epoch,
		Kind:             kind,
		BlobID:           blobID,
		Nonce:            base64.StdEncoding.EncodeToString(nonce12),
		CiphertextSHA256: SHA256Hex(ciphertext),
		ExpiresAt:        expiresAt,
		BurnAfterRead:    meta.BurnAfterRead,
	}
	if len(ciphertext) <= MaxInlineCiphertextBytes && blobID == "" {
		item.InlinePayload = base64.StdEncoding.EncodeToString(ciphertext)
	} else {
		item.BlobSize = int64(len(ciphertext))
	}

	sig, err := SignEd25519(senderSignPrivB64, CanonicalItem(item))
	if err != nil {
		return SyncItem{}, nil, nil, nil, err
	}
	item.Signature = sig
	return item, ciphertext, itemKey, frame, nil
}

// EncryptSyncItem encodes, encrypts, and signs a SyncItem using a fresh random 12-byte nonce.
func EncryptSyncItem(
	epochKey []byte,
	vaultID, itemID, senderDeviceID string,
	epoch int64,
	kind, blobID string,
	meta ItemMeta,
	rawContent []byte,
	expiresAt int64,
	senderSignPrivB64 string,
) (SyncItem, []byte, error) {
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return SyncItem{}, nil, fmt.Errorf("generate item nonce: %w", err)
	}
	item, ciphertext, _, _, err := EncryptSyncItemWithNonce(
		epochKey, vaultID, itemID, senderDeviceID, epoch, kind, blobID, meta, rawContent, nonce, expiresAt, senderSignPrivB64,
	)
	return item, ciphertext, err
}

// DecryptSyncItem verifies signature and ciphertext hash, decrypts, and decodes a SyncItem frame.
// If ciphertext is nil and item.InlinePayload is non-empty, it decodes item.InlinePayload automatically.
func DecryptSyncItem(epochKey []byte, item SyncItem, ciphertext []byte, senderSignPubB64 string) (ItemMeta, []byte, error) {
	if err := VerifyEd25519(senderSignPubB64, CanonicalItem(item), item.Signature); err != nil {
		return ItemMeta{}, nil, fmt.Errorf("verify item signature: %w", err)
	}
	if ciphertext == nil {
		if item.InlinePayload == "" {
			return ItemMeta{}, nil, errors.New("missing ciphertext and inline_payload")
		}
		var err error
		ciphertext, err = DecodeB64Exact(item.InlinePayload, 0)
		if err != nil {
			return ItemMeta{}, nil, fmt.Errorf("decode inline_payload: %w", err)
		}
	}
	if SHA256Hex(ciphertext) != item.CiphertextSHA256 {
		return ItemMeta{}, nil, errors.New("ciphertext sha256 mismatch")
	}

	nonce, err := DecodeB64Exact(item.Nonce, 12)
	if err != nil {
		return ItemMeta{}, nil, fmt.Errorf("decode item nonce: %w", err)
	}
	itemKey, err := DeriveItemKey(epochKey, item.VaultID, item.ItemID)
	if err != nil {
		return ItemMeta{}, nil, fmt.Errorf("derive item key: %w", err)
	}
	aad := ItemAAD(item.VaultID, item.ItemID, item.SenderDeviceID, item.Epoch, item.Kind)
	frame, err := openAESGCM(itemKey, nonce, ciphertext, aad)
	if err != nil {
		return ItemMeta{}, nil, fmt.Errorf("decrypt item ciphertext: %w", err)
	}

	meta, rawContent, err := DecodePlaintextFrame(frame)
	if err != nil {
		return ItemMeta{}, nil, err
	}
	if meta.ContentSHA256 != SHA256Hex(rawContent) {
		return ItemMeta{}, nil, errors.New("content sha256 mismatch")
	}
	return meta, rawContent, nil
}

func sealAESGCM(key, nonce, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes.NewCipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("cipher.NewGCM: %w", err)
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nil
}

func openAESGCM(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes.NewCipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("cipher.NewGCM: %w", err)
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}
