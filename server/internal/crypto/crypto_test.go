package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type testDeviceVector struct {
	DeviceID    string `json:"device_id"`
	Platform    string `json:"platform"`
	Name        string `json:"name"`
	SignPrivB64 string `json:"sign_priv_b64"`
	SignPubB64  string `json:"sign_pub_b64"`
	KxPrivB64   string `json:"kx_priv_b64"`
	KxPubB64    string `json:"kx_pub_b64"`
}

type testVectorsFile struct {
	VaultID string           `json:"vault_id"`
	Alice   testDeviceVector `json:"alice"`
	Bob     testDeviceVector `json:"bob"`
	Auth    struct {
		BodyB64       string `json:"body_b64"`
		BodySHA256Hex string `json:"body_sha256_hex"`
		Canonical     string `json:"canonical"`
		Method        string `json:"method"`
		Nonce         string `json:"nonce"`
		Path          string `json:"path"`
		SignatureB64  string `json:"signature_b64"`
		TimestampMs   int64  `json:"timestamp_ms"`
	} `json:"auth"`
	DeviceCert struct {
		Canonical      string `json:"canonical"`
		DeviceID       string `json:"device_id"`
		IssuedAt       int64  `json:"issued_at"`
		IssuerDeviceID string `json:"issuer_device_id"`
		Platform       string `json:"platform"`
		SignatureB64   string `json:"signature_b64"`
		VaultID        string `json:"vault_id"`
	} `json:"device_cert"`
	SAS struct {
		Input   string `json:"input"`
		SASCode string `json:"sas_code"`
	} `json:"sas"`
	KeyWrap struct {
		AAD            string `json:"aad"`
		CiphertextB64  string `json:"ciphertext_b64"`
		EphPrivB64     string `json:"eph_priv_b64"`
		EphPubB64      string `json:"eph_pub_b64"`
		Epoch          int64  `json:"epoch"`
		EpochKeyB64    string `json:"epoch_key_b64"`
		NonceB64       string `json:"nonce_b64"`
		SenderDeviceID string `json:"sender_device_id"`
		SharedSecret   string `json:"shared_secret_b64"`
		SigCanonical   string `json:"sig_canonical"`
		SignatureB64   string `json:"signature_b64"`
		TargetDeviceID string `json:"target_device_id"`
		WrapKeyB64     string `json:"wrap_key_b64"`
	} `json:"key_wrap"`
	ItemEncryption struct {
		AAD                 string `json:"aad"`
		BlobID              string `json:"blob_id"`
		BurnAfterRead       bool   `json:"burn_after_read"`
		CiphertextB64       string `json:"ciphertext_b64"`
		CiphertextSHA256Hex string `json:"ciphertext_sha256_hex"`
		Epoch               int64  `json:"epoch"`
		ExpiresAt           int64  `json:"expires_at"`
		ItemID              string `json:"item_id"`
		ItemKeyB64          string `json:"item_key_b64"`
		Kind                string `json:"kind"`
		MetaJSON            string `json:"meta_json"`
		NonceB64            string `json:"nonce_b64"`
		PlaintextFrameB64   string `json:"plaintext_frame_b64"`
		RawContentB64       string `json:"raw_content_b64"`
		SenderDeviceID      string `json:"sender_device_id"`
		SigCanonical        string `json:"sig_canonical"`
		SignatureB64        string `json:"signature_b64"`
	} `json:"item_encryption"`
	Revoke struct {
		Canonical      string `json:"canonical"`
		IssuedAt       int64  `json:"issued_at"`
		IssuerDeviceID string `json:"issuer_device_id"`
		NewEpoch       int64  `json:"new_epoch"`
		SignatureB64   string `json:"signature_b64"`
		TargetDeviceID string `json:"target_device_id"`
	} `json:"revoke"`
}

func loadVectors(t *testing.T) testVectorsFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "crypto_test_vectors.json"))
	if err != nil {
		t.Fatalf("read crypto_test_vectors.json: %v", err)
	}
	var v testVectorsFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("unmarshal crypto_test_vectors.json: %v", err)
	}
	return v
}

func TestCryptoVectors(t *testing.T) {
	v := loadVectors(t)

	// Verify key derivations match Alice and Bob public keys.
	for name, dev := range map[string]testDeviceVector{"alice": v.Alice, "bob": v.Bob} {
		seed, err := DecodeB64Exact(dev.SignPrivB64, ed25519.SeedSize)
		if err != nil {
			t.Fatalf("%s sign_priv: %v", name, err)
		}
		priv := ed25519.NewKeyFromSeed(seed)
		gotSignPub := base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
		if gotSignPub != dev.SignPubB64 {
			t.Fatalf("%s sign_pub mismatch: got %q, want %q", name, gotSignPub, dev.SignPubB64)
		}

		kxPrivRaw, err := DecodeB64Exact(dev.KxPrivB64, 32)
		if err != nil {
			t.Fatalf("%s kx_priv: %v", name, err)
		}
		kxPriv, err := ecdh.X25519().NewPrivateKey(kxPrivRaw)
		if err != nil {
			t.Fatalf("%s new x25519 priv: %v", name, err)
		}
		gotKxPub := base64.StdEncoding.EncodeToString(kxPriv.PublicKey().Bytes())
		if gotKxPub != dev.KxPubB64 {
			t.Fatalf("%s kx_pub mismatch: got %q, want %q", name, gotKxPub, dev.KxPubB64)
		}
	}

	t.Run("auth_canonical_and_sig", func(t *testing.T) {
		body, err := DecodeB64Exact(v.Auth.BodyB64, 0)
		if err != nil {
			t.Fatalf("decode auth body: %v", err)
		}
		bodySHA := SHA256Hex(body)
		if bodySHA != v.Auth.BodySHA256Hex {
			t.Fatalf("body_sha256_hex mismatch: got %q, want %q", bodySHA, v.Auth.BodySHA256Hex)
		}
		canonical := CanonicalAuth(v.Auth.Method, v.Auth.Path, bodySHA, v.Auth.TimestampMs, v.Auth.Nonce)
		if canonical != v.Auth.Canonical {
			t.Fatalf("auth canonical mismatch:\ngot:  %q\nwant: %q", canonical, v.Auth.Canonical)
		}
		sig, err := SignEd25519(v.Alice.SignPrivB64, canonical)
		if err != nil {
			t.Fatalf("sign auth: %v", err)
		}
		if sig != v.Auth.SignatureB64 {
			t.Fatalf("auth signature mismatch: got %q, want %q", sig, v.Auth.SignatureB64)
		}
		if err := VerifyEd25519(v.Alice.SignPubB64, canonical, sig); err != nil {
			t.Fatalf("verify auth: %v", err)
		}
	})

	t.Run("device_cert_canonical_and_sig", func(t *testing.T) {
		cert := DeviceCert{
			VaultID:        v.DeviceCert.VaultID,
			DeviceID:       v.DeviceCert.DeviceID,
			Platform:       v.DeviceCert.Platform,
			SignPub:        v.Bob.SignPubB64,
			KxPub:          v.Bob.KxPubB64,
			IssuerDeviceID: v.DeviceCert.IssuerDeviceID,
			IssuedAt:       v.DeviceCert.IssuedAt,
		}
		canonical := CanonicalDeviceCert(cert)
		if canonical != v.DeviceCert.Canonical {
			t.Fatalf("device_cert canonical mismatch:\ngot:  %q\nwant: %q", canonical, v.DeviceCert.Canonical)
		}
		sig, err := SignEd25519(v.Alice.SignPrivB64, canonical)
		if err != nil {
			t.Fatalf("sign device_cert: %v", err)
		}
		if sig != v.DeviceCert.SignatureB64 {
			t.Fatalf("device_cert signature mismatch: got %q, want %q", sig, v.DeviceCert.SignatureB64)
		}
		if err := VerifyEd25519(v.Alice.SignPubB64, canonical, sig); err != nil {
			t.Fatalf("verify device_cert: %v", err)
		}
	})

	t.Run("sas_code", func(t *testing.T) {
		input := SASInput(v.VaultID, v.Bob.DeviceID, v.Bob.SignPubB64, v.Bob.KxPubB64)
		if input != v.SAS.Input {
			t.Fatalf("sas input mismatch:\ngot:  %q\nwant: %q", input, v.SAS.Input)
		}
		code := ComputeSASCode(v.VaultID, v.Bob.DeviceID, v.Bob.SignPubB64, v.Bob.KxPubB64)
		if code != v.SAS.SASCode {
			t.Fatalf("sas_code mismatch: got %q, want %q", code, v.SAS.SASCode)
		}
	})

	t.Run("key_wrap", func(t *testing.T) {
		epochKey, err := DecodeB64Exact(v.KeyWrap.EpochKeyB64, 32)
		if err != nil {
			t.Fatalf("decode epoch_key: %v", err)
		}
		ephPriv, err := DecodeB64Exact(v.KeyWrap.EphPrivB64, 32)
		if err != nil {
			t.Fatalf("decode eph_priv: %v", err)
		}
		targetKxPub, err := DecodeB64Exact(v.Bob.KxPubB64, 32)
		if err != nil {
			t.Fatalf("decode bob kx_pub: %v", err)
		}
		nonce, err := DecodeB64Exact(v.KeyWrap.NonceB64, 12)
		if err != nil {
			t.Fatalf("decode keywrap nonce: %v", err)
		}
		aad := KeyWrapAAD(v.VaultID, v.KeyWrap.Epoch, v.KeyWrap.SenderDeviceID, v.KeyWrap.TargetDeviceID)
		if string(aad) != v.KeyWrap.AAD {
			t.Fatalf("keywrap aad mismatch: got %q, want %q", string(aad), v.KeyWrap.AAD)
		}

		kw, sharedSecret, wrapKey, err := WrapEpochKeyWithEphemeral(
			epochKey, ephPriv, targetKxPub, nonce,
			v.VaultID, v.KeyWrap.Epoch, v.KeyWrap.SenderDeviceID, v.KeyWrap.TargetDeviceID, v.Alice.SignPrivB64,
		)
		if err != nil {
			t.Fatalf("WrapEpochKeyWithEphemeral: %v", err)
		}
		if kw.EphPub != v.KeyWrap.EphPubB64 {
			t.Fatalf("eph_pub mismatch: got %q, want %q", kw.EphPub, v.KeyWrap.EphPubB64)
		}
		if gotShared := base64.StdEncoding.EncodeToString(sharedSecret); gotShared != v.KeyWrap.SharedSecret {
			t.Fatalf("shared_secret mismatch: got %q, want %q", gotShared, v.KeyWrap.SharedSecret)
		}
		if gotWrapKey := base64.StdEncoding.EncodeToString(wrapKey); gotWrapKey != v.KeyWrap.WrapKeyB64 {
			t.Fatalf("wrap_key mismatch: got %q, want %q", gotWrapKey, v.KeyWrap.WrapKeyB64)
		}
		if kw.Ciphertext != v.KeyWrap.CiphertextB64 {
			t.Fatalf("keywrap ciphertext mismatch: got %q, want %q", kw.Ciphertext, v.KeyWrap.CiphertextB64)
		}
		sigCanonical := CanonicalKeyWrapSig(kw)
		if sigCanonical != v.KeyWrap.SigCanonical {
			t.Fatalf("keywrap sig_canonical mismatch:\ngot:  %q\nwant: %q", sigCanonical, v.KeyWrap.SigCanonical)
		}
		if kw.Signature != v.KeyWrap.SignatureB64 {
			t.Fatalf("keywrap signature mismatch: got %q, want %q", kw.Signature, v.KeyWrap.SignatureB64)
		}

		unwrapped, err := UnwrapEpochKey(kw, v.Bob.KxPrivB64, v.Alice.SignPubB64)
		if err != nil {
			t.Fatalf("UnwrapEpochKey: %v", err)
		}
		if !bytes.Equal(unwrapped, epochKey) {
			t.Fatalf("unwrapped epoch_key mismatch: got %x, want %x", unwrapped, epochKey)
		}
	})

	t.Run("item_encryption", func(t *testing.T) {
		epochKey, err := DecodeB64Exact(v.KeyWrap.EpochKeyB64, 32)
		if err != nil {
			t.Fatalf("decode epoch_key: %v", err)
		}
		nonce, err := DecodeB64Exact(v.ItemEncryption.NonceB64, 12)
		if err != nil {
			t.Fatalf("decode item nonce: %v", err)
		}
		rawContent, err := DecodeB64Exact(v.ItemEncryption.RawContentB64, 0)
		if err != nil {
			t.Fatalf("decode raw_content: %v", err)
		}
		var meta ItemMeta
		if err := json.Unmarshal([]byte(v.ItemEncryption.MetaJSON), &meta); err != nil {
			t.Fatalf("unmarshal meta_json: %v", err)
		}
		aad := ItemAAD(v.VaultID, v.ItemEncryption.ItemID, v.ItemEncryption.SenderDeviceID, v.ItemEncryption.Epoch, v.ItemEncryption.Kind)
		if string(aad) != v.ItemEncryption.AAD {
			t.Fatalf("item aad mismatch: got %q, want %q", string(aad), v.ItemEncryption.AAD)
		}

		item, ciphertext, itemKey, plaintextFrame, err := EncryptSyncItemWithNonce(
			epochKey,
			v.VaultID,
			v.ItemEncryption.ItemID,
			v.ItemEncryption.SenderDeviceID,
			v.ItemEncryption.Epoch,
			v.ItemEncryption.Kind,
			v.ItemEncryption.BlobID,
			meta,
			rawContent,
			nonce,
			v.ItemEncryption.ExpiresAt,
			v.Alice.SignPrivB64,
		)
		if err != nil {
			t.Fatalf("EncryptSyncItemWithNonce: %v", err)
		}
		if gotItemKey := base64.StdEncoding.EncodeToString(itemKey); gotItemKey != v.ItemEncryption.ItemKeyB64 {
			t.Fatalf("item_key mismatch: got %q, want %q", gotItemKey, v.ItemEncryption.ItemKeyB64)
		}
		if gotFrame := base64.StdEncoding.EncodeToString(plaintextFrame); gotFrame != v.ItemEncryption.PlaintextFrameB64 {
			t.Fatalf("plaintext_frame mismatch: got %q, want %q", gotFrame, v.ItemEncryption.PlaintextFrameB64)
		}
		if gotCT := base64.StdEncoding.EncodeToString(ciphertext); gotCT != v.ItemEncryption.CiphertextB64 {
			t.Fatalf("ciphertext mismatch: got %q, want %q", gotCT, v.ItemEncryption.CiphertextB64)
		}
		if item.CiphertextSHA256 != v.ItemEncryption.CiphertextSHA256Hex {
			t.Fatalf("ciphertext_sha256_hex mismatch: got %q, want %q", item.CiphertextSHA256, v.ItemEncryption.CiphertextSHA256Hex)
		}
		sigCanonical := CanonicalItem(item)
		if sigCanonical != v.ItemEncryption.SigCanonical {
			t.Fatalf("item sig_canonical mismatch:\ngot:  %q\nwant: %q", sigCanonical, v.ItemEncryption.SigCanonical)
		}
		if item.Signature != v.ItemEncryption.SignatureB64 {
			t.Fatalf("item signature mismatch: got %q, want %q", item.Signature, v.ItemEncryption.SignatureB64)
		}

		gotMeta, gotContent, err := DecryptSyncItem(epochKey, item, nil, v.Alice.SignPubB64)
		if err != nil {
			t.Fatalf("DecryptSyncItem: %v", err)
		}
		if gotMeta != meta {
			t.Fatalf("decrypted meta mismatch: got %+v, want %+v", gotMeta, meta)
		}
		if !bytes.Equal(gotContent, rawContent) {
			t.Fatalf("decrypted rawContent mismatch: got %q, want %q", gotContent, rawContent)
		}
	})

	t.Run("revoke_canonical_and_sig", func(t *testing.T) {
		rev := RevokeStatement{
			VaultID:        v.VaultID,
			TargetDeviceID: v.Revoke.TargetDeviceID,
			NewEpoch:       v.Revoke.NewEpoch,
			IssuerDeviceID: v.Revoke.IssuerDeviceID,
			IssuedAt:       v.Revoke.IssuedAt,
		}
		canonical := CanonicalRevoke(rev)
		if canonical != v.Revoke.Canonical {
			t.Fatalf("revoke canonical mismatch:\ngot:  %q\nwant: %q", canonical, v.Revoke.Canonical)
		}
		sig, err := SignEd25519(v.Alice.SignPrivB64, canonical)
		if err != nil {
			t.Fatalf("sign revoke: %v", err)
		}
		if sig != v.Revoke.SignatureB64 {
			t.Fatalf("revoke signature mismatch: got %q, want %q", sig, v.Revoke.SignatureB64)
		}
		if err := VerifyEd25519(v.Alice.SignPubB64, canonical, sig); err != nil {
			t.Fatalf("verify revoke: %v", err)
		}
	})
}
