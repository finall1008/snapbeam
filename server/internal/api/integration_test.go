package api

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"snapbeam/server/internal/crypto"
	"snapbeam/server/internal/hub"
	"snapbeam/server/internal/store"
)

type testDevice struct {
	DeviceID    string
	Name        string
	Platform    string
	SignPrivB64 string
	SignPubB64  string
	KxPrivB64   string
	KxPubB64    string
}

func newTestDevice(t *testing.T, name, platform string) testDevice {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	kxPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate x25519 key: %v", err)
	}
	return testDevice{
		DeviceID:    uuid.NewString(),
		Name:        name,
		Platform:    platform,
		SignPrivB64: base64.StdEncoding.EncodeToString(priv.Seed()),
		SignPubB64:  base64.StdEncoding.EncodeToString(pub),
		KxPrivB64:   base64.StdEncoding.EncodeToString(kxPriv.Bytes()),
		KxPubB64:    base64.StdEncoding.EncodeToString(kxPriv.PublicKey().Bytes()),
	}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		t.Fatalf("rand read: %v", err)
	}
	return b
}

func signAndDo(
	t *testing.T,
	client *http.Client,
	baseURL string,
	dev testDevice,
	method string,
	pathWithQuery string,
	body []byte,
	tsMs int64,
	nonce string,
	contentType string,
) (*http.Response, []byte) {
	t.Helper()
	if nonce == "" {
		nonce = uuid.NewString()
	}
	if tsMs == 0 {
		tsMs = time.Now().UnixMilli()
	}
	bodySHA := crypto.SHA256Hex(body)
	canonical := crypto.CanonicalAuth(method, pathWithQuery, bodySHA, tsMs, nonce)
	sig, err := crypto.SignEd25519(dev.SignPrivB64, canonical)
	if err != nil {
		t.Fatalf("sign request: %v", err)
	}

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, baseURL+pathWithQuery, bodyReader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("X-SnapBeam-Device", dev.DeviceID)
	req.Header.Set("X-SnapBeam-Timestamp", strconv.FormatInt(tsMs, 10))
	req.Header.Set("X-SnapBeam-Nonce", nonce)
	req.Header.Set("X-SnapBeam-Signature", sig)

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, pathWithQuery, err)
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, respBytes
}

func signJSONRequest(
	t *testing.T,
	client *http.Client,
	baseURL string,
	dev testDevice,
	method string,
	pathWithQuery string,
	payload any,
) (*http.Response, []byte) {
	t.Helper()
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
	}
	return signAndDo(t, client, baseURL, dev, method, pathWithQuery, body, 0, "", "application/json")
}

func dialWSWithQuery(t *testing.T, baseURL string, dev testDevice) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	tsMs := time.Now().UnixMilli()
	nonce := uuid.NewString()
	canonical := crypto.CanonicalAuth(http.MethodGet, "/v1/ws", crypto.EmptySHA256Hex, tsMs, nonce)
	sig, err := crypto.SignEd25519(dev.SignPrivB64, canonical)
	if err != nil {
		t.Fatalf("sign ws query: %v", err)
	}
	wsURL := strings.Replace(baseURL, "http://", "ws://", 1) +
		fmt.Sprintf("/v1/ws?device=%s&ts=%d&nonce=%s&sig=%s",
			url.QueryEscape(dev.DeviceID),
			tsMs,
			url.QueryEscape(nonce),
			url.QueryEscape(sig),
		)
	return websocket.DefaultDialer.Dial(wsURL, nil)
}

func setupTestServer(t *testing.T, bootstrapToken string, nowFn func() int64) (*Server, *httptest.Server, string) {
	t.Helper()
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "snapbeam.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	wsHub := hub.NewHub()
	srv, err := NewServer(st, wsHub, Config{
		DataDir:        dataDir,
		BootstrapToken: bootstrapToken,
		NowFunc:        nowFn,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(func() {
		wsHub.CloseAll()
		ts.Close()
	})
	return srv, ts, dataDir
}

func assertErrorCode(t *testing.T, body []byte, wantCode string) {
	t.Helper()
	var errResp crypto.ErrorResponse
	if err := json.Unmarshal(body, &errResp); err != nil {
		t.Fatalf("unmarshal error response (%s): %v", string(body), err)
	}
	if errResp.Error.Code != wantCode {
		t.Fatalf("error code mismatch: got %q, want %q (body=%s)", errResp.Error.Code, wantCode, string(body))
	}
}

func TestEndToEndZeroKnowledgeFlow(t *testing.T) {
	_, ts, dataDir := setupTestServer(t, "", nil)
	client := ts.Client()
	baseURL := ts.URL

	// 1. Health check
	resp, err := client.Get(baseURL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	var health crypto.HealthResponse
	_ = json.NewDecoder(resp.Body).Decode(&health)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || health.Status != "ok" || health.Version != "v1" {
		t.Fatalf("unexpected healthz response: status=%d body=%+v", resp.StatusCode, health)
	}

	vaultID := uuid.NewString()
	alice := newTestDevice(t, "MacBook Pro", "macos")
	bob := newTestDevice(t, "Xiaomi 18 Pro", "android")
	epochKey1 := randomBytes(t, 32)
	nowMs := time.Now().UnixMilli()

	// 2. Alice bootstraps the vault
	aliceCert := crypto.DeviceCert{
		VaultID:        vaultID,
		DeviceID:       alice.DeviceID,
		Platform:       alice.Platform,
		SignPub:        alice.SignPubB64,
		KxPub:          alice.KxPubB64,
		IssuerDeviceID: alice.DeviceID,
		IssuedAt:       nowMs,
	}
	aliceCert.Signature, err = crypto.SignEd25519(alice.SignPrivB64, crypto.CanonicalDeviceCert(aliceCert))
	if err != nil {
		t.Fatalf("sign alice cert: %v", err)
	}

	aliceWrap1, err := crypto.WrapEpochKey(epochKey1, alice.KxPubB64, vaultID, 1, alice.DeviceID, alice.DeviceID, alice.SignPrivB64)
	if err != nil {
		t.Fatalf("wrap epoch1 for alice: %v", err)
	}

	bootPayload, _ := json.Marshal(crypto.BootstrapRequest{
		VaultID: vaultID,
		Device: crypto.DeviceInput{
			DeviceID: alice.DeviceID,
			Name:     alice.Name,
			Platform: alice.Platform,
			SignPub:  alice.SignPubB64,
			KxPub:    alice.KxPubB64,
		},
		DeviceCert: aliceCert,
		KeyWrap:    aliceWrap1,
	})
	bootResp, err := client.Post(baseURL+"/v1/vaults/bootstrap", "application/json", bytes.NewReader(bootPayload))
	if err != nil {
		t.Fatalf("POST /v1/vaults/bootstrap: %v", err)
	}
	bootBody, _ := io.ReadAll(bootResp.Body)
	_ = bootResp.Body.Close()
	if bootResp.StatusCode != http.StatusCreated {
		t.Fatalf("bootstrap failed: status=%d body=%s", bootResp.StatusCode, string(bootBody))
	}

	// 3. Alice creates pairing code
	pairResp, pairBytes := signJSONRequest(t, client, baseURL, alice, http.MethodPost, "/v1/vaults/"+vaultID+"/pairings", crypto.CreatePairingRequest{TTLSeconds: 300})
	if pairResp.StatusCode != http.StatusCreated {
		t.Fatalf("create pairing failed: status=%d body=%s", pairResp.StatusCode, string(pairBytes))
	}
	var pairing crypto.CreatePairingResponse
	if err := json.Unmarshal(pairBytes, &pairing); err != nil {
		t.Fatalf("unmarshal pairing: %v", err)
	}
	if pairing.PairCode == "" || pairing.VaultID != vaultID {
		t.Fatalf("unexpected pairing response: %+v", pairing)
	}

	// 4. Bob registers as pending
	regReq := crypto.RegisterDeviceRequest{
		PairCode: pairing.PairCode,
		DeviceID: bob.DeviceID,
		Name:     bob.Name,
		Platform: bob.Platform,
		SignPub:  bob.SignPubB64,
		KxPub:    bob.KxPubB64,
		IssuedAt: time.Now().UnixMilli(),
	}
	regReq.Signature, err = crypto.SignEd25519(bob.SignPrivB64, crypto.CanonicalRegister(regReq))
	if err != nil {
		t.Fatalf("sign bob register: %v", err)
	}
	regBytes, _ := json.Marshal(regReq)
	regHTTPResp, err := client.Post(baseURL+"/v1/devices/register", "application/json", bytes.NewReader(regBytes))
	if err != nil {
		t.Fatalf("POST /v1/devices/register: %v", err)
	}
	regRespBody, _ := io.ReadAll(regHTTPResp.Body)
	_ = regHTTPResp.Body.Close()
	if regHTTPResp.StatusCode != http.StatusCreated {
		t.Fatalf("register bob failed: status=%d body=%s", regHTTPResp.StatusCode, string(regRespBody))
	}
	var regResp crypto.RegisterDeviceResponse
	if err := json.Unmarshal(regRespBody, &regResp); err != nil {
		t.Fatalf("unmarshal register response: %v", err)
	}
	expectedSAS := crypto.ComputeSASCode(vaultID, bob.DeviceID, bob.SignPubB64, bob.KxPubB64)
	if regResp.Status != crypto.StatusPending || regResp.SASCode != expectedSAS {
		t.Fatalf("unexpected register response: %+v, expected SAS=%s", regResp, expectedSAS)
	}

	// Pending Bob can query /v1/devices/me/status, but gets 403 on active-only endpoints
	bobStatusResp, bobStatusBody := signJSONRequest(t, client, baseURL, bob, http.MethodGet, "/v1/devices/me/status", nil)
	if bobStatusResp.StatusCode != http.StatusOK {
		t.Fatalf("pending me/status failed: %d %s", bobStatusResp.StatusCode, string(bobStatusBody))
	}
	bobForbiddenResp, bobForbiddenBody := signJSONRequest(t, client, baseURL, bob, http.MethodGet, "/v1/devices", nil)
	if bobForbiddenResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for pending /v1/devices, got %d %s", bobForbiddenResp.StatusCode, string(bobForbiddenBody))
	}
	assertErrorCode(t, bobForbiddenBody, "device_pending")

	// 5. Alice lists devices and verifies SAS
	devListResp, devListBytes := signJSONRequest(t, client, baseURL, alice, http.MethodGet, "/v1/devices", nil)
	if devListResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/devices failed: %d %s", devListResp.StatusCode, string(devListBytes))
	}
	var devList crypto.ListDevicesResponse
	if err := json.Unmarshal(devListBytes, &devList); err != nil {
		t.Fatalf("unmarshal devices: %v", err)
	}
	if len(devList.Devices) != 2 {
		t.Fatalf("expected 2 devices, got %d", len(devList.Devices))
	}
	var foundBob bool
	for _, d := range devList.Devices {
		if d.DeviceID == bob.DeviceID {
			foundBob = true
			if d.Status != crypto.StatusPending || d.SASCode != expectedSAS {
				t.Fatalf("bob device mismatch: %+v", d)
			}
		}
	}
	if !foundBob {
		t.Fatalf("bob not found in device list")
	}

	// 6. Alice approves Bob and sends Epoch 1 KeyWrap
	bobCert := crypto.DeviceCert{
		VaultID:        vaultID,
		DeviceID:       bob.DeviceID,
		Platform:       bob.Platform,
		SignPub:        bob.SignPubB64,
		KxPub:          bob.KxPubB64,
		IssuerDeviceID: alice.DeviceID,
		IssuedAt:       time.Now().UnixMilli(),
	}
	bobCert.Signature, err = crypto.SignEd25519(alice.SignPrivB64, crypto.CanonicalDeviceCert(bobCert))
	if err != nil {
		t.Fatalf("sign bob cert: %v", err)
	}
	bobWrap1, err := crypto.WrapEpochKey(epochKey1, bob.KxPubB64, vaultID, 1, alice.DeviceID, bob.DeviceID, alice.SignPrivB64)
	if err != nil {
		t.Fatalf("wrap epoch1 for bob: %v", err)
	}
	appResp, appBytes := signJSONRequest(t, client, baseURL, alice, http.MethodPost, "/v1/devices/"+bob.DeviceID+"/approve", crypto.ApproveDeviceRequest{
		DeviceCert: bobCert,
		KeyWrap:    bobWrap1,
	})
	if appResp.StatusCode != http.StatusOK {
		t.Fatalf("approve bob failed: %d %s", appResp.StatusCode, string(appBytes))
	}

	// 7. Bob polls me/status and unwraps EpochKey[1]
	bobStatusResp, bobStatusBody = signJSONRequest(t, client, baseURL, bob, http.MethodGet, "/v1/devices/me/status", nil)
	if bobStatusResp.StatusCode != http.StatusOK {
		t.Fatalf("active me/status failed: %d %s", bobStatusResp.StatusCode, string(bobStatusBody))
	}
	var bobStatus crypto.DeviceStatusResponse
	if err := json.Unmarshal(bobStatusBody, &bobStatus); err != nil {
		t.Fatalf("unmarshal bob status: %v", err)
	}
	if bobStatus.Status != crypto.StatusActive || bobStatus.CurrentEpoch != 1 || len(bobStatus.KeyWraps) != 1 {
		t.Fatalf("unexpected bob active status: %+v", bobStatus)
	}
	bobEpochKey1, err := crypto.UnwrapEpochKey(bobStatus.KeyWraps[0], bob.KxPrivB64, alice.SignPubB64)
	if err != nil {
		t.Fatalf("bob unwrap epoch1: %v", err)
	}
	if !bytes.Equal(bobEpochKey1, epochKey1) {
		t.Fatalf("bob unwrapped epochKey1 mismatch")
	}

	// 8. Bob connects WebSocket (using query params) and tests JSON ping/pong
	bobWS, wsHTTPResp, err := dialWSWithQuery(t, baseURL, bob)
	if err != nil {
		t.Fatalf("bob WS dial failed: err=%v resp=%v", err, wsHTTPResp)
	}
	defer bobWS.Close()

	if err := bobWS.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatalf("ws write ping: %v", err)
	}
	_ = bobWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, pongMsg, err := bobWS.ReadMessage()
	if err != nil {
		t.Fatalf("ws read pong: %v", err)
	}
	if string(pongMsg) != `{"type":"pong"}` {
		t.Fatalf("unexpected pong response: %s", string(pongMsg))
	}

	// 9. Alice sends an inline text item and a >64KB image blob item
	textItemID := uuid.NewString()
	textContent := []byte("Hello SnapBeam 端到端加密剪贴板！")
	textMeta := crypto.ItemMeta{
		MIME:          "text/plain; charset=utf-8",
		OriginApp:     "com.apple.Notes",
		ContentSHA256: crypto.SHA256Hex(textContent),
		Route:         "clipboard",
		BurnAfterRead: false,
	}
	textItem, _, err := crypto.EncryptSyncItem(
		epochKey1, vaultID, textItemID, alice.DeviceID, 1, "text", "", textMeta,
		textContent, time.Now().Add(time.Hour).UnixMilli(), alice.SignPrivB64,
	)
	if err != nil {
		t.Fatalf("encrypt text item: %v", err)
	}
	itemResp1, itemBytes1 := signJSONRequest(t, client, baseURL, alice, http.MethodPost, "/v1/items", textItem)
	if itemResp1.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/items (text) failed: %d %s", itemResp1.StatusCode, string(itemBytes1))
	}

	largeImageID := uuid.NewString()
	largeBlobID := uuid.NewString()
	largeRawImage := randomBytes(t, 96*1024) // > 64KB
	imageMeta := crypto.ItemMeta{
		MIME:          "image/png",
		Filename:      "screenshot.png",
		OriginApp:     "com.apple.screencaptureui",
		ContentSHA256: crypto.SHA256Hex(largeRawImage),
		Route:         "inbox",
		BurnAfterRead: true,
	}
	imageItem, imageCiphertext, err := crypto.EncryptSyncItem(
		epochKey1, vaultID, largeImageID, alice.DeviceID, 1, "image", largeBlobID, imageMeta,
		largeRawImage, time.Now().Add(time.Hour).UnixMilli(), alice.SignPrivB64,
	)
	if err != nil {
		t.Fatalf("encrypt image item: %v", err)
	}
	if len(imageCiphertext) <= crypto.MaxInlineCiphertextBytes {
		t.Fatalf("expected large ciphertext > 64KB, got %d", len(imageCiphertext))
	}

	putBlobResp, putBlobBytes := signAndDo(
		t, client, baseURL, alice, http.MethodPut, "/v1/blobs/"+largeBlobID,
		imageCiphertext, 0, "", "application/octet-stream",
	)
	if putBlobResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT /v1/blobs failed: %d %s", putBlobResp.StatusCode, string(putBlobBytes))
	}

	itemResp2, itemBytes2 := signJSONRequest(t, client, baseURL, alice, http.MethodPost, "/v1/items", imageItem)
	if itemResp2.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/items (blob) failed: %d %s", itemResp2.StatusCode, string(itemBytes2))
	}

	// 10. Bob receives both item_created events via WS in real time
	var wsEvents []crypto.Event
	for len(wsEvents) < 2 {
		_ = bobWS.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, rawEv, err := bobWS.ReadMessage()
		if err != nil {
			t.Fatalf("bob WS read item_created: %v", err)
		}
		var ev crypto.Event
		if err := json.Unmarshal(rawEv, &ev); err != nil {
			t.Fatalf("unmarshal ws event: %v", err)
		}
		if ev.Type == "item_created" {
			wsEvents = append(wsEvents, ev)
		}
	}

	// Bob also fetches /v1/events and verifies both item_created events match WS
	evResp, evBytes := signJSONRequest(t, client, baseURL, bob, http.MethodGet, "/v1/events?after=0&limit=50", nil)
	if evResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/events failed: %d %s", evResp.StatusCode, string(evBytes))
	}
	var eventsList crypto.ListEventsResponse
	if err := json.Unmarshal(evBytes, &eventsList); err != nil {
		t.Fatalf("unmarshal events list: %v", err)
	}

	var gotTextItem, gotImageItem crypto.SyncItem
	for _, ev := range wsEvents {
		var si crypto.SyncItem
		if err := json.Unmarshal(ev.Payload, &si); err != nil {
			t.Fatalf("unmarshal sync item payload: %v", err)
		}
		switch si.ItemID {
		case textItemID:
			gotTextItem = si
		case largeImageID:
			gotImageItem = si
		}
	}
	if gotTextItem.ItemID != textItemID || gotImageItem.ItemID != largeImageID {
		t.Fatalf("did not receive both items via WS: %+v", wsEvents)
	}

	// Verify /v1/events contains both item_created events too
	var eventsItemCount int
	for _, ev := range eventsList.Events {
		if ev.Type == "item_created" {
			eventsItemCount++
		}
	}
	if eventsItemCount != 2 {
		t.Fatalf("expected 2 item_created events in /v1/events, got %d", eventsItemCount)
	}

	// Bob decrypts inline text item
	decTextMeta, decTextBytes, err := crypto.DecryptSyncItem(bobEpochKey1, gotTextItem, nil, alice.SignPubB64)
	if err != nil {
		t.Fatalf("decrypt text item: %v", err)
	}
	if !bytes.Equal(decTextBytes, textContent) || decTextMeta.MIME != textMeta.MIME {
		t.Fatalf("decrypted text mismatch: got %q meta=%+v", string(decTextBytes), decTextMeta)
	}

	// Bob downloads and decrypts large blob item
	blobResp, blobBytes := signJSONRequest(t, client, baseURL, bob, http.MethodGet, "/v1/blobs/"+gotImageItem.BlobID, nil)
	if blobResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/blobs failed: %d", blobResp.StatusCode)
	}
	decImgMeta, decImgBytes, err := crypto.DecryptSyncItem(bobEpochKey1, gotImageItem, blobBytes, alice.SignPubB64)
	if err != nil {
		t.Fatalf("decrypt large image item: %v", err)
	}
	if !bytes.Equal(decImgBytes, largeRawImage) || !decImgMeta.BurnAfterRead || decImgMeta.Filename != "screenshot.png" {
		t.Fatalf("decrypted image mismatch: len=%d meta=%+v", len(decImgBytes), decImgMeta)
	}

	// 11. burn_after_read triggers DELETE /v1/items/{id}
	delResp, delBytes := signJSONRequest(t, client, baseURL, bob, http.MethodDelete, "/v1/items/"+largeImageID, nil)
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /v1/items failed: %d %s", delResp.StatusCode, string(delBytes))
	}

	// Verify WS receives item_deleted
	_ = bobWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, delRawEv, err := bobWS.ReadMessage()
	if err != nil {
		t.Fatalf("read item_deleted ws event: %v", err)
	}
	var delEvent crypto.Event
	if err := json.Unmarshal(delRawEv, &delEvent); err != nil || delEvent.Type != "item_deleted" {
		t.Fatalf("expected item_deleted ws event, got %s", string(delRawEv))
	}

	// Verify blob endpoint returns 404, physical file is deleted, and /v1/events filters deleted item_created
	missingBlobResp, _ := signJSONRequest(t, client, baseURL, alice, http.MethodGet, "/v1/blobs/"+largeBlobID, nil)
	if missingBlobResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted blob, got %d", missingBlobResp.StatusCode)
	}
	blobDiskPath := filepath.Join(dataDir, "blobs", vaultID+"_"+largeBlobID)
	if _, err := os.Stat(blobDiskPath); !os.IsNotExist(err) {
		t.Fatalf("expected physical blob file %s to be deleted", blobDiskPath)
	}
	evAfterDelResp, evAfterDelBytes := signJSONRequest(t, client, baseURL, alice, http.MethodGet, "/v1/events?after=0&limit=50", nil)
	if evAfterDelResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/events after delete failed: %d", evAfterDelResp.StatusCode)
	}
	var afterDelList crypto.ListEventsResponse
	_ = json.Unmarshal(evAfterDelBytes, &afterDelList)
	for _, ev := range afterDelList.Events {
		if ev.Type == "item_created" {
			var si crypto.SyncItem
			_ = json.Unmarshal(ev.Payload, &si)
			if si.ItemID == largeImageID {
				t.Fatalf("deleted item_created should have been filtered from /v1/events")
			}
		}
	}

	// 12. Alice revokes Bob and rotates to Epoch 2
	epochKey2 := randomBytes(t, 32)
	revStmt := crypto.RevokeStatement{
		VaultID:        vaultID,
		TargetDeviceID: bob.DeviceID,
		NewEpoch:       2,
		IssuerDeviceID: alice.DeviceID,
		IssuedAt:       time.Now().UnixMilli(),
	}
	revStmt.Signature, err = crypto.SignEd25519(alice.SignPrivB64, crypto.CanonicalRevoke(revStmt))
	if err != nil {
		t.Fatalf("sign revoke: %v", err)
	}
	aliceWrap2, err := crypto.WrapEpochKey(epochKey2, alice.KxPubB64, vaultID, 2, alice.DeviceID, alice.DeviceID, alice.SignPrivB64)
	if err != nil {
		t.Fatalf("wrap epoch2 for alice: %v", err)
	}
	revResp, revBytes := signJSONRequest(t, client, baseURL, alice, http.MethodPost, "/v1/devices/"+bob.DeviceID+"/revoke", crypto.RevokeDeviceRequest{
		Revoke:   revStmt,
		KeyWraps: []crypto.KeyWrap{aliceWrap2},
	})
	if revResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke bob failed: %d %s", revResp.StatusCode, string(revBytes))
	}

	// 13. Verify Bob's WS is immediately disconnected
	_ = bobWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := bobWS.ReadMessage(); err == nil {
		t.Fatalf("expected Bob WS connection to be closed upon revocation")
	}

	// Verify Bob's subsequent protected HTTP and WS calls return 403 device_revoked
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/events"},
		{http.MethodGet, "/v1/devices"},
		{http.MethodGet, "/v1/keys/wraps"},
		{http.MethodPost, "/v1/items"},
	} {
		r, b := signJSONRequest(t, client, baseURL, bob, tc.method, tc.path, nil)
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("revoked bob %s %s: got status %d, want 403 (body=%s)", tc.method, tc.path, r.StatusCode, string(b))
		}
		assertErrorCode(t, b, "device_revoked")
	}

	_, wsRevokedResp, wsErr := dialWSWithQuery(t, baseURL, bob)
	if wsErr == nil || wsRevokedResp == nil || wsRevokedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on revoked Bob WS handshake, got err=%v resp=%v", wsErr, wsRevokedResp)
	}

	// Bob can still read me/status and has NO Epoch 2 KeyWrap
	bobRevStatusResp, bobRevStatusBytes := signJSONRequest(t, client, baseURL, bob, http.MethodGet, "/v1/devices/me/status", nil)
	if bobRevStatusResp.StatusCode != http.StatusOK {
		t.Fatalf("revoked bob me/status failed: %d %s", bobRevStatusResp.StatusCode, string(bobRevStatusBytes))
	}
	var bobRevStatus crypto.DeviceStatusResponse
	_ = json.Unmarshal(bobRevStatusBytes, &bobRevStatus)
	if bobRevStatus.Status != crypto.StatusRevoked || bobRevStatus.CurrentEpoch != 2 {
		t.Fatalf("unexpected revoked bob status: %+v", bobRevStatus)
	}
	for _, kw := range bobRevStatus.KeyWraps {
		if kw.Epoch >= 2 {
			t.Fatalf("revoked bob must not have epoch >= 2 key wrap, got %+v", kw)
		}
	}

	// 14. Alice publishes an Epoch 2 item; Bob cannot decrypt it with Epoch 1 key
	epoch2ItemID := uuid.NewString()
	epoch2Secret := []byte("Top secret after Bob revocation")
	epoch2Meta := crypto.ItemMeta{
		MIME:          "text/plain; charset=utf-8",
		OriginApp:     "com.apple.Terminal",
		ContentSHA256: crypto.SHA256Hex(epoch2Secret),
		Route:         "clipboard",
		BurnAfterRead: false,
	}
	epoch2Item, _, err := crypto.EncryptSyncItem(
		epochKey2, vaultID, epoch2ItemID, alice.DeviceID, 2, "text", "", epoch2Meta,
		epoch2Secret, time.Now().Add(time.Hour).UnixMilli(), alice.SignPrivB64,
	)
	if err != nil {
		t.Fatalf("encrypt epoch2 item: %v", err)
	}
	e2Resp, e2Bytes := signJSONRequest(t, client, baseURL, alice, http.MethodPost, "/v1/items", epoch2Item)
	if e2Resp.StatusCode != http.StatusCreated {
		t.Fatalf("create epoch2 item failed: %d %s", e2Resp.StatusCode, string(e2Bytes))
	}
	if _, _, err := crypto.DecryptSyncItem(bobEpochKey1, epoch2Item, nil, alice.SignPubB64); err == nil {
		t.Fatalf("bob must not be able to decrypt epoch 2 item with epoch 1 key")
	}

	// Alice fetches Epoch 2 wraps
	wrapsResp, wrapsBytes := signJSONRequest(t, client, baseURL, alice, http.MethodGet, "/v1/keys/wraps?epoch=2", nil)
	if wrapsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/keys/wraps?epoch=2 failed: %d %s", wrapsResp.StatusCode, string(wrapsBytes))
	}
	var wrapsList crypto.ListKeyWrapsResponse
	_ = json.Unmarshal(wrapsBytes, &wrapsList)
	if wrapsList.CurrentEpoch != 2 || len(wrapsList.KeyWraps) != 1 || wrapsList.KeyWraps[0].Epoch != 2 {
		t.Fatalf("unexpected epoch 2 wraps list: %+v", wrapsList)
	}
}

func TestAuthSecurityAndGC(t *testing.T) {
	var fakeNow atomic.Int64
	fakeNow.Store(time.Now().UnixMilli())

	srv, ts, dataDir := setupTestServer(t, "secret-boot-token", func() int64 {
		return fakeNow.Load()
	})
	client := ts.Client()
	baseURL := ts.URL

	vaultID := uuid.NewString()
	alice := newTestDevice(t, "Alice Mac", "macos")
	epochKey := randomBytes(t, 32)
	cert := crypto.DeviceCert{
		VaultID:        vaultID,
		DeviceID:       alice.DeviceID,
		Platform:       alice.Platform,
		SignPub:        alice.SignPubB64,
		KxPub:          alice.KxPubB64,
		IssuerDeviceID: alice.DeviceID,
		IssuedAt:       fakeNow.Load(),
	}
	cert.Signature, _ = crypto.SignEd25519(alice.SignPrivB64, crypto.CanonicalDeviceCert(cert))
	kw, _ := crypto.WrapEpochKey(epochKey, alice.KxPubB64, vaultID, 1, alice.DeviceID, alice.DeviceID, alice.SignPrivB64)
	bootPayload, _ := json.Marshal(crypto.BootstrapRequest{
		VaultID: vaultID,
		Device: crypto.DeviceInput{
			DeviceID: alice.DeviceID,
			Name:     alice.Name,
			Platform: alice.Platform,
			SignPub:  alice.SignPubB64,
			KxPub:    alice.KxPubB64,
		},
		DeviceCert: cert,
		KeyWrap:    kw,
	})

	// Bootstrap without token -> 401
	unauthBoot, err := client.Post(baseURL+"/v1/vaults/bootstrap", "application/json", bytes.NewReader(bootPayload))
	if err != nil {
		t.Fatalf("bootstrap without token: %v", err)
	}
	_ = unauthBoot.Body.Close()
	if unauthBoot.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when bootstrap token missing, got %d", unauthBoot.StatusCode)
	}

	// Bootstrap with valid token -> 201
	bootReq, _ := http.NewRequest(http.MethodPost, baseURL+"/v1/vaults/bootstrap", bytes.NewReader(bootPayload))
	bootReq.Header.Set("Content-Type", "application/json")
	bootReq.Header.Set("X-SnapBeam-Bootstrap-Token", "secret-boot-token")
	authBoot, err := client.Do(bootReq)
	if err != nil {
		t.Fatalf("bootstrap with token: %v", err)
	}
	_ = authBoot.Body.Close()
	if authBoot.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 with valid bootstrap token, got %d", authBoot.StatusCode)
	}

	// Replay protection: reusing same nonce -> 401 nonce_reused
	fixedNonce := "fixed-nonce-123456"
	tsNow := fakeNow.Load()
	r1, _ := signAndDo(t, client, baseURL, alice, http.MethodGet, "/v1/devices", nil, tsNow, fixedNonce, "")
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first request failed: %d", r1.StatusCode)
	}
	r2, b2 := signAndDo(t, client, baseURL, alice, http.MethodGet, "/v1/devices", nil, tsNow, fixedNonce, "")
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed nonce should return 401, got %d", r2.StatusCode)
	}
	assertErrorCode(t, b2, "nonce_reused")

	// Expired timestamp -> 401 timestamp_expired
	oldTs := fakeNow.Load() - crypto.AuthWindowMillis - 1000
	r3, b3 := signAndDo(t, client, baseURL, alice, http.MethodGet, "/v1/devices", nil, oldTs, uuid.NewString(), "")
	if r3.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired timestamp should return 401, got %d", r3.StatusCode)
	}
	assertErrorCode(t, b3, "timestamp_expired")

	// WS authentication via HTTP Headers
	wsTs := fakeNow.Load()
	wsNonce := uuid.NewString()
	wsSig, _ := crypto.SignEd25519(alice.SignPrivB64, crypto.CanonicalAuth(http.MethodGet, "/v1/ws", crypto.EmptySHA256Hex, wsTs, wsNonce))
	wsHeader := http.Header{}
	wsHeader.Set("X-SnapBeam-Device", alice.DeviceID)
	wsHeader.Set("X-SnapBeam-Timestamp", strconv.FormatInt(wsTs, 10))
	wsHeader.Set("X-SnapBeam-Nonce", wsNonce)
	wsHeader.Set("X-SnapBeam-Signature", wsSig)
	wsConn, _, err := websocket.DefaultDialer.Dial(strings.Replace(baseURL, "http://", "ws://", 1)+"/v1/ws", wsHeader)
	if err != nil {
		t.Fatalf("header-auth WS dial failed: %v", err)
	}
	_ = wsConn.Close()

	// Blob size > 25MB -> 413
	oversized := make([]byte, crypto.MaxBlobBytes+1)
	overResp, overBody := signAndDo(t, client, baseURL, alice, http.MethodPut, "/v1/blobs/"+uuid.NewString(), oversized, fakeNow.Load(), "", "application/octet-stream")
	if overResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >25MB blob, got %d %s", overResp.StatusCode, string(overBody))
	}

	// GC removes expired blob and item files
	expBlobID := uuid.NewString()
	expItemID := uuid.NewString()
	ct := randomBytes(t, 70*1024)
	expAt := fakeNow.Load() + 5000
	putReqBody := ct
	tsUpload := fakeNow.Load()
	nonceUpload := uuid.NewString()
	pathUpload := "/v1/blobs/" + expBlobID
	sigUpload, _ := crypto.SignEd25519(alice.SignPrivB64, crypto.CanonicalAuth(http.MethodPut, pathUpload, crypto.SHA256Hex(putReqBody), tsUpload, nonceUpload))
	httpPutReq, _ := http.NewRequest(http.MethodPut, baseURL+pathUpload, bytes.NewReader(putReqBody))
	httpPutReq.Header.Set("Content-Type", "application/octet-stream")
	httpPutReq.Header.Set("X-SnapBeam-Expires-At", strconv.FormatInt(expAt, 10))
	httpPutReq.Header.Set("X-SnapBeam-Device", alice.DeviceID)
	httpPutReq.Header.Set("X-SnapBeam-Timestamp", strconv.FormatInt(tsUpload, 10))
	httpPutReq.Header.Set("X-SnapBeam-Nonce", nonceUpload)
	httpPutReq.Header.Set("X-SnapBeam-Signature", sigUpload)
	putExpResp, err := client.Do(httpPutReq)
	if err != nil {
		t.Fatalf("PUT expired blob: %v", err)
	}
	_ = putExpResp.Body.Close()
	if putExpResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT expired blob status=%d", putExpResp.StatusCode)
	}

	item := crypto.SyncItem{
		ItemID:           expItemID,
		VaultID:          vaultID,
		SenderDeviceID:   alice.DeviceID,
		Epoch:            1,
		Kind:             "file",
		BlobID:           expBlobID,
		BlobSize:         int64(len(ct)),
		Nonce:            base64.StdEncoding.EncodeToString(randomBytes(t, 12)),
		CiphertextSHA256: crypto.SHA256Hex(ct),
		ExpiresAt:        expAt,
	}
	item.Signature, _ = crypto.SignEd25519(alice.SignPrivB64, crypto.CanonicalItem(item))
	createExpResp, _ := signAndDo(t, client, baseURL, alice, http.MethodPost, "/v1/items", mustJSON(t, item), fakeNow.Load(), "", "application/json")
	if createExpResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST expired-to-be item status=%d", createExpResp.StatusCode)
	}

	// Advance clock past expiry and run GC
	fakeNow.Add(10000)
	removed, err := srv.RunGC()
	if err != nil {
		t.Fatalf("RunGC: %v", err)
	}
	if removed != 1 {
		t.Fatalf("expected 1 removed blob file from GC, got %d", removed)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "blobs", vaultID+"_"+expBlobID)); !os.IsNotExist(err) {
		t.Fatalf("expected GC to remove physical blob file")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}
