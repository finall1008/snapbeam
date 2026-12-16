package hub

import (
	"bytes"
	"encoding/json"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"snapbeam/server/internal/crypto"
)

const (
	writeWait  = 10 * time.Second
	pongWait   = 75 * time.Second
	pingPeriod = 30 * time.Second
	maxMsgSize = 65536
)

// Client represents a connected WebSocket device session managed by Hub.
type Client struct {
	VaultID  string
	DeviceID string

	hub     *Hub
	conn    *websocket.Conn
	send    chan []byte
	done    chan struct{}
	writeMu sync.Mutex
	closeMu sync.Once
}

// Hub manages active WebSocket client connections indexed by vault_id and device_id.
type Hub struct {
	mu     sync.RWMutex
	vaults map[string]map[string]map[*Client]struct{}
}

// NewHub creates a new WebSocket connection Hub.
func NewHub() *Hub {
	return &Hub{
		vaults: make(map[string]map[string]map[*Client]struct{}),
	}
}

// Register adds a WebSocket connection for (vaultID, deviceID) and starts its write pump.
func (h *Hub) Register(vaultID, deviceID string, conn *websocket.Conn) *Client {
	c := &Client{
		VaultID:  vaultID,
		DeviceID: deviceID,
		hub:      h,
		conn:     conn,
		send:     make(chan []byte, 128),
		done:     make(chan struct{}),
	}

	h.mu.Lock()
	devices, ok := h.vaults[vaultID]
	if !ok {
		devices = make(map[string]map[*Client]struct{})
		h.vaults[vaultID] = devices
	}
	conns, ok := devices[deviceID]
	if !ok {
		conns = make(map[*Client]struct{})
		devices[deviceID] = conns
	}
	conns[c] = struct{}{}
	h.mu.Unlock()

	go c.writePump()
	return c
}

// Unregister removes c from the Hub and closes its underlying WebSocket connection.
func (h *Hub) Unregister(c *Client) {
	if c == nil {
		return
	}
	h.mu.Lock()
	if devices, ok := h.vaults[c.VaultID]; ok {
		if conns, ok := devices[c.DeviceID]; ok {
			delete(conns, c)
			if len(conns) == 0 {
				delete(devices, c.DeviceID)
			}
		}
		if len(devices) == 0 {
			delete(h.vaults, c.VaultID)
		}
	}
	h.mu.Unlock()
	c.Close()
}

// BroadcastVault sends an event JSON frame to every connected device in vaultID.
func (h *Hub) BroadcastVault(vaultID string, event crypto.Event) {
	data, err := json.Marshal(event)
	if err != nil {
		return
	}

	h.mu.RLock()
	devices := h.vaults[vaultID]
	targets := make([]*Client, 0)
	for _, conns := range devices {
		for c := range conns {
			targets = append(targets, c)
		}
	}
	h.mu.RUnlock()

	for _, c := range targets {
		c.enqueue(data)
	}
}

// SendToDevice sends an event JSON frame to all active connections for (vaultID, deviceID).
func (h *Hub) SendToDevice(vaultID, deviceID string, event crypto.Event) {
	data, err := json.Marshal(event)
	if err != nil {
		return
	}

	h.mu.RLock()
	var targets []*Client
	if devices, ok := h.vaults[vaultID]; ok {
		if conns, ok := devices[deviceID]; ok {
			targets = make([]*Client, 0, len(conns))
			for c := range conns {
				targets = append(targets, c)
			}
		}
	}
	h.mu.RUnlock()

	for _, c := range targets {
		c.enqueue(data)
	}
}

// DisconnectDevice immediately removes and closes all WebSocket connections for (vaultID, deviceID).
func (h *Hub) DisconnectDevice(vaultID, deviceID string) {
	h.mu.Lock()
	var targets []*Client
	if devices, ok := h.vaults[vaultID]; ok {
		if conns, ok := devices[deviceID]; ok {
			targets = make([]*Client, 0, len(conns))
			for c := range conns {
				targets = append(targets, c)
			}
			delete(devices, deviceID)
		}
		if len(devices) == 0 {
			delete(h.vaults, vaultID)
		}
	}
	h.mu.Unlock()

	for _, c := range targets {
		c.CloseWithReason(websocket.ClosePolicyViolation, "device_revoked")
	}
}

// CloseAll disconnects all active WebSocket sessions across all vaults.
func (h *Hub) CloseAll() {
	h.mu.Lock()
	targets := make([]*Client, 0)
	for _, devices := range h.vaults {
		for _, conns := range devices {
			for c := range conns {
				targets = append(targets, c)
			}
		}
	}
	h.vaults = make(map[string]map[string]map[*Client]struct{})
	h.mu.Unlock()

	for _, c := range targets {
		c.CloseWithReason(websocket.CloseGoingAway, "server_shutdown")
	}
}

// ReadPump reads incoming frames and handles WebSocket Pong and text/JSON ping compatibility until closed.
func (c *Client) ReadPump() {
	defer c.hub.Unregister(c)

	c.conn.SetReadLimit(maxMsgSize)
	_ = c.conn.SetReadDeadline(time.Now().Add(pongWait))
	c.conn.SetPongHandler(func(string) error {
		return c.conn.SetReadDeadline(time.Now().Add(pongWait))
	})

	for {
		msgType, payload, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(pongWait))

		if msgType == websocket.TextMessage {
			c.handleTextMessage(payload)
		}
	}
}

func (c *Client) handleTextMessage(payload []byte) {
	trimmed := bytes.TrimSpace(payload)
	if string(trimmed) == "ping" {
		c.enqueue([]byte("pong"))
		return
	}
	var msg struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(trimmed, &msg) == nil && msg.Type == "ping" {
		c.enqueue([]byte(`{"type":"pong"}`))
	}
}

func (c *Client) enqueue(data []byte) {
	select {
	case <-c.done:
		return
	default:
	}
	select {
	case <-c.done:
	case c.send <- data:
	default:
		go c.hub.Unregister(c)
	}
}

func (c *Client) writePump() {
	ticker := time.NewTicker(pingPeriod)
	defer ticker.Stop()

	for {
		select {
		case <-c.done:
			return
		case msg := <-c.send:
			if err := c.writeMessage(websocket.TextMessage, msg); err != nil {
				c.hub.Unregister(c)
				return
			}
		case <-ticker.C:
			if err := c.writePing(); err != nil {
				c.hub.Unregister(c)
				return
			}
		}
	}
}

func (c *Client) writeMessage(msgType int, data []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return err
	}
	return c.conn.WriteMessage(msgType, data)
}

func (c *Client) writePing() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return err
	}
	return c.conn.WriteMessage(websocket.PingMessage, nil)
}

// Close closes the client connection cleanly.
func (c *Client) Close() {
	c.closeMu.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

// CloseWithReason sends a WebSocket close frame under write lock and closes the underlying connection.
func (c *Client) CloseWithReason(code int, reason string) {
	c.closeMu.Do(func() {
		close(c.done)
		c.writeMu.Lock()
		_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
		_ = c.conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason))
		c.writeMu.Unlock()
		_ = c.conn.Close()
	})
}
