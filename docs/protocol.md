# SnapBeam 零知识端到端加密协议规范（v1）

本文档为 SnapBeam 服务端（Go）、macOS 客户端（Swift）、Windows 客户端（WinUI 3 / C#）与 Android 客户端（Kotlin）的唯一权威协议与密码学契约。所有端实现必须逐字节遵循本文档，并通过 `docs/crypto_test_vectors.json` 中的全部测试向量校验。

---

## 1. 基础编码规范

- **Base64**：所有二进制字段在 JSON 与 Canonical 签名字符串中均使用 **RFC 4648 标准 Base64（带 `=` 填充，无换行，Go `base64.StdEncoding`）**。
- **Hex 哈希**：所有 SHA-256 哈希字符串均为 **小写 64 位十六进制（hex）**；空字节串的 SHA-256 为 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`。
- **时间戳**：所有时间戳均为 **Unix 毫秒整数（`int64`）**，十进制字符串序列化参与签名。
- **字符编码**：所有文本、Canonical 字符串与 JSON 均使用 **UTF-8**。

---

## 2. 独立设备身份与密码学原语

每台设备在首次初始化时于本地生成并持久化两对独立密钥（私钥永不离开本机）：

| 用途 | 算法 | 公钥长度 | 私钥格式 | 输出/签名长度 |
| :--- | :--- | :--- | :--- | :--- |
| 身份认证与消息签名 | `Ed25519` | 32 bytes (raw) | 32 bytes seed (raw) | 64 bytes |
| 密钥交换（KeyWrap） | `X25519` | 32 bytes (raw) | 32 bytes scalar (raw) | 32 bytes shared secret |
| 密钥派生 | `HKDF-SHA256` (RFC 5869) | - | - | 32 bytes |
| 对称认证加密 | `AES-256-GCM` | - | 32 bytes key | `nonce(12B)` + `ciphertext || tag(16B)` |

### Android JCA（API 33+）互操作 DER 前缀
Android 标准 JCA `Ed25519` / `X25519` 接口以 X.509 (`SubjectPublicKeyInfo`) 与 PKCS#8 (`PrivateKeyInfo`) 编码返回密钥，需用以下固定前缀与 32 字节 raw 密钥互转：

- **Ed25519 X.509 公钥前缀（12 bytes hex）**：`302a300506032b6570032100`
- **Ed25519 PKCS#8 私钥前缀（16 bytes hex）**：`302e020100300506032b657004220420`
- **X25519 X.509 公钥前缀（12 bytes hex）**：`302a300506032b656e032100`
- **X25519 PKCS#8 私钥前缀（16 bytes hex）**：`302e020100300506032b656e04220420`

转换规则：`raw32 = der[len(prefix)..]`，`der = prefix || raw32`。

---

## 3. 确定性 Canonical 签名与加密计算规范

所有签名均由签名方的 `Ed25519` 私钥对 UTF-8 编码的 Canonical 字符串直接签名，**不依赖 JSON 字段排序**。

### 3.1 HTTP / WebSocket 请求鉴权签名
- HTTP 请求头：
  - `X-SnapBeam-Device`: `{device_id}`
  - `X-SnapBeam-Timestamp`: `{timestamp_ms}`
  - `X-SnapBeam-Nonce`: `{nonce}`（建议 UUID 或 16B hex/base64，长度 8..128）
  - `X-SnapBeam-Signature`: `{base64(Ed25519_Sign(auth_canonical))}`
- WebSocket `/v1/ws` 握手同样支持上述 HTTP Header，或使用等价 Query 参数：`?device={device_id}&ts={timestamp_ms}&nonce={nonce}&sig={url_encoded_b64}`。
  - 若使用 WS Query 参数方式，参与签名的 `{PATH_WITH_QUERY_OR_WS_PATH}` **固定为 `/v1/ws`**，且 `{BODY_SHA256_HEX}` 为空字节串的 SHA-256。
  - 若使用 HTTP Request（含 `GET /v1/events?after=0&limit=50` 等带查询串请求），`{PATH_WITH_QUERY_OR_WS_PATH}` 为 `RequestURI`（路径 + `?` + 原始 query，无 host）。
- Canonical 字符串格式（6 行，LF `\n` 分隔，末尾无多余换行）：
  ```text
  snapbeam-auth-v1
  {METHOD_UPPER}
  {PATH_WITH_QUERY_OR_WS_PATH}
  {BODY_SHA256_HEX}
  {TIMESTAMP_MS}
  {NONCE}
  ```
- 服务端防重放窗口：`|server_now_ms - timestamp_ms| <= 300000`（5 分钟），且 `(device_id, nonce)` 在 5 分钟内只允许使用一次。

### 3.2 DeviceCert 信任背书签名
当创始设备自举（自签 `issuer_device_id == device_id`）或受信任设备批准新设备时，签发 `DeviceCert`：
- Canonical 字符串（8 行，末尾无换行）：
  ```text
  snapbeam-device-cert-v1
  {vault_id}
  {device_id}
  {platform}
  {sign_pub_b64}
  {kx_pub_b64}
  {issuer_device_id}
  {issued_at}
  ```
- `platform` 取值：`macos` | `android` | `linux` | `windows` | `cli`。
- 设备注册自证签名（`POST /v1/devices/register` 时新设备提交）：
  ```text
  snapbeam-register-v1
  {pair_code}
  {device_id}
  {platform}
  {name}
  {sign_pub_b64}
  {kx_pub_b64}
  {issued_at}
  ```
  用新设备自己的 `Ed25519` 私钥签名，证明其确实持有声明的私钥。

### 3.3 6 位安全核验码（SAS Safety Number）
用于配对批准阶段核对设备身份，防止服务端中间人篡改公钥：
```text
sas_input = "snapbeam-sas-v1\n" + vault_id + "\n" + device_id + "\n" + sign_pub_b64 + "\n" + kx_pub_b64
h = SHA256(UTF8(sas_input))
code_num = uint32_be(h[0..4]) % 1000000
sas_code = fmt("%06d", code_num)   // UI 可格式化展示为 "XXX XXX"
```

### 3.4 EpochKey KeyWrap（每目标设备独立临时 X25519 封装）
将 32 字节空间对称密钥 `epoch_key` 封装给目标设备 `target_device_id`（公钥 `target.kx_pub`）：
1. 封装方生成临时 X25519 密钥对 `(eph_priv, eph_pub)` 与随机 12 字节 `nonce`。
2. 计算 ECDH 共享秘钥：
   `shared = X25519(eph_priv, target.kx_pub)`（32 bytes）
3. 派生 `wrap_key`（32 bytes）：
   - `salt = UTF8("snapbeam-keywrap-salt-v1")`
   - `info = UTF8("snapbeam-keywrap-v1:" + vault_id + ":" + epoch + ":" + target_device_id)`
   - `wrap_key = HKDF-SHA256(ikm=shared, salt=salt, info=info, len=32)`
4. 构造 AAD 与加密：
   - `aad = UTF8("keywrap:" + vault_id + ":" + epoch + ":" + sender_device_id + ":" + target_device_id)`
   - `ciphertext = AES-256-GCM(key=wrap_key, nonce=nonce, plaintext=epoch_key, aad=aad)`（输出 48 bytes = 32B 密文 + 16B tag）
5. 对 KeyWrap 信封进行 Ed25519 签名（8 行，末尾无换行）：
   ```text
   snapbeam-keywrap-sig-v1
   {vault_id}
   {epoch}
   {sender_device_id}
   {target_device_id}
   {eph_pub_b64}
   {nonce_b64}
   {ciphertext_b64}
   ```
6. 接收方解封流程：验证 `sender_device_id` 的信任背书与签名 -> 计算 `X25519(my_kx_priv, eph_pub)` -> 同公式派生 `wrap_key` 与 `aad` -> AES-GCM 解密得到 `epoch_key`。

### 3.5 SyncItem 加密与签名
1. **派生每条消息密钥 `item_key`（32 bytes）**：
   - `salt = UTF8("snapbeam-item-salt-v1")`
   - `info = UTF8("snapbeam-item-key-v1:" + vault_id + ":" + item_id)`
   - `item_key = HKDF-SHA256(ikm=epoch_key, salt=salt, info=info, len=32)`
2. **构造明文帧 `plaintext_frame`**：
   - `meta_json` UTF-8 字节序列化，字段：
     ```json
     {
       "mime": "text/plain; charset=utf-8",
       "filename": "",
       "origin_app": "com.twitter.android",
       "content_sha256": "<lower-hex-sha256-of-raw-content>",
       "route": "clipboard",
       "burn_after_read": false
     }
     ```
     `route` 取值：`clipboard` | `inbox` | `agent`。
   - 帧格式：`uint32_be(len(meta_json_utf8)) || meta_json_utf8 || raw_content_bytes`
3. **AES-256-GCM 加密**：
   - `aad = UTF8("item:" + vault_id + ":" + item_id + ":" + sender_device_id + ":" + epoch + ":" + kind)`
   - `kind` 取值：`text` | `image` | `file`
   - `ciphertext = AES-256-GCM(key=item_key, nonce=nonce_12B, plaintext=plaintext_frame, aad=aad)`（含末 16B tag）
   - 若 `len(ciphertext) <= 65536`（64 KB），放入 `inline_payload`（Base64），`blob_id = ""`，`blob_size = 0`。
   - 若 `len(ciphertext) > 65536`，先将原始 `ciphertext` 二进制通过 `PUT /v1/blobs/{blob_id}` 上传，`inline_payload = ""`，`blob_size = len(ciphertext)`。
4. **SyncItem 签名（11 行，末尾无换行）**：
   ```text
   snapbeam-item-v1
   {vault_id}
   {item_id}
   {sender_device_id}
   {epoch}
   {kind}
   {blob_id_or_empty}
   {nonce_b64}
   {ciphertext_sha256_hex}
   {expires_at}
   {burn_after_read_str}
   ```
   - `burn_after_read_str` 固定为 `"true"` 或 `"false"`。
   - `ciphertext_sha256_hex` 为原始二进制 `ciphertext`（含 16B GCM tag）的 SHA-256 小写 hex。

### 3.6 吊销声明签名（Revoke & Epoch 轮换）
当任一 `active` 设备吊销 `target_device_id` 并推进密钥代数至 `new_epoch = current_epoch + 1`：
- Canonical 字符串（6 行，末尾无换行）：
  ```text
  snapbeam-revoke-v1
  {vault_id}
  {target_device_id}
  {new_epoch}
  {issuer_device_id}
  {issued_at}
  ```
- 请求中必须同时附带发给**所有剩余 `active` 设备（含操作者自身，排除被吊销设备与 `pending` 设备）**的 `new_epoch` `key_wraps[]`。

---

## 4. HTTP & WebSocket API 契约

基础错误响应格式：`{"error": {"code": "string", "message": "string"}}`。

### 4.1 `GET /healthz`（免鉴权）
- 响应 `200`: `{"status":"ok","version":"v1"}`

### 4.2 `POST /v1/vaults/bootstrap`（免签名，可选 `X-SnapBeam-Bootstrap-Token`）
请求体：
```json
{
  "vault_id": "uuid-or-id",
  "device": {
    "device_id": "uuid-or-id",
    "name": "MacBook Pro",
    "platform": "macos",
    "sign_pub": "<b64>",
    "kx_pub": "<b64>"
  },
  "device_cert": {
    "vault_id": "...",
    "device_id": "...",
    "platform": "macos",
    "sign_pub": "<b64>",
    "kx_pub": "<b64>",
    "issuer_device_id": "<same as device_id>",
    "issued_at": 1797414000000,
    "signature": "<b64>"
  },
  "key_wrap": {
    "vault_id": "...",
    "epoch": 1,
    "sender_device_id": "...",
    "target_device_id": "...",
    "eph_pub": "<b64>",
    "nonce": "<b64>",
    "ciphertext": "<b64>",
    "signature": "<b64>"
  }
}
```
响应 `201`: `{"vault_id":"...","device_id":"...","current_epoch":1}`

### 4.3 `POST /v1/vaults/{vault_id}/pairings`（需 `active` 鉴权）
请求体：`{"ttl_seconds": 300}`（可选，默认 300，最大 900）
响应 `201`: `{"pair_code":"ABCD1234","vault_id":"...","expires_at":1797414300000}`

### 4.4 `POST /v1/devices/register`（免 `active` 鉴权，需有效 `pair_code` 与新设备自证签名）
请求体：
```json
{
  "pair_code": "ABCD1234",
  "device_id": "...",
  "name": "Xiaomi 18 Pro",
  "platform": "android",
  "sign_pub": "<b64>",
  "kx_pub": "<b64>",
  "issued_at": 1797414050000,
  "signature": "<b64 of snapbeam-register-v1>"
}
```
响应 `201`: `{"vault_id":"...","device_id":"...","status":"pending","sas_code":"123456"}`
服务端向同 Vault 在线 `active` 设备广播 `device_pending` WS 事件。

### 4.5 `GET /v1/devices/me/status`（允许 `pending` / `active` / `revoked` 设备自签名调用）
响应 `200`:
```json
{
  "vault_id": "...",
  "device_id": "...",
  "status": "pending|active|revoked",
  "current_epoch": 1,
  "device_cert": { ... },
  "key_wraps": [ ... ]
}
```

### 4.6 `GET /v1/devices`（需 `active` 鉴权）
响应 `200`:
```json
{
  "vault_id": "...",
  "current_epoch": 1,
  "devices": [
    {
      "device_id": "...",
      "name": "...",
      "platform": "...",
      "status": "pending|active|revoked",
      "sign_pub": "<b64>",
      "kx_pub": "<b64>",
      "sas_code": "123456",
      "created_at": 1797414000000,
      "device_cert": { ... }
    }
  ]
}
```

### 4.7 `POST /v1/devices/{device_id}/approve`（需 `active` 鉴权）
请求体：
```json
{
  "device_cert": { ... },
  "key_wrap": { ... }
}
```
- 校验 `device_cert.issuer_device_id == caller_device_id`、`device_cert.device_id == target`、签名有效且密钥匹配；
- 校验 `key_wrap.epoch == current_epoch`、`key_wrap.sender_device_id == caller_device_id`、`key_wrap.target_device_id == target`、签名有效；
- 事务置目标为 `active`，存储 `device_cert` 与 `key_wrap`，记录并广播 `device_approved`（给目标及同 Vault 设备）。
响应 `200`: `{"device_id":"...","status":"active","current_epoch":1}`

### 4.8 `POST /v1/devices/{device_id}/revoke`（需 `active` 鉴权）
请求体：
```json
{
  "revoke": {
    "vault_id": "...",
    "target_device_id": "...",
    "new_epoch": 2,
    "issuer_device_id": "...",
    "issued_at": 1797415000000,
    "signature": "<b64>"
  },
  "key_wraps": [ ... ]
}
```
- 校验 `new_epoch == current_epoch + 1`，吊销签名有效；
- 校验 `key_wraps` 完整覆盖 Vault 内**除 `target_device_id` 外的所有当前 `active` 设备**；
- 事务更新目标状态为 `revoked`，推进 `vault.current_epoch = new_epoch`，写入全部新 `key_wraps`；
- 立刻断开 `target_device_id` 的全部 WebSocket 连接；广播 `device_revoked` 与 `epoch_rotated` 事件。
- 被吊销设备之后任何受保护 API（除 `/v1/devices/me/status` 外）均返回 `403 {"error":{"code":"device_revoked",...}}`。
响应 `200`: `{"revoked_device_id":"...","current_epoch":2}`

### 4.9 `GET /v1/keys/wraps`（需 `active` 鉴权）
返回发给调用者设备的全部 `key_wraps`（支持可选 `?epoch=N`）：
`{"vault_id":"...","current_epoch":2,"key_wraps":[...]}`

### 4.10 `PUT /v1/blobs/{blob_id}` 与 `GET /v1/blobs/{blob_id}`（需 `active` 鉴权）
- `PUT`: Raw binary body（加密后的密文，最大 `26214400` 字节即 25MB），可选 Header `X-SnapBeam-Expires-At: <unix_ms>`。
  响应 `201`: `{"blob_id":"...","size":123456,"sha256":"..."}`
- `GET`: 返回 `application/octet-stream` 原始密文字节，校验同一 Vault 归属且未过期。

### 4.11 `POST /v1/items`（需 `active` 鉴权）
请求体：
```json
{
  "item_id": "uuid",
  "vault_id": "...",
  "sender_device_id": "...",
  "epoch": 1,
  "kind": "text|image|file",
  "blob_id": "",
  "blob_size": 0,
  "inline_payload": "<b64 ciphertext or empty>",
  "nonce": "<b64 12B>",
  "ciphertext_sha256": "<lower hex>",
  "expires_at": 1797500400000,
  "burn_after_read": false,
  "signature": "<b64>"
}
```
- 校验 `sender_device_id == caller_device_id`，`epoch <= current_epoch`（且等于或为合法历史允许范围，新发应为 `current_epoch`），验证 `Ed25519` 签名；
- 若传 `inline_payload`，计算其 decoded 字节长度 `<= 65536` 且 SHA-256 与 `ciphertext_sha256` 一致；若传 `blob_id`，确认 blob 存在且属于同 Vault；
- 落库并生成单调递增 `seq`，记录与广播 `item_created` 事件。
响应 `201`: `{"item_id":"...","seq":42,"created_at":1797414100000}`

### 4.12 `GET /v1/events?after={seq}&limit={limit}`（需 `active` 鉴权）
- 默认 `after=0`，`limit=100`（上限 500）；
- 返回 `seq > after` 的事件（已物理删除或过期的 item 自动过滤或伴随 `item_deleted` 事件）：
  ```json
  {
    "latest_seq": 42,
    "events": [
      {
        "seq": 42,
        "type": "item_created",
        "vault_id": "...",
        "created_at": 1797414100000,
        "payload": { ... }
      }
    ]
  }
  ```

### 4.13 `DELETE /v1/items/{item_id}`（需 `active` 鉴权）
- 删除同 Vault 下的 `item` 与关联 `blob`（文件及元数据），记录并广播 `item_deleted` (`{"item_id":"..."}`)。
- 响应 `200`: `{"deleted":true,"item_id":"..."}`

### 4.14 `GET /v1/ws`（需 `active` 鉴权）
- 升级为 WebSocket 长连接；
- 服务端推送 JSON 事件帧：
  `{"seq":42,"type":"item_created|item_deleted|device_pending|device_approved|device_revoked|epoch_rotated","vault_id":"...","created_at":1797414100000,"payload":{...}}`
- 服务端每 30 秒发送 WS Ping 控制帧，客户端响应 Pong（或发文本/JSON ping 由服务端兼容）。
