# ✅ 已解 `xUtils_http_cookie.db`

- 不是 SQLCipher：明文 SQLite 与**61 字节周期密钥 XOR**
- 密钥（hex）：`[已脱敏]`
- `plain[i] = cipher[i] ^ key[i % 61]` → integrity_check = ok
- 解出表 `cookie` 2 行：
  - `BEC = [已脱敏]`（api2.lptiyu.com）
  - `PHPSESSID = [已脱敏]`（api2.lptiyu.com，已过期，H5 返回「登录信息失效」）
- 证据：`04-证据与数据/tanke-priv/xUtils_http_cookie.decrypted.db`
