# 轨迹文件格式

- 路径: `files/.direction_run/<md5>.txt?Expires=...`
- 16406 B → base64 → AES-CBC(K_NEW_GAME) → JSON
- 格式: `[{"o":经度,"a":纬度,"s":速度,"l":1}]`
- 实测 194 点 / 1598.6 m / 8.2 m每点
