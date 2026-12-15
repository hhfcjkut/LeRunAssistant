# 乐跑助手加密方式

版本：V11.7（11.7.0 / 324）

## 1. 三层结构

| 层 | 用途 | 代码位置 |
|---|---|---|
| Tk 动态密钥 | 混 nonce；给 LpTables 常量做第二层 XOR | `com.lerun.mock.nr.Tk` |
| LpTables 常量编码 | Base64 → XOR 0x6B → XOR Tk 密钥流 | `LpTables.D()` |
| Vault 资源加密 | hook 脚本和模块用 AES-256-GCM 加密后放进 assets | `com.lerun.mock.Vault` + `Keys` |

---

## 2. Tk 动态密钥

### 2.1 算法

种子取北京时间（UTC+8）的毫秒时间：

```java
public static long key(long millis) {
    long t = millis + 28800000L;   // 北京时间 / 广东时间 = UTC+8
    long x = t / 1000L;
    for (int i = 0; i < 100; i++) {
        long c = ((long) (i + 1) * 2654435761L) | 1L;
        int m = i % 3;
        if (m == 0) {
            x = x * c + 0x9E3779B9L;
        } else if (m == 1) {
            x = x + (c * (i + 7));
        } else {
            x = java.lang.Long.divideUnsigned(x, (c & 0x3FL) + 3L);
        }
        x ^= (x >>> 13) ^ (x << 7);
    }
    return x & 0x7FFFFFFFL;
}
```

固定基准时间与密钥：

```java
KEY_TS = 1797177600000L          // 2026-12-14 00:00:00（UTC+8）
key(KEY_TS) = 0x1fac5820
```

### 2.2 密钥流

`KEY[i]` 由 `key(KEY_TS)` 展开，256 字节：

```java
static int ks(long k, int i) {
    long v = k ^ ((long) i * 0x45D9F3BL);
    v ^= (v >>> 15);
    v = v * 0x2C1B3C6DL;
    v ^= (v >>> 12);
    return (int) (v & 0xFFL);
}
```

`KEY = ks(key(KEY_TS), 0..255)`：

```text
1ac3c732b13e306c89c8791b27465bd2dc707c55d903975ead75c9d433165153c7b729b3bef33f443a98f32c5042650222890b81308d9dd04894ac8360ebf1781274a49b543c06f56212fdbf33ba5b6acfd4a9c0e32f312706a5a890e4f7631a340f13750de50a6eef65a6c710937c26c763b52a46bcae074d276baee00558ec6dc4a9af2186d089d046bd7ce609b244a6e85e485ccd070e76ac7556b50e0635f53b36fccb38258cff4804b7a643f260b2c160085ad4570a13ae123cf3789c47522e9cfcba961e935c2e38fe106c63383edb7d90f2d7ac520d073cd1f837488fef9b3f84ea79c0cf8994f42952ca8fddc325a4e39dd434a4fdabaab0e8712d4b
```

### 2.3 两个用途

1. **混 nonce**

```java
long k = Tk.key(System.currentTimeMillis());
int n = (int) ((rnd + k) % 900000L);
if (n < 0) n += 900000;
return 100000 + n;
```

`LpClient` 有两处 `Tk.mix(...)`（主请求 / 上传人脸）。

2. **LpTables 第二层**

`Tk.xor(byte[])` 把 `base64 + 0x6B` 解出来的字节再过一遍上面的密钥流。

---

## 3. LpTables 编码

```text
明文
  ↓ UTF-8
  ↓ XOR 0x6B
  ↓ XOR KEY[i % 256]（KEY 来自 Tk.key(KEY_TS)）
  ↓ Base64
字面量
```

解码（`LpTables.D()`）：

```java
byte[] raw = LpCrypto.b64DecodeLenient(s);
for (int i = 0; i < raw.length; i++) {
    raw[i] ^= 0x6B;
}
Tk.xor(raw);
return new String(raw, UTF_8);
```

Python 复现：

```python
def ks(i):
    v = (K ^ ((i * 0x45D9F3B) & MASK)) & MASK
    v ^= v >> 15
    v = (v * 0x2C1B3C6D) & MASK
    v ^= v >> 12
    return v & 0xFF

KEY = bytes(ks(i) for i in range(256))

def decode_literal(s):
    import base64
    r = base64.b64decode(s)
    return bytes(r[i] ^ 0x6B ^ KEY[i % 256] for i in range(len(r)))

def encode_literal(plain):
    import base64
    r = bytes(plain[i] ^ 0x6B ^ KEY[i % 256] for i in range(len(plain)))
    return base64.b64encode(r).decode()
```

---

## 4. Vault 资源加密

主密钥 = 10 份 32 字节份额逐字节异或。

十份份额（`Keys.java` 中 `K[0..9]`）：

```text
K[0] = 4224845f54EaB759Be70Ce36C323E3C94bA86625E7Df3b026b0e7220A3A543B7
K[1] = 665734aDa6d6b50BeD2A5D90d83F32fBcC3A9A923D570Aa7a4c3dE5BfA273DcC
K[2] = 9aAc32376f5dDa54A423D52eFd8e681710134f8c2dAa7699A741452a6eB05b27
K[3] = 80fC050264665Be1e0dC7C1D3074eA5C69b555a3c158eB464FeCa07D4Fe498e4
K[4] = 3cEd99C4E03e59852aDa677bA3Af077c918a5372365b1c2b3f66A048Ac33Ac1d
K[5] = 9E20d953961D14a7643019a27249b4923425a2c8fFe58Ad1421FfAfB19aD21b8
K[6] = AcC37d650864Ca139582BaAc32Bc795f5a9eFc6eD12a8739E944D4Fe188c7090
K[7] = 47f584f8c8dF6Ce94F0E08244721f34C3B9A6Ff026cD607E17685E393Ef0827D
K[8] = 8039B6E7C26fE8C9A21a83B782D79dE2572f32238bC6DbA43379C4AeF17eB425
K[9] = fCe8d3c3aEeF384924f79Ad6296458523917c5f46Fd66736c294a26A615616e2
```

异或结果（Vault 主密钥）：

```text
0b095be9231fb8bf052eefa5d92eaf3454a7736bec33615555d8ff9c7b1c6037
```

加密文件结构：

```text
[12 字节 nonce][AES-256-GCM 密文 + tag]
```

解密：

```java
Cipher ci = Cipher.getInstance("AES/GCM/NoPadding");
ci.init(Cipher.DECRYPT_MODE,
        new SecretKeySpec(master, "AES"),
        new GCMParameterSpec(128, nonce));
byte[] plain = ci.doFinal(fileBytes, 12, fileBytes.length - 12);
```

加密资源：

- `assets/hook/hook.enc`：hook 脚本（解密后为 JS）
- `assets/hook/module.enc`：注入模块 zip（解密后为 ZIP）

---

## 5. 破加密思路

1. **定位入口**：反编译 APK，直接找 `com.lerun.mock.nr.Tk`、`com.lerun.mock.nr.LpTables`、`com.lerun.mock.Vault`、`com.lerun.mock.Keys` 四个类；调用方看 `LpClient`（`Tk.mix`）和 `HookDeploy`（`Vault.open/openText`）。
2. **解 LpTables**：`LpTables` 字面量按“Base64 解码 → 每字节 XOR 0x6B → 再 XOR 上面 256 字节 `KEY[i % 256]` → UTF-8”还原；KEY 由 `KEY_TS` 固定算出，不依赖当前时间。
3. **解 Vault**：取 `Keys` 的 10 个份额异或出 `0b095be9231fb8bf052eefa5d92eaf3454a7736bec33615555d8ff9c7b1c6037`；对 `hook.enc` / `module.enc` 取前 12 字节作 nonce，余下按 AES-256-GCM 解密，`module.enc` 解出 ZIP。
4. **复现 nonce**：`Tk.mix` 用当前毫秒算 `Tk.key`，用同一时间窗口枚举，或运行时 hook `Tk.key` / `Tk.mix` 直接拿结果。
5. 以上步骤只用 APK 内的代码和常量即可完成，不需要服务端参与。
