# 乐跑助手加密方式（可公开版）

版本核对：V11.7（11.7.0 / 324）仍然在使用这套结构。

这不是服务器端密钥。服务器协议里的盐、AES key/iv、C9 表等值属于另一套东西，
下面只写“助手自己怎么保护自己的代码与资源”，不包含任何协议密钥明文。

---

## 1. 总共三层

| 层 | 作用 | 代码位置 |
|---|---|---|
| Tk 动态密钥 | 用来混 nonce，并给 LpTables 常量做第二层编码 | `com.lerun.mock.nr.Tk` |
| LpTables 常量编码 | Base64 → XOR 0x6B → XOR Tk 密钥流 | `LpTables.D()` |
| Vault 资源加密 | hook 脚本和模块用 AES-256-GCM 加密后放进 assets | `com.lerun.mock.Vault` + `Keys` |

`LpTables` 里放的是协议常量（盐、AES key/iv、接口路径等）；
`assets/hook/hook.enc`、`assets/hook/module.enc` 是 AES 加密后的脚本和模块。
它的定位是**提高静态提取成本**，不是把密钥藏到服务器上。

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

固定基准时间：

```java
KEY_TS = 1797177600000L   // 2026-12-14 00:00:00（UTC+8）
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

### 2.3 两个用途

1. **混 nonce**
   ```java
   long k = Tk.key(System.currentTimeMillis());
   int n = (int) ((rnd + k) % 900000L);
   if (n < 0) n += 900000;
   return 100000 + n;
   ```
   `LpClient` 里有两处 `Tk.mix(...)`（主请求 / 上传人脸），所以每次包的 nonce 在变。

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

编码是上面的逆过程：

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

`LpTables` 里的字段值（协议盐、AES key/iv、C9、路径等）是另一类敏感常量；
公开源码时可以换成构建时注入，不把值写进仓库。

---

## 4. Vault 资源加密

```java
// 主密钥 = 10 份 32 字节独立份额异或
byte[] master = new byte[32];
for (int i = 0; i < 10; i++) {
    for (int j = 0; j < 32; j++) {
        master[j] ^= share[i][j];
    }
}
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

用到的地方：

- `assets/hook/hook.enc`：hook 脚本
- `assets/hook/module.enc`：注入模块 zip

公开说明里只保留“10 份份额异或”的结构；实际份额值属于工具自身的密钥，
是否写进仓库按你的发布口径决定。

---

## 5. 配套文件和位置

| 文件 | 内容 |
|---|---|
| `com/lerun/mock/nr/Tk.java` | 动态密钥完整实现 |
| `com/lerun/mock/nr/LpTables.java` | 常量表与 `D()` |
| `com/lerun/mock/Vault.java` | AES-256-GCM 解密 |
| `com/lerun/mock/Keys.java` | 10 份份额 → 主密钥 |
| `03-工具与脚本/tk_crypt.py` | Tk 与编码/解码复现 |
| `03-工具与脚本/tk_fastdump.py` | 批量解码 LpTables |
| `03-工具与脚本/Tk.java` | 早期版本的同款源码 |

当前 V11.7 的 smali 里，
`LpTables.D()` 会调用 `Tk.xor`，`LpClient` 有两处 `Tk.mix`，
`HookDeploy` 通过 `Vault.open/openText` 读 `hook.enc` / `module.enc`；
所以最新版不是“没有加密”，而是这三层都在用。

---

## 6. 边界

- `Tk` 的算法、基准时间、密钥流都随包发布，算法是确定性的；
- `LpTables` 和 Vault 的密钥也在客户端里，因此属于混淆/保护层，
  不能用来防拥有 APK 的人，只能提高逆向和批量提取的成本；
- Vault 本身是标准 AES-256-GCM，属于真正的对称加密；
- 服务器协议常量、数据库口令、OSS 凭证不在这份说明里。
