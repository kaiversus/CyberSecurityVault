---
title: "Linear Congruential Generator (LCG)"
aliases:
  - LCG
  - Ranqd1
  - Numerical Recipes LCG
  - PRNG Stream Cipher
  - Bộ sinh số giả ngẫu nhiên đồng dư tuyến tính
tags:
  - cyber-security
  - reverse-engineering
  - cryptography-and-hashing
  - malware-analysis
  - concept-note
type: concept
created: 2026-12-10
related:
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
  - "[[Environmental Keying - Host-Binding]]"
  - "[[API Hashing]]"
  - "[[djb2 Hash Algorithm]]"
---

# Linear Congruential Generator (LCG)

> [!abstract] Định nghĩa
> **Linear Congruential Generator (LCG)** — *bộ sinh số giả ngẫu nhiên đồng dư tuyến tính* — là một thuật toán sinh số giả ngẫu nhiên (**PRNG**) cổ điển, gọn nhẹ và nhanh dựa trên hệ thức tuyến tính theo modulo. Vì chỉ cần vài lệnh nhân và cộng số nguyên, nhiều tác giả mã độc (điển hình là nhóm **Turla** trong **Pelmeni Wrapper** và **Kazuar v3 Loader**) tận dụng LCG làm bộ sinh dòng khóa (*keystream*) kết hợp với phép `XOR` để làm rối chuỗi ký tự hoặc giải mã payload. Tuy nhiên, LCG **không phải** bộ sinh số an toàn mật mã (*CSPRNG*) — tính tuyến tính khiến nó dễ bị phân tích ngược và phá khóa hoàn toàn.

---

## 1. Công thức toán học và Định lý Hull–Dobell

Một bộ sinh **LCG** tạo ra dãy số nguyên giả ngẫu nhiên $X_0, X_1, X_2, \dots$ thông qua hệ thức truy hồi:

$$X_{n+1} = \left(a \cdot X_n + c\right) \bmod m$$

Bốn tham số quyết định toàn bộ hành vi của LCG gồm:
- **$m$ (*modulus*):** $m > 0$. Trên máy tính hiện đại, $m$ thường là lũy thừa của 2 như $2^8$ (`0xFF`), $2^{32}$ (`0xFFFFFFFF`) hoặc $2^{64}$ để phép lấy dư xảy ra tự nhiên nhờ tràn số nguyên (*integer overflow*).
- **$a$ (*multiplier*):** $0 < a < m$.
- **$c$ (*increment*):** $0 \le c < m$ (nếu $c = 0$, bộ sinh gọi là *Multiplicative Congruential Generator — MCG*).
- **$X_0$ (*seed*):** $0 \le X_0 < m$, trạng thái ban đầu quyết định toàn bộ dãy số sinh ra.

### Điều kiện đạt chu kỳ tối đa (Định lý Hull–Dobell)
Với $c \neq 0$, một LCG đạt chu kỳ đầy đủ (*full period* $= m$) khi và chỉ khi:
1. $\gcd(c, m) = 1$.
2. $a - 1$ chia hết cho mọi ước nguyên tố của $m$.
3. Nếu $m$ chia hết cho $4$ thì $a - 1$ cũng phải chia hết cho $4$.

Với $m = 2^{32}$, điều kiện thu gọn còn: $c$ là **số lẻ** và $a \equiv 1 \pmod 4$.

---

## 2. Các bộ hằng số LCG nổi tiếng trong Reverse Engineering

| Biến thể LCG | Modulo $m$ | Multiplier $a$ (Dec / Hex) | Increment $c$ (Dec / Hex) | Ngữ cảnh xuất hiện phổ biến |
| :--- | :---: | :--- | :--- | :--- |
| **Numerical Recipes (`Ranqd1`)** | $2^{32}$ | `1664525` (`0x0019660D`) | `1013904223` (`0x3C6EF35F`) | Sách *Numerical Recipes*; **Turla Pelmeni Wrapper (2024)** & **Kazuar v3 Loader (2026)** |
| **Microsoft Visual C++ (`msvcrt rand()`)** | $2^{31}$ | `214013` (`0x000343FD`) | `2531011` (`0x00269EC3`) | Hàm `rand()` mặc định của MSVC Runtime (lấy bit 30..16) |
| **glibc (`rand()` LCG mode)** | $2^{31}$ | `1103515245` (`0x41C64E6D`) | `12345` (`0x00003039`) | POSIX / ANSI C chuẩn kinh điển |
| **MMIX (Donald Knuth)** | $2^{64}$ | `6364136223846793005` (`0x5851F42D4C957F2D`) | `1442695040888963407` (`0x14057B7EF767814F`) | PRNG 64-bit phổ biến trong mã C/Rust |
| **Custom 8-bit LCG** | $2^{8}$ | Tham số truyền động (`k1`) | Tham số truyền động (`k2`) | Thuật toán 1 giải mã chuỗi trong **Kazuar v3 Native Loader** |

> [!tip] Mẹo nhận diện nhanh trên mã hợp ngữ x86-64
> Tổ hợp `imul reg, reg, 19660Dh` theo sau bởi `add reg, 3C6EF35Fh` trong vòng lặp XOR là dấu hiệu đặc trưng gần như tuyệt đối của **Numerical Recipes `Ranqd1` LCG**.

---

## 3. Nghiên cứu thực tế: Turla Pelmeni Wrapper & Kazuar v3 Loader

Trong [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]], mẫu native loader `hpbprndiLOC.dll` mã hóa chuỗi bằng hai biến thể LCG-XOR:

1. **Thuật toán 1 — 8-bit LCG XOR (Tham số động `k1`, `k2`, `k3`):**
   $$X_{n+1} = (k_1 \cdot X_n + k_2) \bmod 256, \quad P_n = C_n \oplus X_{n+1}$$
2. **Thuật toán 2 — 32-bit `Ranqd1` LCG XOR (Cố định hằng số):**
   Dùng $a = \text{0x19660D}$, $c = \text{0x3C6EF35F}$, seed $X_0 = \text{0x8B5AA471}$. Cứ mỗi 4 byte cập nhật trạng thái 32-bit một lần, sau đó tách từng byte little-endian để XOR:

```python
def decrypt_lcg_algo1(cipher: bytes, k1: int, k2: int, k3: int) -> bytes:
    """8-bit LCG stream cipher: X_{n+1} = (k1 * X_n + k2) mod 256"""
    out = bytearray()
    state = k3 & 0xFF
    for b in cipher:
        state = (k2 + ((k1 * state) & 0xFF)) & 0xFF
        out.append(state ^ b)
    return bytes(out)

def decrypt_lcg_algo2_ranqd1(cipher: bytes, seed: int = 0x8B5AA471) -> bytes:
    """32-bit Numerical Recipes Ranqd1 LCG: a = 0x19660D, c = 0x3C6EF35F"""
    state, A, C = seed, 0x19660D, 0x3C6EF35F
    out = bytearray()
    for x, b in enumerate(cipher):
        if (x & 3) == 0:
            state = (C + (A * state)) & 0xFFFFFFFF
        xor_key = (state >> ((x & 3) << 3)) & 0xFF
        out.append(xor_key ^ b)
    return bytes(out)
```

### Điểm yếu mật mã lịch sử trong Pelmeni Wrapper (2024)
Ở phiên bản tiền nhiệm **Pelmeni Wrapper (2024)**, Turla kết hợp [[Environmental Keying - Host-Binding|Host-Binding]] với `Ranqd1` LCG để giải mã cả tên export lẫn payload Kazuar. Do không gian trạng thái chỉ 32-bit và tái sử dụng chung dòng khóa cho dữ liệu có cấu trúc dự đoán được, các nhà nghiên cứu (*Disclosing Observer*) đã khôi phục trực tiếp trạng thái LCG để giải mã payload ngoại tuyến **mà không cần biết tên máy nạn nhân**.

---

## 4. Vì sao LCG không bao giờ là mật mã an toàn?

| Điểm yếu | Bản chất toán học / kỹ thuật | Hệ quả trong Reverse Engineering |
| :--- | :--- | :--- |
| **1. Không gian trạng thái nhỏ** | LCG 32-bit chỉ có $2^{32}$ trạng thái; 8-bit chỉ có $256$. | Brute-force seed trực tiếp mất vài mili-giây đến vài giây trên CPU thường. |
| **2. Tính tuyến tính hoàn toàn** | Biết $a, c, m$ và 1 trạng thái $X_n$ tính được ngay mọi $X_{n+k}$ và $X_{n-k}$. | Chỉ cần biết 4 byte plaintext (vd: header `"MZ\x90\x00"`) là khôi phục ngay toàn bộ dòng khóa `Ranqd1`. |
| **3. Chất lượng bit thấp rất kém** | Với $m = 2^k$, $j$ bit thấp nhất chỉ có chu kỳ tối đa $2^j$. | Bit LSB luân phiên `0, 1, 0, 1...`; lấy byte thấp trực tiếp làm sụp đổ chu kỳ. |
| **4. Khôi phục tham số ẩn** | Vài đầu ra liên tiếp đủ giải hệ đồng dư tìm lại $m, a, c$. | Không có tính bất khả đoán; luôn thay bằng CSPRNG (`BCryptGenRandom`, `RandomNumberGenerator`) hoặc AES/ChaCha20 trong ứng dụng thật. |

---

## Liên kết liên quan
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]
- [[Environmental Keying - Host-Binding]]
- [[API Hashing]]
- [[djb2 Hash Algorithm]]
