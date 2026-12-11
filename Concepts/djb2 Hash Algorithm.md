---
title: "djb2 Hash Algorithm"
aliases:
  - djb2
  - djb2 Hash
tags:
  - cyber-security
  - reverse-engineering
  - cryptography-and-hashing
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[API Hashing]]"
  - "[[Hell's Gate]]"
  - "[[Export Address Table (EAT)]]"
  - "[[Linear Congruential Generator (LCG)]]"
---

# Thuật toán băm `djb2`

> [!abstract] Định nghĩa
> Được đặt tên theo tác giả Daniel J. Bernstein, **`djb2`** là một hàm băm chuỗi phi mật mã (*non-cryptographic hash function*) rất gọn nhẹ, thực thi nhanh, có tỷ lệ đụng độ (*collision rate*) thấp với các định danh ASCII ngắn và tốn rất ít lệnh CPU. Trong [[Hell's Gate]], biến thể 64-bit của `djb2` được dùng làm lõi cho cơ chế [[API Hashing]].

---

## 1. Công thức toán học và cài đặt C++

Với giá trị khởi tạo (*seed*) $H_0$ và chuỗi byte $S = (c_0, c_1, \dots, c_{n-1})$, `djb2` cập nhật giá trị băm tuần tự qua từng byte $c_i$:

$$H_{i+1} = \left(33 \cdot H_i + c_i\right) \bmod 2^{64}$$

Trong số học nhị phân, phép nhân với $33$ được tách tối ưu thành phép dịch trái bit (*bit-shift*) cộng chính nó: $33 \cdot H = (32 + 1) \cdot H = (H \ll 5) + H$, giúp tránh lệnh nhân phần cứng chậm:

```cpp
DWORD64 djb2(const PBYTE str, SIZE_T dwLength) {
    // Seed 64-bit tùy biến được sử dụng trong tài liệu Hell's Gate
    DWORD64 dwHash = 0x7734773477347734;

    for (SIZE_T i = 0; i < dwLength; i++) {
        // Tương đương dwHash * 33 + str[i]
        dwHash = ((dwHash << 0x05) + dwHash) + str[i];
    }
    return dwHash;
}
```

---

## 2. Lựa chọn Seed và hằng số băm lúc biên dịch (`constexpr`)

- **Seed chuẩn của `djb2`:** Theo truyền thống sử dụng `5381` (`0x1505`).
- **Seed tùy biến trong Hell's Gate:** Dùng hằng số 64-bit `0x7734773477347734`. Việc đổi seed làm thay đổi toàn bộ bảng mã băm đầu ra, khiến các bảng tra cứu sẵn (*rainbow tables*) tính từ seed `5381` không khớp trực tiếp cho tới khi nhà phân tích trích được seed mới.

Sử dụng `constexpr` trong C++ hiện đại giúp kiểm tra chặt kiểu dữ liệu (*type safety*) và đảm bảo giá trị được tính ở bước biên dịch:

```cpp
constexpr DWORD64 NtAllocateVirtualMemory_Hash = 0xf5bd373480a6b89b;
constexpr DWORD64 NtProtectVirtualMemory_Hash  = 0x858bcb1046fb6a37;
constexpr DWORD64 NtCreateThreadEx_Hash        = 0x64dc7db288c5015f;
constexpr DWORD64 NtWaitForSingleObject_Hash   = 0xc6a2fa174e551bcb;
```

---

## 3. Nhận diện trong Reverse Engineering

- **Mẫu lệnh hợp ngữ đặc trưng:** Trong IDA Pro hoặc Ghidra, `djb2` lộ rõ qua cặp lệnh `shl reg, 5; add reg, ...` (hoặc `imul reg, reg, 33`) chạy trong vòng lặp duyệt [[Export Address Table (EAT)]].
- **Dấu vết YARA:** Hằng số seed tùy biến đặc thù như `0x7734773477347734` là chữ ký tĩnh rất mạnh nhận diện trực tiếp các biến thể lấy mã nguồn từ [[Hell's Gate]].

---

## Liên kết liên quan
- [[API Hashing]]
- [[Hell's Gate]]
- [[Export Address Table (EAT)]]
- [[Linear Congruential Generator (LCG)]]
