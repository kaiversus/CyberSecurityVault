---
title: "API Hashing and the djb2 Algorithm"
aliases:
  - API Hashing
  - djb2
  - djb2 Hash
  - Dynamic API Resolution
tags:
  - cyber-security
  - reverse-engineering
  - cryptography-and-hashing
  - windows-internals
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Hell's Gate]]"
  - "[[Portable Executable (PE) Format and Export Address Table (EAT)]]"
  - "[[Process Environment Block (PEB) and Thread Environment Block (TEB)]]"
---

# API Hashing và thuật toán `djb2`

> [!abstract] Định nghĩa
> **API Hashing** (băm tên hàm API) là kỹ thuật phân giải ký hiệu động (*dynamic symbol resolution*), trong đó file thực thi chỉ lưu trữ các giá trị băm nguyên (*integer hash digests*) rút gọn của tên hàm API thay vì lưu chuỗi văn bản gốc (*plaintext strings*). Khi chạy (*runtime*), chương trình duyệt qua [[Portable Executable (PE) Format and Export Address Table (EAT)|Export Address Table (EAT)]] của một module, tính giá trị băm của từng tên hàm được export và chọn hàm có giá trị băm khớp với hằng số đã định sẵn. Trong [[Hell's Gate]], cơ chế này sử dụng biến thể 64-bit của thuật toán băm phi mật mã **djb2**.

---

## 1. Động cơ trong Static Analysis và thiết kế hệ thống

Thông thường, khi một chương trình C/C++ gọi đến một Windows API, một trong hai dấu vết sau sẽ xuất hiện trong file biên dịch:
1. Tên hàm xuất hiện trực tiếp trong bảng **Import Address Table (IAT)** (bảng địa chỉ nhập hàm) của file nhị phân, hoặc
2. Chuỗi ASCII nguyên bản (ví dụ `"NtAllocateVirtualMemory"`) xuất hiện trong section `.rdata` để truyền vào hàm `GetProcAddress`.

Các công cụ phân tích tĩnh (*static binary analyzers*), luật YARA và kỹ sư dịch ngược (*reverse engineers*) thường kiểm tra IAT và bảng chuỗi (*string table*) để suy luận nhanh hành vi của file thực thi. **API Hashing** loại bỏ cả chuỗi tên API lẫn mục khai báo tĩnh trong IAT bằng cách so khớp các giá trị số nguyên có độ dài cố định tại thời điểm chạy.

---

## 2. Công thức toán học của thuật toán `djb2`

Được đặt tên theo tác giả Daniel J. Bernstein, **djb2** là một hàm băm chuỗi phi mật mã (*non-cryptographic hash function*) rất gọn nhẹ, thực thi nhanh, có tỷ lệ đụng độ (*collision rate*) thấp với các định danh ASCII ngắn và tốn rất ít lệnh CPU.

### Hệ thức truy hồi

Với giá trị khởi tạo (*seed*) $H_0$ và chuỗi byte $S = (c_0, c_1, \dots, c_{n-1})$, `djb2` cập nhật giá trị băm tuần tự qua từng byte $c_i$:

$$H_{i+1} = \left(33 \cdot H_i + c_i\right) \bmod 2^{64}$$

Trong số học nhị phân, phép nhân với $33$ được tách tối ưu thành một phép dịch trái bit (*bit-shift*) cộng với chính nó: $33 \cdot H = (32 + 1) \cdot H = (H \ll 5) + H$, giúp tránh lệnh nhân phần cứng chậm trên các kiến trúc cũ:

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

### Lựa chọn Seed và hằng số băm tùy biến

- **Seed chuẩn của `djb2`:** Theo truyền thống sử dụng giá trị `5381` (`0x1505`).
- **Seed tùy biến trong Hell's Gate:** Sử dụng hằng số 64-bit `0x7734773477347734`. Việc đổi seed làm thay đổi toàn bộ bảng mã băm đầu ra, khiến các bảng tra cứu sẵn (*rainbow tables*) tính từ seed `5381` không thể khớp trực tiếp nếu nhà phân tích chưa trích xuất được giá trị seed mới từ file nhị phân.

#### Ví dụ các hằng số băm tính sẵn lúc biên dịch (`constexpr`)

Sử dụng `constexpr` trong C++ hiện đại giúp kiểm tra chặt kiểu dữ liệu (*type safety*) và đảm bảo giá trị được tính ở bước biên dịch (tốt hơn macro `#define` không có kiểu trong C cổ điển):

```cpp
constexpr DWORD64 NtAllocateVirtualMemory_Hash = 0xf5bd373480a6b89b;
constexpr DWORD64 NtProtectVirtualMemory_Hash  = 0x858bcb1046fb6a37;
constexpr DWORD64 NtCreateThreadEx_Hash        = 0x64dc7db288c5015f;
constexpr DWORD64 NtWaitForSingleObject_Hash   = 0xc6a2fa174e551bcb;
```

---

## 3. Xử lý chuỗi độc lập với C Runtime Library (CRT)

Trong [[Hell's Gate]], độ dài chuỗi tên hàm được tự tính bằng vòng lặp nhỏ trước khi gọi `djb2`:

```cpp
SIZE_T dwFunctionNameLength = 0;
auto pTempName = pFunctionName;
while (*pTempName++) dwFunctionNameLength++;
```

Thay vì gọi hàm `strlen()` của thư viện chuẩn C (*C Runtime Library — CRT*), mã hệ thống cấp thấp và mã độc lập vị trí (*Position-Independent Code — PIC*) thường viết trực tiếp vòng lặp ngắn này vì hai lý do:
1. **Không phụ thuộc thư viện ngoài:** Loại bỏ các mục import từ `ucrtbase.dll` hoặc `msvcrt.dll`, giúp đoạn mã tự vận hành hoàn toàn.
2. **Thu hẹp bề mặt phụ thuộc:** Tránh gọi vào các hàm tiện ích runtime có thể chưa được khởi tạo trong giai đoạn đầu của tiến trình hoặc đang bị hệ thống giám sát gắn công cụ theo dõi.

---

## 4. Góc nhìn phân tích và Reverse Engineering

Dưới góc độ phòng thủ và dịch ngược, **API Hashing** chỉ là một hình thức làm rối (*obfuscation*) chứ không phải mã hóa (*encryption*), và hoàn toàn có thể đảo ngược có hệ thống:

- **Nhận diện vòng lặp băm:** Các trình dịch ngược (*disassemblers*) như IDA Pro hay Ghidra dễ dàng nhận ra `djb2` thông qua mẫu lệnh đặc trưng `shl reg, 5; add reg, ...` (hoặc `imul reg, reg, 33`) nằm bên trong vòng lặp duyệt [[Portable Executable (PE) Format and Export Address Table (EAT)|EAT]].
- **Tự động khôi phục tên hàm:** Sau khi xác định được seed (`0x7734773477347734`) và thuật toán, nhà phân tích chỉ cần dùng plugin như **HashDB** hoặc một script Python ngắn để băm toàn bộ các hàm export của `ntdll.dll` và tự động gắn lại tên hàm tương ứng vào mã hợp ngữ.
- **Nhận diện bằng YARA và Heuristics:** Những hằng số seed tùy biến quá đặc trưng (như `0x7734773477347734`) lại trở thành dấu hiệu tĩnh (*static signature*) rất rõ để nhận dạng các biến thể dựa trực tiếp trên mã nguồn Hell's Gate.

---

## Liên kết liên quan
- [[Hell's Gate]]
- [[Portable Executable (PE) Format and Export Address Table (EAT)]]
- [[Process Environment Block (PEB) and Thread Environment Block (TEB)]]
