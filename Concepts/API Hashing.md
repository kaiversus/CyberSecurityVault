---
title: "API Hashing"
aliases:
  - Dynamic API Resolution
  - Băm tên hàm API
tags:
  - cyber-security
  - reverse-engineering
  - cryptography-and-hashing
  - windows-internals
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[djb2 Hash Algorithm]]"
  - "[[Hell's Gate]]"
  - "[[Export Address Table (EAT)]]"
  - "[[Process Environment Block (PEB)]]"
  - "[[Linear Congruential Generator (LCG)]]"
---

# API Hashing

> [!abstract] Định nghĩa
> **API Hashing** (băm tên hàm API) là kỹ thuật phân giải ký hiệu động (*dynamic symbol resolution*), trong đó file thực thi chỉ lưu trữ các giá trị băm nguyên (*integer hash digests*) rút gọn của tên hàm API thay vì lưu chuỗi văn bản gốc (*plaintext strings*). Khi chạy (*runtime*), chương trình duyệt qua [[Export Address Table (EAT)]] của một module, tính giá trị băm của từng tên hàm được export và chọn hàm có giá trị băm khớp với hằng số đã định sẵn.

---

## 1. Động cơ trong Static Analysis và thiết kế hệ thống

Thông thường, khi một chương trình C/C++ gọi đến một Windows API, một trong hai dấu vết sau sẽ xuất hiện trong file biên dịch:
1. Tên hàm xuất hiện trực tiếp trong bảng **Import Address Table (IAT)** của file nhị phân, hoặc
2. Chuỗi ASCII nguyên bản (ví dụ `"NtAllocateVirtualMemory"`) xuất hiện trong section `.rdata` để truyền vào `GetProcAddress`.

Các công cụ phân tích tĩnh (*static binary analyzers*), luật YARA và kỹ sư dịch ngược (*reverse engineers*) thường kiểm tra IAT và bảng chuỗi (*string table*) để suy luận nhanh hành vi của file thực thi. **API Hashing** loại bỏ cả chuỗi tên API lẫn mục khai báo tĩnh trong IAT bằng cách so khớp các giá trị số nguyên có độ dài cố định tại thời điểm chạy (thường dùng thuật toán phi mật mã gọn nhẹ như [[djb2 Hash Algorithm]]).

---

## 2. Xử lý chuỗi độc lập với C Runtime Library (CRT)

Trong [[Hell's Gate]], độ dài chuỗi tên hàm được tự tính bằng vòng lặp nhỏ trước khi truyền vào hàm băm:

```cpp
SIZE_T dwFunctionNameLength = 0;
auto pTempName = pFunctionName;
while (*pTempName++) dwFunctionNameLength++;
```

Thay vì gọi `strlen()` của thư viện chuẩn C (*C Runtime Library — CRT*), mã hệ thống cấp thấp và mã độc lập vị trí (*Position-Independent Code — PIC*) viết trực tiếp vòng lặp ngắn này vì hai lý do:
1. **Không phụ thuộc thư viện ngoài:** Loại bỏ các mục import từ `ucrtbase.dll` hoặc `msvcrt.dll`, giúp đoạn mã tự vận hành hoàn toàn.
2. **Thu hẹp bề mặt phụ thuộc:** Tránh gọi các hàm tiện ích runtime có thể chưa khởi tạo ở giai đoạn đầu tiến trình hoặc đang bị hệ thống giám sát gắn cảm biến.

---

## 3. Góc nhìn phân tích và Reverse Engineering

Dưới góc độ phòng thủ và dịch ngược, **API Hashing** chỉ là một hình thức làm rối (*obfuscation*) chứ không phải mã hóa (*encryption*), và hoàn toàn có thể đảo ngược có hệ thống:

- **Nhận diện vòng lặp băm:** Các trình dịch ngược như IDA Pro hay Ghidra nhanh chóng phát hiện hàm băm nằm ngay bên trong vòng lặp duyệt [[Export Address Table (EAT)]] (thường đi kèm [[Process Environment Block (PEB)|PEB Traversal]]).
- **Tự động khôi phục tên hàm:** Sau khi trích xuất thuật toán băm (như [[djb2 Hash Algorithm]], ROR13, CRC32) và seed tùy biến, nhà phân tích dùng plugin **HashDB** hoặc script Python băm toàn bộ danh sách export của `ntdll.dll`/`kernel32.dll` để tự động gắn lại tên hàm trong mã hợp ngữ.
- **Nhận diện bằng YARA và Heuristics:** Những hằng số seed quá đặc trưng lại trở thành dấu hiệu tĩnh (*static signature*) rõ rệt để nhận dạng mẫu mã.

---

## Liên kết liên quan
- [[djb2 Hash Algorithm]]
- [[Hell's Gate]]
- [[Export Address Table (EAT)]]
- [[Process Environment Block (PEB)]]
- [[Linear Congruential Generator (LCG)]]
