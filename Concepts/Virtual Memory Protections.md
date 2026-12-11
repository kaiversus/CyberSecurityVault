---
title: "Virtual Memory Protections"
aliases:
  - Virtual Memory Protection
  - Page Protections
  - PAGE_EXECUTE_WRITECOPY
  - Copy-on-Write
  - W^X
  - DEP
  - NX Bit
tags:
  - cyber-security
  - windows-internals
  - memory-management
  - edr-telemetry
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Windows Native API]]"
  - "[[NTDLL Unhooking]]"
  - "[[Hell's Gate]]"
  - "[[LoadLibrary Control Flow Redirection]]"
  - "[[Event Tracing for Windows (ETW)]]"
  - "[[Inline Hooking - User-Mode API Hooking]]"
---

# Quyền bảo vệ bộ nhớ ảo (Virtual Memory Protections)

> [!abstract] Định nghĩa
> **Virtual Memory Protections** là hệ thống quyền truy cập từng trang nhớ (4 KB) do Windows Memory Manager cưỡng chế ở mức bảng trang phần cứng (*Page Table Entry — PTE*, kết hợp bit **NX / No-Execute** của CPU x86-64 gọi là **DEP**). Hiểu rõ nguyên lý **W^X (Write XOR Execute)** và cơ chế **Copy-on-Write (`PAGE_EXECUTE_WRITECOPY`)** là cốt lõi để giải thích cả các kỹ thuật thao tác bộ nhớ ([[NTDLL Unhooking]], [[Hell's Gate]], [[LoadLibrary Control Flow Redirection]]) lẫn điều tra số bộ nhớ (*memory forensics*).

---

## 1. Bốn hằng số quyền trang nhớ trọng yếu

| Hằng số quyền | Read | Write | Execute | Copy-on-Write | Hồ sơ bảo mật & Telemetry |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`PAGE_READWRITE` (RW)** | Có | Có | Không | Không | Chuẩn cho dữ liệu, heap và stack; CPU không cho chạy lệnh. |
| **`PAGE_EXECUTE_READ` (RX)** | Có | Không | Có | Không | Chuẩn cho vùng mã bất biến (`.text` của ảnh PE). |
| **`PAGE_EXECUTE_READWRITE` (RWX)** | Có | Có | Có | Không | Vi phạm **W^X**; hiếm gặp ngoài JIT engine; bị EDR gắn cờ rủi ro cao. |
| **`PAGE_EXECUTE_WRITECOPY` (WCX)** | Có | Có *(bản sao riêng)* | Có | **Có** | Dùng khi sửa section `.text` dùng chung của DLL hệ thống (`ntdll.dll`), kích hoạt tách trang riêng cho tiến trình. |

---

## 2. Cơ chế Copy-on-Write (`PAGE_EXECUTE_WRITECOPY`) trên DLL dùng chung

Các DLL lõi (`ntdll.dll`, `kernel32.dll`) ánh xạ section `.text` vào **cùng khung RAM vật lý dùng chung** (`PAGE_EXECUTE_READ`) để tiết kiệm bộ nhớ. Khi một tiến trình cần sửa nội dung `.text` (relocation, cài hook, hoặc [[NTDLL Unhooking]]), Windows bảo vệ các tiến trình khác bằng **Copy-on-Write (CoW)**:

```mermaid
flowchart LR
    Shared["Khung RAM vật lý dùng chung<br/>(ntdll.dll .text, PAGE_EXECUTE_READ)"]
    Shared --> P1["Tiến trình A (không chỉnh sửa)<br/>Vẫn trỏ tới khung RAM dùng chung"]
    Shared -- "Tiến trình B gọi VirtualProtect<br/>(PAGE_EXECUTE_WRITECOPY) rồi ghi" --> Private["Kernel cấp phát trang RAM vật lý RIÊNG<br/>Chép nội dung cũ sang & áp dụng thay đổi<br/>(Shared bit = 0 trong Working Set)"]
    Private --> P2["Tiến trình B (đã chỉnh sửa)<br/>Khôi phục quyền về PAGE_EXECUTE_READ"]
```

```cpp
DWORD dwOldProtection = 0;
if (VirtualProtect(pTargetSection, sSectionSize, PAGE_EXECUTE_WRITECOPY, &dwOldProtection)) {
    // Thao tác ghi lúc này kích hoạt Copy-on-Write tách trang riêng cho tiến trình hiện tại
    VirtualProtect(pTargetSection, sSectionSize, dwOldProtection, &dwOldProtection);
}
```

> [!info] Dấu vết Memory Forensics của Copy-on-Write
> Ngay cả sau khi khôi phục về `PAGE_EXECUTE_READ`, các trang `.text` đã bị ghi đè vĩnh viễn mất trạng thái chia sẻ (**`Shared == 0`** khi truy vấn bằng `QueryWorkingSetEx`). Công cụ quét bộ nhớ dễ dàng phát hiện tiến trình có trang mã `ntdll.dll` hoặc `kernelbase.dll` bị tách thành trang riêng (*private working-set page*).

---

## 3. Nguyên lý W^X (Write XOR Execute) và Giám sát phòng thủ

Nguyên lý **W^X** yêu cầu một trang nhớ không bao giờ vừa được phép ghi vừa được phép thực thi cùng lúc:
1. Cấp phát trực tiếp `RWX` lập tức bị gắn cờ bất thường.
2. Mô hình chuẩn cấp phát `RW`, ghi dữ liệu xong rồi gọi `NtProtectVirtualMemory` chuyển sang `RX`.
3. Do đó, EDR tập trung giám sát mạnh nhất tại `NtProtectVirtualMemory` và `NtAllocateVirtualMemory` qua [[Event Tracing for Windows (ETW)|ETW-TI]] (`ALLOCVM` / `PROTECTVM`), kết hợp kiểm tra xem luồng mới có chạy trong vùng nhớ private không gắn file PE (*unbacked memory*) hay không.

---

## Liên kết liên quan
- [[Windows Native API]]
- [[NTDLL Unhooking]]
- [[Hell's Gate]]
- [[LoadLibrary Control Flow Redirection]]
- [[Event Tracing for Windows (ETW)]]
- [[Inline Hooking - User-Mode API Hooking]]
