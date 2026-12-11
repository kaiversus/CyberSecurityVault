---
title: "Inline Hooking / User-Mode API Hooking"
aliases:
  - Inline Hook
  - Inline Hooking
  - User-Mode API Hooking
  - API Hooking
  - EDR Hooking
  - Detour
  - MinHook
tags:
  - cyber-security
  - windows-internals
  - edr-telemetry
  - hooking
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Kernel Patch Protection (PatchGuard)]]"
  - "[[Hell's Gate]]"
  - "[[NTDLL Unhooking]]"
  - "[[Patchless AMSI and ETW Bypass via Hardware Breakpoints]]"
  - "[[Anti-Tampering]]"
  - "[[Windows System Calls (Syscalls)]]"
  - "[[Direct Syscalls - Indirect Syscalls]]"
  - "[[Virtual Memory Protections]]"
---

# Inline Hooking / User-Mode API Hooking

> [!abstract] Định nghĩa
> **User-Mode API Hooking** là kỹ thuật chèn cảm biến ở thời điểm chạy (*runtime instrumentation*) được trình gỡ lỗi, công cụ phân tích và các tác nhân EDR sử dụng để chặn bắt lời gọi hàm hệ thống trong không gian địa chỉ Ring 3 của tiến trình (bù đắp cho giới hạn của [[Kernel Patch Protection (PatchGuard)]] trên Windows x64). **Inline Hooking** (*detouring*) là phương thức triển khai phổ biến nhất: ghi đè vài byte mã máy đầu tiên (*prologue*) của hàm mục tiêu — điển hình là các stub `Nt*` trong `ntdll.dll` — bằng lệnh nhảy `JMP` chuyển luồng sang hàm kiểm tra.

---

## 1. Cơ chế hoạt động của Inline Hooking

Để cài đặt inline hook, công cụ hooking tạm đổi quyền trang mã của hàm mục tiêu sang có thể ghi (`VirtualProtect` / `NtProtectVirtualMemory`), vá các byte lệnh nhảy, rồi khôi phục về `PAGE_EXECUTE_READ`:

```mermaid
flowchart LR
    Caller["Tiến trình gọi<br/>NtProtectVirtualMemory"] --> Patch["Prologue đã bị vá trong ntdll.dll<br/>(E9 XX XX XX XX -> JMP HookFn)"]
    Patch --> EDR["Hàm kiểm tra của EDR<br/>(Phân tích tham số & Call Stack)"]
    EDR -- "Vi phạm chính sách" --> Block["Chấm dứt / Cảnh báo / Dump RAM"]
    EDR -- "Hợp lệ" --> Trampoline["Trampoline<br/>(Chạy lại các byte gốc đã bị ghi đè)"]
    Trampoline --> Resume["Phần còn lại của stub ntdll.dll<br/>(syscall -> Ring 0)"]
```

### Biến đổi ở mức byte mã máy (x64 `ntdll.dll` stub)

| Trạng thái | Offset `+0` đến `+7` (Hex) | Mã hợp ngữ tương ứng |
| :--- | :--- | :--- |
| **Stub sạch (Unhooked)** | `4C 8B D1 B8 50 00 00 00` | `mov r10, rcx` <br> `mov eax, 0x0050` |
| **Stub bị Inline Hook** | `E9 4B 12 A0 00 00 00 00` | `jmp <EDR_Hook_Handler>` *(ghi đè prologue)* |

1. **Detour Patch:** Ghi đè 5 byte đầu (`0xE9 <rel32>`) hoặc 12–14 byte đầu (`mov rax, addr; jmp rax`) để nhảy sang hàm kiểm tra.
2. **Trampoline:** Sao chép các lệnh gốc bị ghi đè sang vùng đệm thực thi riêng kèm lệnh nhảy quay về phần đuôi chưa bị sửa của hàm gốc, đảm bảo lời gọi hợp lệ tiếp tục chạy vào nhân bình thường.

### Minh họa cài đặt Inline Hook với MinHook (môi trường lab phòng thủ)
```cpp
using fnNtProtectVirtualMemory = NTSTATUS(NTAPI*)(
    HANDLE, PVOID*, PSIZE_T, ULONG, PULONG
);
fnNtProtectVirtualMemory g_OriginalNtProtect = nullptr;

NTSTATUS NTAPI HookedNtProtectVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize,
    ULONG NewProtect, PULONG OldProtect
) {
    if (NewProtect == PAGE_EXECUTE_READWRITE || NewProtect == PAGE_EXECUTE_READ) {
        // Ghi log / kiểm tra nội dung vùng nhớ trước khi cho phép thực thi
    }
    return g_OriginalNtProtect(ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect);
}

void InstallEducationalHook() {
    MH_Initialize();
    LPVOID pTarget = GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtProtectVirtualMemory");
    MH_CreateHook(pTarget, &HookedNtProtectVirtualMemory, reinterpret_cast<LPVOID*>(&g_OriginalNtProtect));
    MH_EnableHook(pTarget);
}
```

---

## 2. Ba hướng kỹ thuật vượt User-Mode Hook và phép kiểm tra `0xB8D18B4C`

| Hướng tiếp cận | Cơ chế cốt lõi | Tương tác với hook trong `ntdll.dll` | Kỹ thuật tiêu biểu |
| :--- | :--- | :--- | :--- |
| **1. Direct Syscalls** | Tự nhúng `syscall` trong bộ nhớ caller; lấy SSN động hoặc tĩnh. | Bỏ qua `ntdll.dll`; lỗi nếu đọc SSN đòi hỏi prologue sạch (`4C 8B D1 B8`). | [[Hell's Gate]], Halo's Gate, SysWhispers |
| **2. Indirect Syscalls** | Nạp `R10`/`EAX` cục bộ rồi `JMP` tới `syscall; ret` sẵn có trong `ntdll.dll`. | Nhảy qua prologue bị hook, giữ địa chỉ trả về trong `ntdll.dll`. | [[Direct Syscalls - Indirect Syscalls]] |
| **3. NTDLL Unhooking** | Ghi đè toàn bộ section `.text` bị hook bằng bản sạch từ nguồn hệ thống. | Gỡ bỏ vật lý mọi inline hook. | [[NTDLL Unhooking]] |

- **Điểm giới hạn của Hell's Gate cổ điển:** [[Hell's Gate]] yêu cầu 4 byte đầu của stub phải bằng đúng `4C 8B D1 B8` (`0xB8D18B4C`). Khi inline hook ghi đè `0xE9`, kiểm tra mẫu byte thất bại — thúc đẩy **Halo's Gate** và **Tartarus' Gate** quét sang các stub lân cận để suy ngược SSN.
- Chính phép đối chiếu `*(PDWORD)pStub == 0xB8D18B4C` cũng được dùng để xác nhận trực quan một hàm `Nt*` đang bị hook hay đã sạch sau [[NTDLL Unhooking]].

---

## Liên kết liên quan
- [[Kernel Patch Protection (PatchGuard)]]
- [[Hell's Gate]]
- [[NTDLL Unhooking]]
- [[Patchless AMSI and ETW Bypass via Hardware Breakpoints]]
- [[Anti-Tampering]]
- [[Windows System Calls (Syscalls)]]
- [[Direct Syscalls - Indirect Syscalls]]
- [[Virtual Memory Protections]]
