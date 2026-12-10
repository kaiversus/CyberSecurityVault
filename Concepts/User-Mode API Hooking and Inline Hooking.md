---
title: "User-Mode API Hooking and Inline Hooking"
aliases:
  - Inline Hook
  - Inline Hooking
  - API Hooking
  - EDR Hooking
  - Detour
  - MinHook
  - PatchGuard
  - Kernel Patch Protection
  - KPP
tags:
  - cyber-security
  - windows-internals
  - edr-telemetry
  - hooking
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Hell's Gate]]"
  - "[[NTDLL Unhooking]]"
  - "[[Windows System Calls and Direct Syscalls]]"
  - "[[Windows Native API and Virtual Memory Protections]]"
---

# User-Mode API Hooking và Inline Hooking

> [!abstract] Định nghĩa
> **User-Mode API Hooking** là kỹ thuật chèn cảm biến ở thời điểm chạy (*runtime instrumentation*) được trình gỡ lỗi (*debugger*), công cụ phân tích và các tác nhân Endpoint Detection and Response (EDR) sử dụng để chặn bắt lời gọi hàm hệ thống trong không gian địa chỉ user-mode của tiến trình. **Inline Hooking** (hay *detouring*) thực hiện việc này bằng cách ghi đè các byte mã máy đầu tiên (*prologue*) của hàm mục tiêu — phổ biến nhất là các stub `Nt*` trong `ntdll.dll` — bằng một lệnh nhảy không điều kiện (`JMP`) chuyển luồng tới hàm kiểm tra.

---

## 1. Lý do sử dụng User-Mode Hooking và cơ chế Windows PatchGuard (KPP)

Trên các bản Windows 32-bit cũ, nhiều sản phẩm bảo mật thường hook trực tiếp trong nhân bằng cách sửa các con trỏ trong bảng **System Service Descriptor Table (SSDT)**. Tuy nhiên từ Windows 64-bit, Microsoft áp dụng **Kernel Patch Protection (KPP)** — thường gọi là **PatchGuard** — làm thay đổi căn bản kiến trúc EDR:

- **Bảo vệ toàn vẹn nhân:** PatchGuard kiểm tra định kỳ các cấu trúc và mã nhân trọng yếu như SSDT, GDT, IDT, các thanh ghi MSR hệ thống và nhân `ntoskrnl.exe` / `hal.dll`. Mọi thay đổi trái phép đều kích hoạt màn hình xanh (*bugcheck `CRITICAL_STRUCTURE_CORRUPTION`*) để bảo vệ hệ thống.
- **Ổn định vận hành:** Việc kiểm tra đồng bộ quá sâu trong Ring 0 dễ làm giảm hiệu năng hoặc gây lỗi sập toàn hệ điều hành nếu xảy ra sai sót.
- **Kiến trúc EDR lai (Hybrid EDR):** Do đó, các nền tảng EDR hiện đại kết hợp giữa các **kernel callbacks chính thức** (như `PsSetLoadImageNotifyRoutine`, `PsSetCreateProcessNotifyRoutine`, ETW-TI) với một **DLL giám sát ở User Mode** được nạp vào từng tiến trình mới tạo để đặt inline hook lên các hàm nhạy cảm trong `ntdll.dll`.

Khi chặn các [[Windows Native API and Virtual Memory Protections|Native API]] trọng yếu như `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtWriteVirtualMemory`, hay `NtCreateThreadEx`, EDR quan sát trực tiếp trước khi lệnh `syscall` chạy:
- Các thao tác chuyển quyền trang nhớ sang thực thi (`PAGE_EXECUTE_READWRITE` hoặc `PAGE_EXECUTE_READ`).
- Nội dung vùng đệm bộ nhớ ngay trước khi thực thi (có thể trích xuất/dump vùng nhớ để quét chữ ký và chấm dứt tiến trình nếu vi phạm chính sách).
- Chuỗi lời gọi (*call stack*) và thông tin module gọi hàm ở user-mode.

---

## 2. Cơ chế hoạt động của Inline Hooking

Để cài đặt inline hook, công cụ hooking tạm thời đổi quyền trang mã của hàm mục tiêu sang có thể ghi (`VirtualProtect` / `NtProtectVirtualMemory`), vá các byte lệnh nhảy, sau đó khôi phục lại quyền `PAGE_EXECUTE_READ`.

```mermaid
flowchart LR
    Caller["Tiến trình gọi<br/>NtProtectVirtualMemory"] --> Patch["Prologue đã bị vá trong ntdll.dll<br/>(E9 XX XX XX XX -> JMP HookFn)"]
    Patch --> EDR["Hàm kiểm tra của EDR<br/>(Phân tích tham số & Call Stack)"]
    EDR -- "Vi phạm chính sách" --> Block["Chấm dứt / Cảnh báo / Dump RAM"]
    EDR -- "Hợp lệ" --> Trampoline["Trampoline<br/>(Chạy lại các byte gốc đã bị ghi đè)"]
    Trampoline --> Resume["Phần còn lại của stub ntdll.dll<br/>(syscall -> Ring 0)"]
```

### Biến đổi ở mức byte mã máy

Xét 8 byte đầu của một stub x64 trong `ntdll.dll` trước và sau khi bị vá lệnh nhảy tương đối 5 byte (`0xE9 <rel32>`):

| Trạng thái | Offset `+0` đến `+7` (Hex) | Mã hợp ngữ tương ứng |
| :--- | :--- | :--- |
| **Stub sạch (Unhooked)** | `4C 8B D1 B8 50 00 00 00` | `mov r10, rcx` <br> `mov eax, 0x0050` |
| **Stub bị Inline Hook** | `E9 4B 12 A0 00 00 00 00` | `jmp <EDR_Hook_Handler>` *(ghi đè prologue)* |

1. **Detour Patch:** Bộ hook thay thế 5 byte đầu (nhảy tương đối gần `0xE9`) hoặc 12–14 byte đầu (nhảy tuyệt đối 64-bit như `mov rax, addr; jmp rax`) bằng lệnh chuyển hướng sang hàm kiểm tra.
2. **Trampoline (Cầu nhảy bảo toàn):** Các lệnh gốc bị ghi đè được chép sang một vùng đệm thực thi riêng gọi là **trampoline**, kèm lệnh nhảy quay lại phần đuôi chưa bị sửa của hàm gốc. Nhờ đó các lời gọi hợp lệ vẫn chạy tiếp vào kernel bình thường sau khi qua bước kiểm tra.

### Ví dụ minh họa cài đặt Inline Hook với thư viện MinHook (môi trường lab phòng thủ)

Trong các bài lab mô phỏng cơ chế cảm biến EDR, thư viện mã nguồn mở **MinHook** tự động hóa việc tính toán độ dài lệnh, dựng trampoline và tạm dừng các luồng khác để vá an toàn:

```cpp
// Khai báo con trỏ hàm gốc (trampoline) để chuyển tiếp các lời gọi hợp lệ
using fnNtProtectVirtualMemory = NTSTATUS(NTAPI*)(
    HANDLE, PVOID*, PSIZE_T, ULONG, PULONG
);
fnNtProtectVirtualMemory g_OriginalNtProtect = nullptr;

// Hàm kiểm tra (Hook Callback) chạy trước khi vào kernel
NTSTATUS NTAPI HookedNtProtectVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize,
    ULONG NewProtect, PULONG OldProtect
) {
    if (NewProtect == PAGE_EXECUTE_READWRITE || NewProtect == PAGE_EXECUTE_READ) {
        // Ghi log / kiểm tra nội dung vùng nhớ trước khi cho phép thực thi
    }
    return g_OriginalNtProtect(ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect);
}

// Khởi tạo và kích hoạt inline hook trên ntdll!NtProtectVirtualMemory
void InstallEducationalHook() {
    MH_Initialize();
    LPVOID pTarget = GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtProtectVirtualMemory");
    MH_CreateHook(pTarget, &HookedNtProtectVirtualMemory, reinterpret_cast<LPVOID*>(&g_OriginalNtProtect));
    MH_EnableHook(pTarget);
}
```

---

## 3. Ba hướng kỹ thuật vượt User-Mode Hook trong nghiên cứu bảo mật

Vì user-mode inline hook nằm trong chính không gian bộ nhớ Ring 3 thuộc sở hữu của tiến trình bị giám sát, tài liệu nghiên cứu phân loại ba mô hình vượt hook chủ đạo:

| Hướng tiếp cận | Cơ chế cốt lõi | Tương tác với hook trong `ntdll.dll` | Kỹ thuật tiêu biểu |
| :--- | :--- | :--- | :--- |
| **1. Direct Syscalls** | Tự nhúng lệnh `syscall` trong bộ nhớ caller; nạp SSN động hoặc tĩnh. | Bỏ qua hoàn toàn `ntdll.dll`; sẽ lỗi nếu thuật toán đọc SSN đòi hỏi prologue nguyên vẹn (`4C 8B D1 B8`). | [[Hell's Gate]], Halo's Gate, SysWhispers |
| **2. Indirect Syscalls** | Nạp `R10`/`EAX` cục bộ rồi `JMP` tới lệnh `syscall; ret` sẵn có trong `ntdll.dll`. | Nhảy qua prologue bị hook nhưng giữ địa chỉ trả về của `syscall` nằm trong `ntdll.dll`. | [[Windows System Calls and Direct Syscalls|Indirect Syscalls]] |
| **3. NTDLL Unhooking** | Ghi đè toàn bộ section `.text` bị hook của `ntdll.dll` bằng bản sạch từ nguồn hệ thống. | Gỡ bỏ vật lý mọi inline hook để các hàm Win32/Native API chạy bình thường. | [[NTDLL Unhooking]] (Disk, `\KnownDlls`, Suspended Process, Symbol Server) |

### Tương tác trực tiếp với Hell's Gate và phép kiểm tra chữ ký

1. **Điểm giới hạn của Hell's Gate cổ điển:** [[Hell's Gate]] trích xuất SSN bằng cách khẳng định 4 byte đầu của stub phải bằng đúng `4C 8B D1 B8` (`0xB8D18B4C`). Nếu inline hook đã ghi đè byte `+0` bằng `0xE9`, kiểm tra mẫu byte thất bại và Hell's Gate cổ điển không trích xuất được SSN của hàm đó.
2. **Hàm kiểm tra trạng thái hook:** Chính phép so sánh `*(PDWORD)pStub == 0xB8D18B4C` cũng được dùng để xác nhận trực quan một hàm `Nt*` đang bị hook hay đã trở về trạng thái sạch sau [[NTDLL Unhooking]].

> [!note] Sự tiến hóa sang Halo's Gate và Tartarus' Gate
> Xung đột ghi đè byte giữa inline hook và Hell's Gate là lý do ra đời của **Halo's Gate** và **Tartarus' Gate**: khi phát hiện stub mục tiêu bị vá (`0xE9`), thuật toán quét sang các stub lân cận chưa bị hook (nằm cách đều nhau theo thứ tự SSN tăng dần) để suy ngược ra SSN của hàm bị hook.

---

## Liên kết liên quan
- [[Hell's Gate]]
- [[NTDLL Unhooking]]
- [[Windows System Calls and Direct Syscalls]]
- [[Windows Native API and Virtual Memory Protections]]
