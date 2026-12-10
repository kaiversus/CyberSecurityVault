---
title: "Windows System Calls and Direct Syscalls"
aliases:
  - System Service Number
  - SSN
  - Direct Syscall
  - Indirect Syscall
  - Indirect Syscalls
  - Syscall
  - SSDT
tags:
  - cyber-security
  - windows-internals
  - syscalls
  - os-architecture
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Hell's Gate]]"
  - "[[NTDLL Unhooking]]"
  - "[[Windows Native API and Virtual Memory Protections]]"
  - "[[Windows x64 Calling Convention and Syscall ABI]]"
  - "[[User-Mode API Hooking and Inline Hooking]]"
---

# Windows System Calls, Direct Syscalls và Indirect Syscalls

> [!abstract] Định nghĩa
> **System Call (syscall)** là cơ chế kiến trúc có kiểm soát cho phép chương trình chạy ở chế độ người dùng không đặc quyền (**User Mode — Ring 3**) yêu cầu các dịch vụ đặc quyền (như cấp phát bộ nhớ, thao tác tệp, tạo luồng) từ **Windows Kernel (Ring 0)**. **Direct Syscall** bỏ qua lớp hàm bọc user-mode trong `ntdll.dll` bằng cách tự nạp **System Service Number (SSN)** và thực thi lệnh CPU `syscall` ngay trong mã của chính mình; còn **Indirect Syscall** chuẩn bị thanh ghi cục bộ rồi nhảy (`jmp`) tới lệnh `syscall; ret` có sẵn bên trong `ntdll.dll`.

---

## 1. Vòng đặc quyền (Privilege Rings) và phân tầng Windows API

Vi xử lý x86-64 hiện đại cưỡng chế tách biệt đặc quyền ở mức phần cứng bằng các vòng bảo vệ (*protection rings*). Windows sử dụng hai mức chính:

- **Ring 3 (User Mode):** Chạy các ứng dụng thông thường và DLL người dùng. Mã ở Ring 3 có không gian địa chỉ ảo tách biệt, không thể trực tiếp sửa bảng trang hay cấu trúc nhân.
- **Ring 0 (Kernel Mode):** Chạy nhân Windows (`ntoskrnl.exe`), lớp trừu tượng phần cứng (HAL) và các driver thiết bị với toàn quyền truy cập bộ nhớ và phần cứng.

Để đi qua ranh giới này an toàn, Windows tổ chức chuỗi gọi hàm phân tầng:

```mermaid
flowchart LR
    App["Mã ứng dụng"] --> Win32["Win32 Subsystem DLL<br/>(kernel32.dll / kernelbase.dll)<br/>vd: VirtualAlloc()"]
    Win32 --> Native["Native API Wrapper<br/>(ntdll.dll)<br/>vd: NtAllocateVirtualMemory()"]
    Native -- "Lệnh syscall<br/>(EAX = SSN)" --> Kernel["Windows Kernel<br/>(ntoskrnl.exe)<br/>KiSystemCall64 -> SSDT"]
```

1. **Tầng Win32 API:** Cung cấp các hàm thân thiện với lập trình viên (`VirtualAlloc`, `VirtualProtect`, `CreateThread`), thực hiện kiểm tra tham số sơ bộ rồi chuyển tiếp xuống tầng dưới.
2. **Tầng Native API (`ntdll.dll`):** Tầng user-mode thấp nhất ngay sát ranh giới kernel. Mọi dịch vụ nhân đều có một stub `Nt*` (hoặc `Zw*`) tương ứng trong `ntdll.dll`.
3. **Tầng điều phối nhân (`ntoskrnl.exe`):** Khi CPU chạy lệnh `syscall`, phần cứng chuyển từ Ring 3 sang Ring 0 và trao quyền điều khiển cho trình xử lý `KiSystemCall64` (được cấu hình trong thanh ghi `IA32_LSTAR` MSR).

---

## 2. System Service Numbers (SSNs) và bảng SSDT

Nhân Windows không định danh dịch vụ bằng chuỗi tên vì tra cứu chuỗi trên mỗi syscall sẽ gây trễ rất lớn. Thay vào đó, mỗi dịch vụ nhân mang một chỉ số nguyên duy nhất gọi là **System Service Number (SSN)** (hay *syscall ID*).

Khi `KiSystemCall64` nhận quyền điều khiển:
1. Đọc giá trị SSN đặt trong thanh ghi `EAX`.
2. Dùng SSN làm chỉ số tra cứu trong **System Service Descriptor Table (SSDT)** (`KeServiceDescriptorTable`) — bảng điều phối nội bộ chứa địa chỉ tương đối tới hàm xử lý thực sự trong kernel (vd: `nt!NtAllocateVirtualMemory`).
3. Thực thi dịch vụ, kiểm tra hợp lệ các con trỏ user-mode và trả về mã `NTSTATUS` trong `RAX` trước khi quay về Ring 3 bằng lệnh `sysret`.

### Giải phẫu một stub `ntdll.dll` sạch (chưa bị hook) trên x64

Mỗi hàm `Nt*` trong `ntdll.dll` cực kỳ ngắn gọn (thường chỉ 20–32 byte):

```nasm
NtAllocateVirtualMemory:
    4C 8B D1            mov r10, rcx                  ; Lưu tham số thứ 1 (xem x64 Syscall ABI)
    B8 18 00 00 00      mov eax, 18h                  ; Nạp SSN (0x0018 trên Windows 10 21H2)
    F6 04 25 ... 01     test byte ptr [7FFE0308h], 1  ; Kiểm tra cờ syscall trong KUSER_SHARED_DATA
    75 03               jne short legacy_int2e        ; Nhánh dự phòng dùng int 2Eh nếu cần
    0F 05               syscall                       ; Chuyển từ Ring 3 -> Ring 0
    C3                  ret                           ; Trả mã NTSTATUS cho hàm gọi
legacy_int2e:
    CD 2E               int 2Eh
    C3                  ret
```

> [!info] Tính biến động của SSN theo phiên bản Windows
> Microsoft **không** cam kết giữ cố định SSN giữa các phiên bản Windows hay bản cập nhật tính năng. Vì SSN là chỉ số mảng trong SSDT, chỉ cần thêm, bớt hoặc đổi thứ tự dịch vụ nhân là các SSN phía sau sẽ bị dịch chuyển.

### Kiểm tra tính toàn vẹn đầu stub (`0xB8D18B4C`)

Do mọi stub x64 sạch trong `ntdll.dll` đều mở đầu bằng đúng 4 byte `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`), các chương trình kiểm thử và phân tích thường so sánh 4 byte đầu (`DWORD`) theo thứ tự *little-endian* với hằng số **`0xB8D18B4C`** để biết hàm đang sạch hay bị hook:

```cpp
// Biểu diễn little-endian của chuỗi byte: 4C 8B D1 B8
constexpr DWORD UNHOOKED_STUB_SIGNATURE = 0xB8D18B4C;

bool IsStubUnhooked(PVOID pFunctionAddress) {
    return (*reinterpret_cast<PDWORD>(pFunctionAddress) == UNHOOKED_STUB_SIGNATURE);
}
```

Nếu giá trị khác `0xB8D18B4C`, phần mở đầu hàm (*prologue*) đã bị sửa đổi (thường bởi lệnh `JMP` `0xE9` của [[User-Mode API Hooking and Inline Hooking|inline hook]]) — đây là phép kiểm tra trạng thái chuẩn dùng trước và sau [[NTDLL Unhooking]].

---

## 3. So sánh Standard Call, Direct Syscall và Indirect Syscall

Trong luồng thực thi thông thường, mọi yêu cầu vào nhân đều phải đi qua `ntdll.dll`. Các giải pháp Endpoint Detection and Response (EDR) tận dụng nút cổ chai này để cài [[User-Mode API Hooking and Inline Hooking|user-mode inline hook]] ngay đầu stub `Nt*`. Trong nghiên cứu kiến trúc hệ thống, hai kỹ thuật syscall bỏ qua prologue bị hook gồm **Direct Syscall** và **Indirect Syscall**:

```mermaid
flowchart TD
    subgraph Standard ["1. Luồng gọi API chuẩn"]
        S1["Ứng dụng gọi NtProtectVirtualMemory()"] --> S2["Prologue của stub trong ntdll.dll"]
        S2 --> S3["EDR Inline Hook (JMP -> Hàm kiểm tra)"]
        S3 --> S4["Trampoline -> syscall trong ntdll.dll"]
        S4 --> S5["Windows Kernel (Ring 0)"]
    end

    subgraph Direct ["2. Luồng Direct Syscall"]
        D1["Phân giải SSN (vd: Hell's Gate)"] --> D2["Stub Assembly tự viết<br/>(mov r10, rcx; mov eax, SSN; syscall)"]
        D2 --> D3["Windows Kernel (Ring 0)<br/>(Địa chỉ trả về nằm ngoài ntdll.dll)"]
    end

    subgraph Indirect ["3. Luồng Indirect Syscall"]
        I1["Phân giải SSN + địa chỉ lệnh syscall trong ntdll.dll"] --> I2["Stub Assembly tự viết<br/>(mov r10, rcx; mov eax, SSN; jmp ntdll_syscall)"]
        I2 --> I3["Thực thi syscall; ret bên trong ntdll.dll<br/>(Nhảy qua phần prologue bị hook)"]
        I3 --> I4["Windows Kernel (Ring 0)<br/>(Địa chỉ trả về nằm trong ntdll.dll)"]
    end
```

### Đặc điểm của Direct Syscalls
- **Bỏ qua hoàn toàn mã trong `ntdll.dll`:** Vì luồng thực thi không nhảy vào trang mã đã bị vá của `ntdll.dll`, mọi user-mode inline hook đặt trên stub đó đều không bị kích hoạt.
- **Yêu cầu hợp ngữ (MASM):** C/C++ không có cú pháp phát lệnh `syscall` kèm ràng buộc thanh ghi `R10`/`EAX`, nên cần liên kết file `.asm` (xem [[Name Mangling, extern C, and MASM Integration]] và [[Windows x64 Calling Convention and Syscall ABI]]).
- **Giải quyết phụ thuộc phiên bản:** Kỹ thuật như [[Hell's Gate]] đọc động SSN từ các byte của stub trong bộ nhớ thay vì bảng tra cứu cứng.

### Đặc điểm và mã MASM của Indirect Syscalls
**Indirect Syscall** cải tiến Direct Syscall để giải quyết dấu hiệu *nguồn gốc lệnh gọi* (*call-origin detection*):

```nasm
.data
    dwSsn           DWORD 0h
    qSyscallAddr    QWORD 0h      ; Địa chỉ của lệnh 'syscall; ret' (0F 05 C3) bên trong ntdll.dll

.code
IndirectSyscallStub PROC
    mov r10, rcx                  ; Bảo toàn tham số thứ 1 theo x64 Syscall ABI
    mov eax, dwSsn                ; Nạp SSN vào EAX
    jmp qword ptr [qSyscallAddr]  ; Nhảy thẳng tới lệnh 'syscall; ret' trong ntdll.dll (vượt qua prologue)
IndirectSyscallStub ENDP
end
```

- **Lý do hoạt động:** Phần lớn inline hook chỉ ghi đè 5–14 byte đầu của stub, còn cặp lệnh `syscall; ret` (`0F 05 C3`) nằm ở khoảng offset `+0x12` phía sau vẫn nguyên vẹn. Khi nhảy thẳng tới địa chỉ đó, CPU thực thi `syscall` từ **bên trong không gian địa chỉ hợp lệ của `ntdll.dll`**, làm cho địa chỉ trả về tức thời (`RIP` lưu vào `RCX`) trỏ về `ntdll.dll` thay vì section `.text` của file `.exe`.
- **Giới hạn:** Phân tích sâu toàn bộ *call stack* ở tầng nhân vẫn có thể phát hiện khung gọi bất thường phía trên `ntdll.dll` (ví dụ gọi từ vùng nhớ private không gắn với file PE, hoặc SSN không khớp với tên hàm `ntdll.dll` chứa lệnh `syscall` vừa chạy).

| Tiêu chí kiến trúc | Standard Native Call | Direct Syscall | Indirect Syscall |
| :--- | :--- | :--- | :--- |
| **Chạy qua prologue của `ntdll.dll`** | Có (kích hoạt hook) | Không | Không (nhảy qua prologue) |
| **Vị trí lệnh `syscall` thực thi** | Trong `ntdll.dll` | Trong `.text` / RAM riêng của caller | Trong `ntdll.dll` |
| **Địa chỉ trả về tức thời (`RIP`)** | Trong `ntdll.dll` | Ngoài `ntdll.dll` (bất thường rõ) | Trong `ntdll.dll` |
| **Sửa đổi vùng nhớ `ntdll.dll`** | Không | Không | Không (khác [[NTDLL Unhooking]]) |
| **Vượt qua Kernel Callbacks / ETW-TI** | Không | Không | Không |

---

## 4. Góc nhìn phát hiện và Telemetry phòng thủ

Dù Direct và Indirect Syscalls tránh được user-mode hook trong `ntdll.dll`, cả hai **không thể vượt qua tầng nhân Windows**:
- **Kernel-Mode Callbacks & ETW-TI:** Các nguồn telemetry nhân (ETW Threat Intelligence, `ObRegisterCallbacks`, `PsSetCreateThreadNotifyRoutine`) vẫn quan sát trọn vẹn mọi syscall đi vào `ntoskrnl.exe`.
- **Kiểm tra Call-Origin và Call-Stack Unwinding:** Trong tiến trình Windows bình thường, lệnh `syscall` hầu như luôn xuất phát từ module hệ thống có chữ ký (`ntdll.dll` / `win32u.dll`). Direct Syscall bị phát hiện ngay qua `ProcessInstrumentationCallback` hoặc kiểm tra địa chỉ trả về; Indirect Syscall bị phát hiện khi đối chiếu toàn bộ chuỗi khung gọi (*kernel stack walk*) và đối khớp SSN với địa chỉ stub.
- **Hướng tiếp cận thay thế:** Thay vì viết stub hợp ngữ, tiến trình có thể gỡ bỏ hook trực tiếp bằng cách khôi phục toàn bộ section `.text` của `ntdll.dll` — xem chi tiết tại [[NTDLL Unhooking]].

---

## Liên kết liên quan
- [[Hell's Gate]]
- [[NTDLL Unhooking]]
- [[User-Mode API Hooking and Inline Hooking]]
- [[Windows x64 Calling Convention and Syscall ABI]]
- [[Windows Native API and Virtual Memory Protections]]
