---
title: Hell's Gate
aliases:
  - Hells Gate
  - Dynamic Syscall Resolution
  - VxTable Syscall Technique
tags:
  - cyber-security
  - windows-internals
  - syscalls
  - edr-telemetry
  - research-note
type: technique
created: 2026-12-09
related:
  - "[[Windows System Calls (Syscalls)]]"
  - "[[Direct Syscalls - Indirect Syscalls]]"
  - "[[NTDLL Unhooking]]"
  - "[[Windows Native API]]"
  - "[[Virtual Memory Protections]]"
  - "[[Windows x64 Calling Convention]]"
  - "[[Windows x64 Syscall ABI]]"
  - "[[Inline Hooking - User-Mode API Hooking]]"
  - "[[Process Environment Block (PEB)]]"
  - "[[Thread Environment Block (TEB)]]"
  - "[[Portable Executable (PE) Format]]"
  - "[[Export Address Table (EAT)]]"
  - "[[API Hashing]]"
  - "[[djb2 Hash Algorithm]]"
  - "[[Name Mangling - Symbol Decoration]]"
  - "[[Microsoft Macro Assembler (MASM)]]"
---

# Hell's Gate

> [!abstract] Tóm tắt tổng quan
> **Hell's Gate** là một kỹ thuật nghiên cứu hệ thống trên Windows x64, được công bố bởi *am0nsec* và *smelly__vx*, thực hiện phân giải động **System Service Numbers (SSNs)** trực tiếp từ ảnh `ntdll.dll` đang nằm trong bộ nhớ tại thời điểm chạy và gọi [[Direct Syscalls - Indirect Syscalls|direct system calls]] thông qua các stub hợp ngữ tối giản. Bằng cách tách rời lời gọi hệ thống khỏi cả bảng tra cứu SSN cố định theo phiên bản Windows lẫn lớp hàm bọc user-mode trong `ntdll.dll`, Hell's Gate minh họa rõ giới hạn cấu trúc của cơ chế [[Inline Hooking - User-Mode API Hooking|user-mode inline API hooking]] thuần túy trong các kiến trúc Endpoint Detection and Response (EDR).

---

## 1. Bối cảnh và động cơ nghiên cứu

Trong hệ điều hành Windows, ứng dụng user-mode không được phép truy cập trực tiếp tài nguyên nhân. Mọi lời gọi Win32 API chuẩn (như `VirtualAlloc` hay `VirtualProtect` trong `kernel32.dll` / `kernelbase.dll`) đều chuyển tiếp xuống tầng [[Windows Native API|Native API]] (`Nt*` / `Zw*`) do `ntdll.dll` cung cấp. Mỗi hàm `Nt*` đóng vai trò như một stub gọn nhẹ nạp mã định danh số — **System Service Number (SSN)** — vào thanh ghi `EAX` rồi chạy lệnh CPU `syscall` để chuyển quyền từ Ring 3 (User Mode) sang Ring 0 (Kernel Mode).

Vì mọi yêu cầu chuẩn ở user-mode đều phải đi qua `ntdll.dll`, các giải pháp bảo mật thường chèn cảm biến vào các stub này bằng [[Inline Hooking - User-Mode API Hooking|user-mode inline hooking]] (ví dụ ghi đè vài byte đầu của `NtProtectVirtualMemory` bằng lệnh nhảy `JMP` tới hàm kiểm tra).

### 1.1 Hạn chế của các phương pháp trước đó

Trước Hell's Gate, nghiên cứu về chặn bắt syscall xoay quanh hai mô hình chính:

1. **Gọi API chuẩn (Standard API Invocation):** Gọi bình thường qua Win32 hoặc `Nt*` sẽ chạy xuyên qua prologue của `ntdll.dll`, kích hoạt toàn bộ user-mode hook.
2. **Bảng Direct Syscall tĩnh (ví dụ SysWhispers v1):** Các triển khai đời đầu tránh chạy qua `ntdll.dll` bằng cách nhúng sẵn bảng tra cứu cứng ánh xạ số bản build Windows sang SSN. Tuy nhiên Microsoft thường xuyên thay đổi SSN qua các bản cập nhật Windows, làm giảm khả năng tương thích chéo và tạo dấu hiệu nhận diện tĩnh rõ rệt.

| Tiêu chí phân tích | Gọi Native API chuẩn | Bảng Syscall tĩnh (vd: SysWhispers v1) | Hell's Gate (Phân giải SSN động) |
| :--- | :--- | :--- | :--- |
| **Cách lấy SSN** | `ntdll.dll` tự nạp nội bộ | Nhúng cứng theo từng bản build Windows | Đọc động trực tiếp từ ảnh `ntdll.dll` trong RAM |
| **Tính tương thích phiên bản** | Native trên mọi bản Windows | Phải liên tục cập nhật bảng SSN | Độc lập phiên bản Windows (nếu stub chưa bị hook) |
| **Đi qua User-Mode Hook** | Có (chạy qua prologue `ntdll.dll`) | Không đi qua mã thực thi `ntdll.dll` | Không đi qua mã thực thi `ntdll.dll` |
| **Dấu vết tĩnh (Static Footprint)** | Chuỗi/IAT tiêu chuẩn | Bảng tra cứu SSN đặc trưng dễ nhận diện | Không có bảng SSN cứng; kết hợp [[API Hashing]] |
| **Điều kiện lỗi chính** | Bị user-mode hook chặn/ghi nhận | Bản build Windows không có trong bảng | Thất bại nếu prologue stub mục tiêu đã bị inline hook |

---

## 2. Tổng quan kiến trúc

Hell's Gate khắc phục cả vấn đề phụ thuộc bản build lẫn bảng tĩnh bằng cách tự đọc module `ntdll.dll` đã ánh xạ sẵn trong không gian bộ nhớ tiến trình, định vị các hàm `Nt*` mà không gọi các Win32 API bị giám sát (`GetModuleHandle` / `GetProcAddress`), trích xuất trực tiếp SSN từ mã máy của stub rồi chuyển vào nhân qua một thủ tục [[Microsoft Macro Assembler (MASM)|MASM]] tối giản.

```mermaid
flowchart TD
    A["1. Truy cập TEB/PEB qua GS:[0x60]"] --> B["2. Duyệt PEB -> Ldr -> InMemoryOrderModuleList"]
    B --> C["3. Xác định Base Address của ntdll.dll (Module thứ 2)"]
    C --> D["4. Phân tích PE Header tới Export Address Table (EAT)"]
    D --> E["5. Băm tên hàm export bằng djb2 & đối khớp hash mục tiêu"]
    E --> F["6. Kiểm tra opcode đầu stub (4C 8B D1 B8) & trích xuất SSN 16-bit"]
    F --> G["7. Lưu kết quả vào cấu trúc VX_TABLE trong bộ nhớ"]
    G --> H["8. Gọi HellsGate(SSN) -> Lưu SSN vào biến toàn cục"]
    H --> I["9. Gọi HellDescent(...) -> Thực thi lệnh syscall trực tiếp"]
```

---

## 3. Các cấu trúc dữ liệu cốt lõi

Để quản lý gọn gàng thông tin các Native API đã phân giải, Hell's Gate định nghĩa hai cấu trúc (thường đặt trong file tiêu đề `hellsgate.h`).

### 3.1 `VX_TABLE_ENTRY`

Mỗi dịch vụ hệ thống cần phân giải động được biểu diễn bằng một bản ghi `VX_TABLE_ENTRY`:

```cpp
struct VX_TABLE_ENTRY {
    PVOID   pAddress;     // Virtual address of the Nt* function stub in ntdll.dll
    DWORD64 dwHash;       // Precomputed 64-bit djb2 hash of the function name
    WORD    wSystemCall;  // Extracted 16-bit System Service Number (SSN)
};
```

- **`pAddress` (`PVOID`)**: Lưu địa chỉ ảo runtime của hàm export trong `ntdll.dll`, chỉ dùng để **đọc opcode** chứ không gọi thực thi trực tiếp.
- **`dwHash` (`DWORD64`)**: Lưu giá trị băm 64-bit tính bằng [[djb2 Hash Algorithm|thuật toán djb2]], loại bỏ chuỗi tên API gốc khỏi file nhị phân.
- **`wSystemCall` (`WORD`)**: Lưu giá trị SSN 16-bit trích xuất từ lệnh `mov eax, <SSN>` của stub.

### 3.2 `VX_TABLE`

Cấu trúc tổng hợp `VX_TABLE` gom nhóm toàn bộ các `VX_TABLE_ENTRY` cần dùng — ví dụ 4 hàm [[Windows Native API|Native API]] tiêu biểu trong mô hình quản lý bộ nhớ và luồng (`NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtCreateThreadEx`, `NtWaitForSingleObject`):

```cpp
struct VX_TABLE {
    VX_TABLE_ENTRY NtAllocateVirtualMemory;
    VX_TABLE_ENTRY NtProtectVirtualMemory;
    VX_TABLE_ENTRY NtCreateThreadEx;
    VX_TABLE_ENTRY NtWaitForSingleObject;
};
```

---

## 4. Cơ chế kỹ thuật từng bước

### Giai đoạn 1: Định vị `ntdll.dll` qua PEB Traversal

Thay vì gọi `GetModuleHandleA("ntdll.dll")` (nằm trong `kernel32.dll` và có thể bị theo dõi), Hell's Gate đọc trực tiếp địa chỉ nền của `ntdll.dll` từ siêu dữ liệu tiến trình ở user-mode (xem chi tiết tại [[Process Environment Block (PEB)]] và [[Thread Environment Block (TEB)]]):

1. **Đọc TEB/PEB:** Trên Windows x64, thanh ghi đoạn `GS` trỏ tới **Thread Environment Block (TEB)**. Hàm nội tại `__readgsqword(0x60)` trả về trực tiếp con trỏ **Process Environment Block (PEB)**.
2. **Duyệt danh sách module:** Trường `PEB->Ldr` trỏ tới `PEB_LDR_DATA` chứa danh sách liên kết đôi vòng `InMemoryOrderModuleList`.
3. **Lấy `ntdll.dll`:** Sử dụng macro `CONTAINING_RECORD` để truy ngược từng `LDR_DATA_TABLE_ENTRY` từ `LIST_ENTRY`, bỏ qua mục 0 (chính file `.exe` có `DllBase == PEB->ImageBaseAddress`). Theo quy ước cố định của Windows Loader, **`ntdll.dll` luôn là module thứ 2**, cung cấp `DllBase` mà không cần gọi API ngoài.

### Giai đoạn 2: Phân tích PE Header và Export Address Table (EAT)

Khi đã có `pNtdllBase`, Hell's Gate tự phân tích [[Portable Executable (PE) Format|cấu trúc PE]] và [[Export Address Table (EAT)]] trong bộ nhớ:

1. Xác thực chữ ký DOS Header (`e_magic == IMAGE_DOS_SIGNATURE`, tức `0x5A4D` / `"MZ"`).
2. Cộng `e_lfanew` tới `IMAGE_NT_HEADERS` và xác thực chữ ký NT (`IMAGE_NT_SIGNATURE`, tức `0x00004550` / `"PE\0\0"`).
3. Đọc `OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress` (**RVA**) rồi cộng với `pNtdllBase` để lấy `IMAGE_EXPORT_DIRECTORY`.

### Giai đoạn 3: Phân giải tên hàm bằng `djb2` Hashing

Bên trong `GetVxTableEntry`, thuật toán kết hợp 3 mảng song song của `IMAGE_EXPORT_DIRECTORY` (`AddressOfNames`, `AddressOfNameOrdinals`, `AddressOfFunctions`):

1. Duyệt chỉ số `i` từ `0` đến `NumberOfNames - 1`.
2. Tự đếm độ dài chuỗi tên hàm ASCII (tránh phụ thuộc CRT như `strlen`).
3. Tính mã băm [[djb2 Hash Algorithm|djb2 64-bit]] với seed tùy biến `0x7734773477347734`.
4. Khi khớp `pVxTableEntry->dwHash`, lấy chỉ số ordinal từ `AddressOfNameOrdinals[i]`, tra RVA trong `AddressOfFunctions[ordinal]` rồi tính `pAddress = pModuleBase + RVA`.

### Giai đoạn 4: Kiểm tra Opcode động và trích xuất SSN

Đây là sáng tạo cốt lõi của Hell's Gate. Trên Windows x64, mọi stub `ntdll.dll` chưa bị hook đều có phần mở đầu (*prologue*) đồng nhất:

```nasm
; Example: NtAllocateVirtualMemory on Windows 10 21H2 (SSN = 0x0018)
Offset  Bytes           Assembly
+0x00   4C 8B D1        mov r10, rcx
+0x03   B8 18 00 00 00  mov eax, 0x00000018
+0x08   ...             test byte ptr [...], 1
```

Hell's Gate kiểm tra 4 byte đầu tiên tại `pAddress`:

```cpp
PBYTE pFn = reinterpret_cast<PBYTE>(pVxTableEntry->pAddress);
if (pFn[0] == 0x4c && pFn[1] == 0x8b && pFn[2] == 0xd1 && pFn[3] == 0xb8) {
    BYTE high = pFn[5];
    BYTE low  = pFn[4];
    pVxTableEntry->wSystemCall = static_cast<WORD>((high << 8) | low);
    return TRUE;
}
```

Do x86-64 lưu số theo thứ tự **little-endian**, byte `+4` là byte thấp (`low`) và byte `+5` là byte cao (`high`) của toán hạng tức thời nạp vào `EAX`. Biểu thức `(high << 8) | low` tái tạo chính xác mã SSN 16-bit.

### Giai đoạn 5: Thực thi bằng Assembly (`HellsGate` và `HellDescent`)

Vì C/C++ trên x64 không hỗ trợ phát trực tiếp lệnh `syscall` (và không đảm bảo bố cục thanh ghi khi trình biên dịch tối ưu hóa), Hell's Gate ủy quyền phần thực thi cho hai thủ tục [[Microsoft Macro Assembler (MASM)|MASM]] khai báo kèm [[Name Mangling - Symbol Decoration|`extern "C"`]]:

```cpp
extern "C" VOID HellsGate(WORD wSystemCall);
extern "C" NTSTATUS HellDescent(...);
```

Cài đặt hợp ngữ x64 tuân thủ nghiêm ngặt [[Windows x64 Syscall ABI]] và [[Windows x64 Calling Convention]]:

```nasm
.data
    wSystemCall DWORD 0h

.code
HellsGate PROC
    mov wSystemCall, 0h
    mov wSystemCall, ecx        ; Store 1st argument (SSN in ECX) globally
    ret
HellsGate ENDP

HellDescent PROC
    mov r10, rcx                ; Preserve 1st syscall arg (RCX is overwritten by syscall)
    mov eax, wSystemCall        ; Load stored SSN into EAX
    syscall                     ; Transition Ring 3 -> Ring 0
    ret                         ; Return NTSTATUS in RAX/EAX
HellDescent ENDP
end
```

#### Quy trình gọi hai bước tuần tự
Mỗi direct syscall phải gọi theo đúng cặp thứ tự:
1. **`HellsGate(entry.wSystemCall)`** ghi SSN mục tiêu vào biến toàn cục `wSystemCall`.
2. **`HellDescent(arg1, arg2, ...)`** được gọi ngay sau đó dưới dạng hàm variadic. Trình biên dịch tự xếp tham số theo chuẩn Microsoft x64 ABI (`RCX`, `RDX`, `R8`, `R9` và stack), `HellDescent` chép `RCX` sang `R10`, nạp `wSystemCall` vào `EAX`, và thực thi `syscall`.

> [!warning] Cảnh báo về an toàn đa luồng (Thread Safety)
> Do `wSystemCall` là một biến toàn cục duy nhất trong section `.data`, cặp hàm `HellsGate` -> `HellDescent` **không an toàn trong môi trường đa luồng (*not thread-safe*)**. Nếu hai luồng cùng gọi `HellsGate` song song trước khi vào `HellDescent`, điều kiện tranh chấp (*race condition*) sẽ ghi đè `wSystemCall` và gọi nhầm dịch vụ nhân.

---

## 5. Giới hạn cấu trúc và sự tiến hóa kỹ thuật

Dù giải quyết được bài toán phụ thuộc bảng SSN tĩnh, Hell's Gate cổ điển vẫn tồn tại một giới hạn kiến trúc rõ rệt:

> [!caution] Phụ thuộc vào stub chưa bị Inline Hook
> Hell's Gate yêu cầu 4 byte đầu của stub trong `ntdll.dll` phải khớp chính xác `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`). Nếu EDR đã **cài sẵn [[Inline Hooking - User-Mode API Hooking|inline hook]]** (thường ghi đè byte `+0` bằng lệnh nhảy `0xE9`), điều kiện đối chiếu thất bại và `GetVxTableEntry` trả về `FALSE`, không trích xuất được SSN.

Chính hạn chế này đã thúc đẩy nhiều nhánh nghiên cứu tiếp theo:
- **Halo's Gate:** Tận dụng việc các stub `Nt*` xếp liên tiếp trong `ntdll.dll` (thường cách nhau 32 byte) với SSN tăng đều; nếu stub mục tiêu bị hook, Halo's Gate quét sang các stub hàng xóm chưa bị hook để cộng/trừ suy ra SSN bị che khuất.
- **Tartarus' Gate:** Mở rộng Halo's Gate để nhận diện thêm các mẫu hook đặt sâu hơn vài byte sau `mov r10, rcx`.
- **Indirect Syscalls:** Thay vì chạy lệnh `syscall` ngay trong section `.text` của ứng dụng, [[Direct Syscalls - Indirect Syscalls|indirect syscalls]] nhảy (`jmp`) tới cặp lệnh `syscall; ret` có sẵn bên trong `ntdll.dll` để địa chỉ trả về mà nhân quan sát xuất phát từ module hệ thống có chữ ký.
- **[[NTDLL Unhooking]]:** Đi theo hướng tiếp cận hoàn toàn khác — thay vì tránh `ntdll.dll` bằng stub assembly, kỹ thuật này ghi đè section `.text` bị hook của `ntdll.dll` bằng bản gốc sạch từ đĩa, `\KnownDlls`, tiến trình tạm dừng hoặc Microsoft Symbol Server.

---

## 6. Góc nhìn phòng thủ và phát hiện (Detection Engineering)

Nghiên cứu Hell's Gate giúp kỹ sư phòng thủ hiểu rõ vì sao kiến trúc bảo mật hiện đại không thể chỉ dựa vào user-mode hooking:

1. **Kernel-Mode Telemetry & Callbacks:** Các driver nhân đăng ký qua cơ chế chính thức của Windows (`PsSetCreateThreadNotifyRoutine`, `ObRegisterCallbacks`) và **ETW Threat Intelligence (ETW-TI)** quan sát trọn vẹn mọi thay đổi trạng thái trong nhân bất kể lời gọi đi qua `ntdll.dll` hay direct `syscall`.
2. **Kiểm tra địa chỉ trả về & Call Stack:** Trong ứng dụng bình thường, địa chỉ trả về lưu vào `RCX` khi `syscall` luôn nằm bên trong `ntdll.dll`. Với Hell's Gate cổ điển, lệnh `syscall` chạy từ section `.text` của file `.exe` hoặc vùng nhớ private — bất thường dễ phát hiện bằng kernel stack walking.
3. **Process Instrumentation Callbacks (`NtSetInformationProcess`):** Bên phòng thủ có thể đăng ký `ProcessInstrumentationCallback` để chặn kiểm tra ngay thời điểm CPU quay từ Ring 0 về Ring 3, xác minh xem lệnh `syscall` có xuất phát hợp lệ từ `ntdll.dll` hay không.
4. **Phân tích hành vi bảo vệ bộ nhớ:** Dù `NtAllocateVirtualMemory` và `NtProtectVirtualMemory` được gọi bằng direct syscall, chuỗi chuyển quyền `PAGE_READWRITE` -> `PAGE_EXECUTE_READ` (hoặc cấp phát `PAGE_EXECUTE_READWRITE`) kết hợp tạo luồng trỏ vào vùng nhớ private không gắn file PE vẫn là chỉ dấu hành vi mạnh (xem [[Virtual Memory Protections]]).

---

## 7. Bản đồ khái niệm liên quan (Satellite Notes)

- [[Windows System Calls (Syscalls)]] — Chuyển đổi Ring 3 -> Ring 0, SSDT, SSN và giải phẫu stub `ntdll.dll`.
- [[Direct Syscalls - Indirect Syscalls]] — So sánh Direct vs. Indirect Syscalls và kiểm tra Call-Origin.
- [[Inline Hooking - User-Mode API Hooking]] — Cơ chế inline hook bằng `JMP` và lý do vừa thúc đẩy vừa vô hiệu hóa Hell's Gate cổ điển.
- [[Kernel Patch Protection (PatchGuard)]] — Nguyên nhân EDR hiện đại chuyển từ SSDT hooking sang user-mode hooking.
- [[Process Environment Block (PEB)]] — Duyệt `PEB->Ldr->InMemoryOrderModuleList` tìm `ntdll.dll`.
- [[Thread Environment Block (TEB)]] — Thanh ghi đoạn `GS:[0x30]` / `GS:[0x60]` và cấu trúc dữ liệu luồng.
- [[Portable Executable (PE) Format]] — DOS/NT headers và quy đổi RVA sang VA.
- [[Export Address Table (EAT)]] — Thuật toán tra cứu 3 mảng của `IMAGE_EXPORT_DIRECTORY`.
- [[API Hashing]] — Phân giải hàm động tránh chuỗi tên tĩnh trong IAT/binary.
- [[djb2 Hash Algorithm]] — Công thức băm `djb2` và seed tùy biến `0x7734773477347734`.
- [[Windows x64 Calling Convention]] — Phân bổ thanh ghi `RCX`/`RDX`/`R8`/`R9`, Shadow Space và hàm variadic.
- [[Windows x64 Syscall ABI]] — Lý do bắt buộc `mov r10, rcx` trước lệnh `syscall`.
- [[Name Mangling - Symbol Decoration]] — Vô hiệu hóa C++ Symbol Decoration bằng `extern "C"`.
- [[Microsoft Macro Assembler (MASM)]] — Tích hợp file `.asm` (`ml64.exe`) trên MSVC x64.
- [[Windows Native API]] — Win32 vs. Native API (`Nt*`) và mã trạng thái `NTSTATUS`.
- [[Virtual Memory Protections]] — Quyền trang nhớ (`RW`, `RX`, `RWX`) và nguyên lý W^X.
- [[NTDLL Unhooking]] — Hướng tiếp cận thay thế gỡ bỏ user-mode hook bằng cách khôi phục section `.text` của `ntdll.dll`.
