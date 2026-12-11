---
title: "NTDLL Unhooking"
aliases:
  - NTDLL Remapping
  - Userland Unhooking
  - Hook Removal
  - Fresh NTDLL
tags:
  - cyber-security
  - windows-internals
  - edr-telemetry
  - memory-management
  - research-note
type: technique
created: 2026-12-09
related:
  - "[[Hell's Gate]]"
  - "[[Inline Hooking - User-Mode API Hooking]]"
  - "[[Kernel Patch Protection (PatchGuard)]]"
  - "[[Windows System Calls (Syscalls)]]"
  - "[[Direct Syscalls - Indirect Syscalls]]"
  - "[[Portable Executable (PE) Format]]"
  - "[[Windows Native API]]"
  - "[[Virtual Memory Protections]]"
  - "[[Process Environment Block (PEB)]]"
  - "[[Windows Section Objects - File Mapping]]"
  - "[[KnownDlls]]"
  - "[[Windows Process Creation Lifecycle]]"
  - "[[Per-Boot Shared ASLR]]"
  - "[[Microsoft Symbol Server - Winbindex]]"
  - "[[Event Tracing for Windows (ETW)]]"
---

# NTDLL Unhooking

> [!abstract] Tóm tắt tổng quan
> **NTDLL Unhooking** là một kỹ thuật thao tác bộ nhớ ở User Mode trên Windows được nghiên cứu rộng rãi trong lĩnh vực an toàn điểm cuối (*endpoint security*) và kỹ thuật telemetry phòng thủ. Thay vì đi vòng qua [[Inline Hooking - User-Mode API Hooking|user-mode inline API hooks]] bằng các stub hợp ngữ riêng (như [[Hell's Gate]] hoặc [[Direct Syscalls - Indirect Syscalls]]), NTDLL Unhooking khôi phục vùng mã thực thi `.text` của `ntdll.dll` đang nạp trong tiến trình về nguyên bản bằng cách đối chiếu và thay thế bằng section `.text` sạch lấy từ một nguồn hệ thống ngoài — bao gồm tệp trên đĩa, thư mục nhân `\KnownDlls`, tiến trình con tạm dừng/gỡ lỗi, hoặc Microsoft Public Symbol Server.

---

## 1. Vị trí trong hệ phân loại kỹ thuật nghiên cứu User-Mode Hooking

Trên Windows 64-bit, **[[Kernel Patch Protection (PatchGuard)]]** cấm các phần mềm bảo mật sửa trực tiếp bảng điều phối nhân SSDT. Vì thế nhiều giải pháp EDR kết hợp kernel callbacks với các [[Inline Hooking - User-Mode API Hooking|inline hook]] cài trực tiếp vào section `.text` của `ntdll.dll` trong mỗi tiến trình.

Trong tài liệu nghiên cứu học thuật và phòng thủ, ba mô hình vượt user-mode hook được so sánh trực tiếp như sau:

| Tiêu chí kiến trúc | Direct Syscalls (vd: [[Hell's Gate]]) | Indirect Syscalls | NTDLL Unhooking |
| :--- | :--- | :--- | :--- |
| **Cơ chế cốt lõi** | Chạy `syscall` từ stub assembly tự viết kèm SSN phân giải được. | Nạp thanh ghi cục bộ rồi `jmp` vào `syscall; ret` có sẵn trong `ntdll.dll`. | Thay thế section `.text` của `ntdll.dll` trong RAM bằng bản sạch từ nguồn OS. |
| **Trạng thái Inline Hook** | Vẫn nằm nguyên trong RAM (bị đi vòng qua). | Vẫn nằm nguyên trong RAM (bị đi vòng qua). | **Bị gỡ bỏ vật lý** khỏi ảnh `ntdll.dll` của tiến trình. |
| **Lời gọi API sau đó** | Phải viết wrapper riêng cho từng hàm `Nt*`. | Phải viết wrapper riêng cho từng hàm `Nt*`. | Toàn bộ Win32 và Native API chuẩn hoạt động bình thường không qua hook. |
| **Hồ sơ Call-Origin** | `syscall` chạy ngoài `ntdll.dll` (dễ lộ). | `syscall` chạy trong `ntdll.dll`. | Chuỗi gọi (*call stack*) qua `ntdll.dll` giống hệt tiến trình chuẩn. |
| **Dấu vết toàn vẹn bộ nhớ** | Không sửa các trang nhớ `ntdll.dll`. | Không sửa các trang nhớ `ntdll.dll`. | Kích hoạt Copy-on-Write trên toàn bộ trang `.text` của `ntdll.dll` (`PAGE_EXECUTE_WRITECOPY`). |

---

## 2. Kiến trúc cốt lõi: Quy trình thay thế section `.text`

Thay thế toàn bộ ảnh `ntdll.dll` trong RAM sẽ làm hỏng các section dữ liệu đang vận hành (`.data`, trạng thái trình nạp, heap và bảng relocation). Do đó, NTDLL Unhooking chỉ thay thế **duy nhất section `.text`** — nơi chứa toàn bộ stub `Nt*` và mọi lệnh vá `JMP` — tránh phải dựng lại IAT hay tính lại base relocation.

```mermaid
flowchart TD
    A["1. Tìm địa chỉ nền ntdll.dll cục bộ<br/>(PEB -> InMemoryOrderModuleList, Mục 1)"] --> B["2. Phân tích PE Header cục bộ<br/>Lấy địa chỉ & kích thước section .text"]
    B --> C["3. Thu nhận ảnh ntdll.dll sạch từ nguồn ngoài<br/>(Đĩa / \KnownDlls / Tiến trình tạm dừng / Symbol Server)"]
    C --> D["4. Xác định offset .text của bản sạch<br/>(Xử lý chênh lệch File Alignment 0x400 vs. Section Alignment 0x1000)"]
    D --> E["5. Tạm đổi quyền trang nhớ .text cục bộ<br/>VirtualProtect -> PAGE_EXECUTE_WRITECOPY"]
    E --> F["6. Đồng bộ vùng .text sạch lên .text cục bộ<br/>(Kích hoạt OS Copy-on-Write tách trang riêng)"]
    F --> G["7. Khôi phục quyền gốc của trang nhớ<br/>VirtualProtect -> PAGE_EXECUTE_READ (dwOldProtection)"]
```

### 2.1 Xác định `ntdll.dll` cục bộ và ranh giới section `.text`

1. **Lấy địa chỉ nền qua PEB:** Theo [[Process Environment Block (PEB)]], `ntdll.dll` luôn là mục thứ hai trong `PEB->Ldr->InMemoryOrderModuleList`. Truy xuất `Flink->Flink - 0x10` (trên x64) trả về trực tiếp `DllBase` mà không cần gọi `GetModuleHandle`.
2. **Xác định `.text` trong PE Header:** Có hai cách tương đương dựa trên [[Portable Executable (PE) Format]]:
   - **Đọc trực tiếp từ Optional Header:** Dùng `OptionalHeader.BaseOfCode` (thường `0x1000`) và `OptionalHeader.SizeOfCode`.
   - **Duyệt mảng `IMAGE_SECTION_HEADER`:** Dùng macro `IMAGE_FIRST_SECTION(pNtHdrs)`, tìm section `.text` (có thể dùng phép so sánh bitmask 4-byte không phân biệt hoa/thường `(*(PULONG)Name | 0x20202020) == 'xet.'` thay cho `strcmp`) để lấy `VirtualAddress` và `Misc.VirtualSize`.

### 2.2 Xử lý chênh lệch Alignment trên đĩa (`0x400`) so với trong RAM (`0x1000`)

Đây là điểm kỹ thuật quan trọng nhất quyết định quá trình đối chiếu byte có khớp chính xác hay không (xem [[Portable Executable (PE) Format#3. Các PE Section và chênh lệch Alignment trên đĩa vs. trong bộ nhớ]]):

- **Các nguồn đã ánh xạ (*Mapped Sources*):** `CreateFileMapping` kèm `SEC_IMAGE_NO_EXECUTE`, `\KnownDlls`, hoặc tiến trình con tạm dừng đều có `.text` nằm đúng tại **`VirtualAddress` = `0x1000` (4.096 byte)**.
- **Các nguồn tệp thô (*Raw Byte Sources*):** Đọc bằng `ReadFile` từ đĩa hoặc tải HTTP từ Microsoft Symbol Server giữ nguyên bố cục file gốc, trong đó `.text` thường nằm tại **`PointerToRawData` = `0x400` (1.024 byte)**, dù một số bản Windows build đặc thù vẫn căn ở **`0x1000` (4.096 byte)**.

Để tránh lệch 3.072 byte ($4096 - 1024 = \text{0xC00}$) giữa các bản build Windows khi xử lý buffer thô, mã phân tích sẽ kiểm tra trực tiếp `PointerToRawData` trong PE header hoặc đối chiếu 4 byte mở đầu vùng `.text` (trong `ntdll.dll` thường là các byte đệm `0xCC 0xCC 0xCC 0xCC`):

```cpp
// Minh họa logic xác định con trỏ .text chính xác trên buffer thô (raw PE) so với ảnh đã map
PVOID ResolveCleanTextPointer(PVOID pLocalTextBase, PVOID pSourcePeBuffer, bool isMappedLayout) {
    auto pSrcBase = reinterpret_cast<PBYTE>(pSourcePeBuffer);

    // Nếu nguồn đã ở bố cục bộ nhớ (SEC_IMAGE_NO_EXECUTE / \KnownDlls / Suspended Process)
    if (isMappedLayout) {
        return pSrcBase + 0x1000; // Nằm cố định tại VirtualAddress (4096 bytes)
    }

    // Với nguồn tệp thô (ReadFile / tải HTTP): mặc định thử FileAlignment 0x400 (1024 bytes)
    PBYTE pCandidate = pSrcBase + 0x400;

    // Đối chiếu 4 byte đầu với vùng .text cục bộ (thường là 0xCCCCCCCC); nếu lệch thì bù thêm 3072 byte (0xC00)
    if (*reinterpret_cast<PULONG>(pLocalTextBase) != *reinterpret_cast<PULONG>(pCandidate)) {
        pCandidate = pSrcBase + 0x1000;
    }
    return pCandidate;
}
```

### 2.3 Chuyển quyền Copy-on-Write (`PAGE_EXECUTE_WRITECOPY`) và kiểm tra trạng thái (`0xB8D18B4C`)

Vì các trang `.text` của `ntdll.dll` mặc định được hệ điều hành chia sẻ chung ở quyền `PAGE_EXECUTE_READ`, thao tác ghi phải chuyển quyền sang **`PAGE_EXECUTE_WRITECOPY`** trước khi khôi phục lại `dwOldProtection` (xem cơ chế Copy-on-Write chi tiết và ví dụ `VirtualProtect` tại [[Virtual Memory Protections]]).

Trong môi trường thực hành kiểm chứng, hàm chẩn đoán `PrintStubState` đối chiếu 4 byte đầu của một hàm mục tiêu (như `NtProtectVirtualMemory`) với hằng số `0xB8D18B4C` (`4C 8B D1 B8` ở thứ tự little-endian) để quan sát trực quan trạng thái trước và sau khi khôi phục:

```cpp
// Hàm chẩn đoán trạng thái prologue của một stub Nt* trong ntdll.dll
void PrintStubState(LPCSTR szFuncName, PVOID pStubAddr) {
    constexpr DWORD CLEAN_SYSCALL_PROLOGUE = 0xB8D18B4C; // Byte gốc: 4C 8B D1 B8 (mov r10, rcx; mov eax, ...)
    DWORD dwLeadingBytes = *reinterpret_cast<PDWORD>(pStubAddr);

    printf("[*] %s @ 0x%p -> 4 byte dau: 0x%08X [%s]\n",
        szFuncName,
        pStubAddr,
        dwLeadingBytes,
        (dwLeadingBytes == CLEAN_SYSCALL_PROLOGUE) ? "UNHOOKED (SACH)" : "HOOKED (DA BI VA)"
    );
}
```

---

## 3. Phân loại 4 nguồn thu nhận ảnh `ntdll.dll` sạch

Các biến thể NTDLL Unhooking được phân biệt dựa theo nguồn lấy ảnh `ntdll.dll` đối chiếu — mỗi nguồn gọi nhóm Windows API khác nhau (có đầy đủ mã nguồn minh họa ở các note vệ tinh liên kết) và tạo ra dấu vết telemetry hoàn toàn khác nhau:

### 3.1 Nguồn 1: Từ ổ đĩa (`C:\Windows\System32\ntdll.dll`)
Gồm hai cách truy cập (xem mã nguồn chi tiết tại [[Windows Section Objects - File Mapping]]):
1. **Đọc tệp thô (`CreateFileA` + `GetFileSize` + `HeapAlloc` + `ReadFile`):** Thu được mảng byte bố cục đĩa (`0x400` / `0x1000`).
2. **Ánh xạ tệp với `SEC_IMAGE_NO_EXECUTE` (`CreateFileMappingA` + `MapViewOfFile`):** Truyền cờ `PAGE_READONLY | SEC_IMAGE_NO_EXECUTE` (`0x11000000`) giúp ảnh tự căn chỉnh về `0x1000` mà **không kích hoạt callback nhân `PsSetLoadImageNotifyRoutine`**.
- **Hồ sơ Telemetry:** Dễ bị phát hiện nhất; mẫu hành vi mở `System32\ntdll.dll` trên đĩa kèm `VirtualProtect` lên `ntdll.dll` trong RAM nằm trong danh sách luật cảnh báo cơ bản của hầu hết EDR.

### 3.2 Nguồn 2: Từ thư mục nhân `\KnownDlls`
Ánh xạ trực tiếp Section Object dựng sẵn lúc khởi động máy tại **`\KnownDlls\ntdll.dll`** (xem mã nguồn `NtOpenSection` tại [[KnownDlls]]):
- Vì Win32 `OpenFileMapping` thất bại với `ERROR_BAD_PATHNAME`, phải dùng Native API **`NtOpenSection`** (`SECTION_MAP_READ`, `OBJECT_ATTRIBUTES`, `OBJ_CASE_INSENSITIVE`) rồi gọi `MapViewOfFile`.
- **Hồ sơ Telemetry:** Không phát sinh bất kỳ lệnh `CreateFile` đọc ổ đĩa nào; tuy nhiên lệnh `NtOpenSection` nhắm vào `\KnownDlls\ntdll.dll` từ ngoài `LdrLoadDll` vẫn bị theo dõi qua kiểm toán handle nhân và ETW.

### 3.3 Nguồn 3: Từ tiến trình con tạm dừng hoặc gỡ lỗi (`CREATE_SUSPENDED` / `DEBUG_PROCESS`)
Tận dụng [[Windows Process Creation Lifecycle|vòng đời khởi tạo tiến trình 2 giai đoạn]] và **[[Per-Boot Shared ASLR]]**:
- Tiến trình con tạo bằng `CREATE_SUSPENDED` hoặc `DEBUG_PROCESS` dừng lại ngay khi nhân vừa ánh xạ `.exe` và bản `ntdll.dll` sạch (trước khi EDR user-mode kịp gắn hook).
- Nhờ Shared ASLR, `ntdll.dll` trong tiến trình con nằm trùng khớp tuyệt đối về địa chỉ nền và `SizeOfImage` với tiến trình cha.
- **Hồ sơ Telemetry:** Không đọc đĩa hay mở `\KnownDlls`, nhưng tạo ra cảnh báo hành vi rất mạnh ở Sysmon Event ID 1 (tiến trình con tạo ở trạng thái suspended/debugged rồi bị hủy ngay lập tức) và Event ID 10 (`ReadProcessMemory` đọc đúng dải địa chỉ `ntdll.dll`).

### 3.4 Nguồn 4: Tải từ Microsoft Public Symbol Server (Winbindex)
Sử dụng siêu dữ liệu `TimeDateStamp` và `SizeOfImage` đọc từ PE Header cục bộ để ghép URL tải đúng bản build từ `msdl.microsoft.com` qua WinINet (xem mã nguồn `BuildSymbolServerUrl` và `DownloadBinaryViaWinINet` tại [[Microsoft Symbol Server - Winbindex]]):
- Tệp tải về có bố cục đĩa thô (cần xử lý chênh lệch `0x400` / `0x1000`).
- **Hồ sơ Telemetry:** Tránh được I/O cục bộ và tạo tiến trình con, nhưng kéo theo chuỗi nạp DLL mạng (`wininet.dll`, `winhttp.dll`, `sechost.dll`), phụ thuộc kết nối Internet và tạo lưu lượng HTTPS bất thường tới `msdl.microsoft.com` từ một tiến trình không phải debugger.

---

## 4. Bảng so sánh đánh đổi giữa các nguồn

| Nguồn ảnh sạch | Bố cục Alignment | Đọc đĩa `ntdll.dll` | Tạo tiến trình con | Kết nối mạng | Chỉ dấu phát hiện chính |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Đĩa (`ReadFile`)** | Thô (`0x400` / `0x1000`) | Có | Không | Không | Minifilter `CreateFile` vào `System32\ntdll.dll` + `VirtualProtect` trên `ntdll.dll`. |
| **Đĩa (`SEC_IMAGE_NO_EXECUTE`)** | Đã map (`0x1000`) | Có | Không | Không | `CreateFile` + `NtCreateSection` trên `ntdll.dll` (ẩn `PsSetLoadImageNotifyRoutine`). |
| **`\KnownDlls` (`NtOpenSection`)** | Đã map (`0x1000`) | Không | Không | Không | Gọi trực tiếp `NtOpenSection(\KnownDlls\ntdll.dll)` + `VirtualProtect`. |
| **Suspended / Debugged Process** | Đã map (`0x1000`) | Không | **Có** | Không | Tiến trình con `CREATE_SUSPENDED`/`DEBUG_PROCESS` sống cực ngắn + `ReadProcessMemory`. |
| **Symbol Server (`WinINet`)** | Thô (`0x400` / `0x1000`) | Không | Không | **Có** | Nạp `wininet.dll`/`winhttp.dll` + kết nối HTTPS bất thường tới `msdl.microsoft.com`. |

---

## 5. Góc nhìn phòng thủ và phát hiện (Detection Engineering)

Vì NTDLL Unhooking chỉ tác động lên vùng nhớ Ring 3, các hệ thống phòng thủ hiện đại phát hiện kỹ thuật này qua nhiều lớp kiểm soát ở tầng nhân:

1. **Giám sát ETW Threat Intelligence (ETW-TI) `PROTECTVM`:** Bất kể nguồn lấy ảnh sạch là gì, mọi biến thể NTDLL Unhooking đều buộc phải gọi `NtProtectVirtualMemory` để đổi quyền `.text` của `ntdll.dll` sang `PAGE_EXECUTE_WRITECOPY` hoặc `PAGE_EXECUTE_READWRITE`. Sự kiện ETW-TI ở tầng nhân lập tức ghi nhận việc đổi quyền thực thi trên DLL hệ thống ngoài giai đoạn khởi tạo.
2. **Điều tra trang nhớ Private Working Set (Copy-on-Write Forensics):** Sau khi ghi lên `.text` của `ntdll.dll`, cờ `Shared` trong Working Set (`QueryWorkingSetEx`) vĩnh viễn chuyển về `0`. Bộ quét bộ nhớ dễ dàng phát hiện tiến trình có số lượng lớn trang `.text` của `ntdll.dll` bị tách riêng bất thường.
3. **Kiểm tra toàn vẹn định kỳ (Hook Integrity Heartbeats):** Khi một sự kiện kernel xảy ra, tác nhân EDR có thể kiểm tra ngược lại các byte hook mà chính nó đã cài; nếu phát hiện prologue đã trở lại `4C 8B D1 B8` trong khi DLL giám sát vẫn đang nạp, đó là tín hiệu can thiệp (*tampering alert*) có độ tin cậy cực cao.
4. **Luật tương quan theo từng nguồn:** Phát hiện mở `\KnownDlls\ntdll.dll`, tiến trình con suspended bị hủy ngay sau `ReadProcessMemory`, hoặc kết nối `msdl.microsoft.com` từ ứng dụng không thuộc nhóm phát triển phần mềm.
5. **Chuyển dịch trọng tâm sang Kernel Telemetry:** Sự tồn tại của NTDLL Unhooking khẳng định lý do các nền tảng EDR hiện đại lấy **kernel telemetry** (ETW-TI, minifilters, kernel callbacks, hardware call-stack) làm trục phát hiện chính thay vì phụ thuộc hoàn toàn vào user-mode hook.

---

## 6. Bản đồ khái niệm liên quan (Satellite Notes)

- [[Inline Hooking - User-Mode API Hooking]] — Cơ chế inline hook `JMP` và 3 hướng vượt hook.
- [[Kernel Patch Protection (PatchGuard)]] — Nguyên nhân EDR phải dùng user-mode hooking trên x64.
- [[Windows System Calls (Syscalls)]] — Kiến trúc stub `ntdll.dll` và kiểm tra chữ ký `0xB8D18B4C`.
- [[Direct Syscalls - Indirect Syscalls]] — So sánh Direct/Indirect Syscalls với NTDLL Unhooking.
- [[Process Environment Block (PEB)]] — Tìm `ntdll.dll` qua `InMemoryOrderModuleList` (`Flink->Flink - 0x10`).
- [[Portable Executable (PE) Format]] — `IMAGE_SECTION_HEADER`, `BaseOfCode`/`SizeOfCode` và chênh lệch Alignment `0x400` vs. `0x1000`.
- [[Virtual Memory Protections]] — Copy-on-Write (`PAGE_EXECUTE_WRITECOPY`) và dấu vết `QueryWorkingSetEx`.
- [[Windows Native API]] — `NtProtectVirtualMemory` và `NtOpenSection`.
- [[Windows Section Objects - File Mapping]] — `SEC_IMAGE_NO_EXECUTE` và `PsSetLoadImageNotifyRoutine`.
- [[KnownDlls]] — Ánh xạ `\KnownDlls\ntdll.dll` qua `NtOpenSection` không đọc đĩa.
- [[Windows Process Creation Lifecycle]] — `CREATE_SUSPENDED`, `DEBUG_PROCESS` và `DebugActiveProcessStop`.
- [[Per-Boot Shared ASLR]] — Tính bất biến địa chỉ nền `ntdll.dll` giữa tiến trình cha và con.
- [[Microsoft Symbol Server - Winbindex]] — Công thức URL `msdl.microsoft.com` từ `TimeDateStamp` + `SizeOfImage` và WinINet.
- [[Event Tracing for Windows (ETW)]] — Giám sát `PROTECTVM` qua ETW-TI tầng nhân.
