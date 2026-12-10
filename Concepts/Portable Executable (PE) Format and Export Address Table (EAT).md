---
title: "Portable Executable (PE) Format and Export Address Table (EAT)"
aliases:
  - PE Format
  - PE Header
  - Export Address Table
  - EAT
  - RVA
  - Relative Virtual Address
  - IMAGE_EXPORT_DIRECTORY
  - IMAGE_SECTION_HEADER
  - Section Alignment
  - File Alignment
  - IAT
  - Import Address Table
  - Export Forwarding
  - TimeDateStamp
  - SizeOfImage
tags:
  - cyber-security
  - windows-internals
  - binary-analysis
  - pe-format
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Hell's Gate]]"
  - "[[NTDLL Unhooking]]"
  - "[[DLL Sideloading and DLL Proxying]]"
  - "[[Process Environment Block (PEB) and Thread Environment Block (TEB)]]"
  - "[[API Hashing and the djb2 Algorithm]]"
  - "[[DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files]]"
  - "[[Windows Symbol Server, Winbindex, and PE Build Metadata]]"
---

# Định dạng Portable Executable (PE) và Export Address Table (EAT)

> [!abstract] Định nghĩa
> **Portable Executable (PE)** là định dạng tệp nhị phân chuẩn cho file thực thi (`.exe`), thư viện liên kết động (`.dll`) và trình điều khiển nhân (`.sys`) trên Windows. Bên trong cấu trúc PE của một DLL, bảng **Export Address Table (EAT)** — được mô tả qua cấu trúc `IMAGE_EXPORT_DIRECTORY` — ánh xạ tên hàm và số thứ tự (*ordinal*) được xuất ra sang địa chỉ trong bộ nhớ, cho phép phân giải động địa chỉ hàm tại thời điểm chạy (như các stub `Nt*` trong `ntdll.dll`).

---

## 1. Virtual Address (VA) và Relative Virtual Address (RVA)

Vì cơ chế **Address Space Layout Randomization (ASLR)** (ngẫu nhiên hóa bố cục không gian địa chỉ) nạp các module tại các địa chỉ nền khác nhau sau mỗi lần khởi động máy hoặc giữa các tiến trình, các header của file PE hiếm khi lưu địa chỉ tuyệt đối. Thay vào đó, mọi con trỏ nội bộ đều được biểu diễn bằng **Relative Virtual Address (RVA)** — độ lệch tương đối tính từ đầu module:

$$\text{VA} = \text{ModuleBase} + \text{RVA}$$

- **`ModuleBase` (`DllBase`)**: Địa chỉ ảo bắt đầu nơi ảnh PE được nạp vào bộ nhớ (ví dụ thu được qua [[Process Environment Block (PEB) and Thread Environment Block (TEB)|PEB Traversal]]).
- **`RVA`**: Số byte chênh lệch tính từ `ModuleBase`. Trong C/C++, khi cộng `RVA`, luôn phải ép kiểu `ModuleBase` sang con trỏ 1 byte (`PBYTE` hoặc `uint8_t*`) để tránh phép cộng nhân tỷ lệ (*scaled pointer arithmetic*) của con trỏ kiểu lớn hơn.

---

## 2. Cấu trúc phân tầng của các PE Header

Khi một DLL được nạp vào bộ nhớ, các header nằm ở những trang bộ nhớ đầu tiên tính từ `ModuleBase`:

```mermaid
flowchart TD
    Base["ModuleBase (+0x00)<br/>IMAGE_DOS_HEADER<br/>e_magic = 'MZ' (0x5A4D)<br/>e_lfanew = Offset tới NT Headers"]
    Base -- "ModuleBase + e_lfanew" --> NT["IMAGE_NT_HEADERS<br/>Signature = 0x00004550 (PE)<br/>FileHeader + OptionalHeader"]
    NT -- "OptionalHeader.DataDirectory[0]<br/>(IMAGE_DIRECTORY_ENTRY_EXPORT)" --> ExportDir["IMAGE_EXPORT_DIRECTORY<br/>(tại ModuleBase + ExportDir.VirtualAddress)"]
    ExportDir --> Names["AddressOfNames<br/>Mảng DWORD RVA -> Chuỗi tên ASCII"]
    ExportDir --> Ordinals["AddressOfNameOrdinals<br/>Mảng WORD chỉ số Ordinal"]
    ExportDir --> Funcs["AddressOfFunctions<br/>Mảng DWORD RVA -> Mã lệnh hàm"]
```

### Các bước kiểm tra hợp lệ khi duyệt PE Header
Bất kỳ trình phân tích PE thủ công chuẩn mực nào (như `GetImageExportDirectory` trong [[Hell's Gate]] hoặc bộ tìm section `.text` trong [[NTDLL Unhooking]]) đều phải xác thực chữ ký trước khi truy cập sâu hơn:

1. **DOS Header (`IMAGE_DOS_HEADER`):** Nằm tại offset `0`. Kiểm tra `e_magic == IMAGE_DOS_SIGNATURE` (`0x5A4D`, ASCII `"MZ"`). Đọc `e_lfanew` — độ lệch tính bằng byte dẫn đến NT Headers.
2. **NT Headers (`IMAGE_NT_HEADERS`):** Nằm tại `ModuleBase + e_lfanew`. Kiểm tra `Signature == IMAGE_NT_SIGNATURE` (`0x00004550`, ASCII `"PE\0\0"`). Cấu trúc này gồm hai phần con trọng yếu:
   - **`FileHeader` (`IMAGE_FILE_HEADER`):** Chứa kiến trúc máy, `NumberOfSections` (số lượng section), và **`TimeDateStamp`** (dấu thời gian biên dịch 32-bit, được ghép cùng `SizeOfImage` để định danh duy nhất file hệ thống trên [[Windows Symbol Server, Winbindex, and PE Build Metadata|Microsoft Symbol Server]]).
   - **`OptionalHeader` (`IMAGE_OPTIONAL_HEADER`):** Dù mang tên "Optional" (tùy chọn), header này là **bắt buộc** với mọi file `.exe` và `.dll`. Các trường quan trọng gồm:
     - **`BaseOfCode`** & **`SizeOfCode`**: Offset tương đối và kích thước của vùng mã thực thi chính (`.text`).
     - **`SizeOfImage`**: Tổng kích thước ảnh PE sau khi ánh xạ vào bộ nhớ ảo (làm tròn theo `SectionAlignment`), rất quan trọng khi đọc ảnh xuyên tiến trình hoặc tải file từ Symbol Server.
     - **`SectionAlignment`** & **`FileAlignment`**: Bội số căn chỉnh các section trong bộ nhớ ảo so với trên ổ đĩa.
     - **`DataDirectory[16]`**: Mảng mô tả 16 bảng dữ liệu chính — nổi bật là phần tử `0` (`IMAGE_DIRECTORY_ENTRY_EXPORT`) trỏ tới EAT và phần tử `1` (`IMAGE_DIRECTORY_ENTRY_IMPORT`) trỏ tới Import Directory / IAT.

---

## 3. Các PE Section và sự khác biệt Alignment trên đĩa vs. trong bộ nhớ

Ngay phía sau `IMAGE_NT_HEADERS` là mảng các cấu trúc **`IMAGE_SECTION_HEADER`** — mỗi phần tử mô tả một phân vùng (*section*) như `.text` (mã máy thực thi), `.rdata` (hằng số chỉ đọc, bảng import/export), `.data` (biến toàn cục đã khởi tạo), `.reloc` (bảng điều chỉnh địa chỉ nền). Macro chuẩn **`IMAGE_FIRST_SECTION(pNtHeaders)`** trả về con trỏ đến section header đầu tiên.

### Các trường trọng yếu của `IMAGE_SECTION_HEADER`

| Trường dữ liệu | Ngữ cảnh | Ý nghĩa |
| :--- | :--- | :--- |
| **`Name[8]`** | Cả hai | Tối đa 8 byte ASCII đặt tên section (ví dụ `".text\0\0\0"`). |
| **`VirtualAddress`** | Trong bộ nhớ (Mapped) | RVA nơi section bắt đầu sau khi trình nạp Windows ánh xạ (căn chỉnh theo `SectionAlignment`, thường là **`0x1000` / 4.096 byte**). |
| **`Misc.VirtualSize`** | Trong bộ nhớ (Mapped) | Kích thước thực (chưa đệm) của section trong bộ nhớ. |
| **`PointerToRawData`** | Trên đĩa (Raw File) | Offset byte tính từ đầu file gốc trên đĩa (căn chỉnh theo `FileAlignment`, thường là **`0x400` / 1.024 byte** hoặc `0x200` / 512 byte; một số bản Windows đặt `.text` ngay tại `0x1000`). |
| **`SizeOfRawData`** | Trên đĩa (Raw File) | Kích thước section trên đĩa (làm tròn theo `FileAlignment`). |

### Bố cục Raw Disk (trên đĩa) so với Mapped Memory (trong bộ nhớ)

Một sai lầm rất hay gặp khi xử lý PE thủ công (đặc biệt trong [[NTDLL Unhooking]]) là nhầm lẫn giữa **raw disk offset** và **mapped virtual offset**:

```mermaid
flowchart LR
    subgraph Disk ["File PE thô trên đĩa (ReadFile / tải HTTP)"]
        D1["0x0000: PE Headers<br/>(DOS + NT + Section Headers)"]
        D2["0x0400 (1.024 B): Section .text<br/>(PointerToRawData)"]
        D3["Các section tiếp theo<br/>(căn theo FileAlignment)"]
        D1 --- D2 --- D3
    end

    subgraph Mem ["Ảnh PE đã ánh xạ vào RAM (OS Loader / SEC_IMAGE)"]
        M1["+0x0000: PE Headers<br/>(Đệm tròn 1 trang nhớ = 4.096 B)"]
        M2["+0x1000 (4.096 B): Section .text<br/>(VirtualAddress, trang RX)"]
        M3["Các section tiếp theo<br/>(căn theo SectionAlignment)"]
        M1 --- M2 --- M3
    end

    D2 -- "Chênh lệch = 0x1000 - 0x0400<br/>(3.072 byte đệm)" --> M2
```

- Khi ảnh PE được nạp bởi Windows Loader hoặc ánh xạ bằng **`SEC_IMAGE` / `SEC_IMAGE_NO_EXECUTE`** (xem [[Windows Section Objects, File Mapping, and KnownDlls]]), nhân hệ điều hành tự giãn header và căn chỉnh từng section về đúng `VirtualAddress` (`0x1000`).
- Khi đọc cùng file PE đó như một mảng byte thô (qua `ReadFile` hoặc tải qua HTTP), các section vẫn nằm nén tại `PointerToRawData` (thường là `0x400`, đôi khi là `0x1000` ở một số bản build). Vì vậy, mã đọc buffer thô luôn phải tra `PointerToRawData` (hoặc đối chiếu các byte đầu của `.text`) thay vì mặc định cộng `0x1000`.

### Ví dụ mã C++ tìm section `.text` từ PE Header

```cpp
// Duyệt mảng IMAGE_SECTION_HEADER để lấy địa chỉ ảo, kích thước và raw offset của .text
PIMAGE_DOS_HEADER pDosHdr = reinterpret_cast<PIMAGE_DOS_HEADER>(pModuleBase);
PIMAGE_NT_HEADERS pNtHdrs = reinterpret_cast<PIMAGE_NT_HEADERS>(
    reinterpret_cast<PBYTE>(pModuleBase) + pDosHdr->e_lfanew
);

PIMAGE_SECTION_HEADER pSection = IMAGE_FIRST_SECTION(pNtHdrs);
for (WORD i = 0; i < pNtHdrs->FileHeader.NumberOfSections; i++) {
    // So sánh 4 byte đầu không phân biệt hoa/thường với ".tex" (little-endian: 'xet.')
    if ((*(reinterpret_cast<PULONG>(pSection[i].Name)) | 0x20202020) == 'xet.') {
        PVOID pTextVirtualAddr  = reinterpret_cast<PBYTE>(pModuleBase) + pSection[i].VirtualAddress;
        DWORD dwTextVirtualSize = pSection[i].Misc.VirtualSize;
        DWORD dwTextRawOffset   = pSection[i].PointerToRawData; // Offset trên đĩa (vd: 0x400)
        break;
    }
}
```

---

## 4. Thuật toán phân giải 3 mảng của Export Address Table (EAT)

Một câu hỏi phổ biến khi học định dạng PE là vì sao `IMAGE_EXPORT_DIRECTORY` dùng tới **3 mảng tách biệt** thay vì một danh sách cặp `(Tên, Địa chỉ)` duy nhất.

Lý do là một DLL có thể xuất một số hàm **chỉ bằng ordinal** (không có chuỗi tên) trong khi xuất các hàm khác bằng cả tên lẫn ordinal. Do đó `NumberOfFunctions` có thể lớn hơn `NumberOfNames`, và chỉ số `i` trong `AddressOfNames` **không thể** dùng trực tiếp để truy cập `AddressOfFunctions`.

### Quy trình tra cứu chính xác

Cho trước tên hàm cần tìm (hoặc giá trị băm [[API Hashing and the djb2 Algorithm|API Hash]]):

1. **Duyệt `AddressOfNames` (mảng `PDWORD`, độ dài `NumberOfNames`):**
   Với mỗi chỉ số $i \in [0, \text{NumberOfNames} - 1]$:
   $$\text{pFunctionName} = \text{ModuleBase} + \text{AddressOfNames}[i]$$
   So sánh (hoặc băm rồi so sánh) chuỗi ASCII kết thúc bằng ký tự null tại `pFunctionName`.

2. **Lấy chỉ số Ordinal từ `AddressOfNameOrdinals` (mảng `PWORD`):**
   Khi khớp tại vị trí $i$, đọc chỉ số bảng ordinal 16-bit:
   $$j = \text{AddressOfNameOrdinals}[i]$$
   *(Lưu ý: Phần tử của `AddressOfNameOrdinals` là `WORD` 2-byte, trong khi hai mảng còn lại chứa `DWORD` RVA 4-byte.)*

3. **Lấy địa chỉ hàm qua `AddressOfFunctions` (mảng `PDWORD`):**
   Dùng $j$ làm chỉ số trong `AddressOfFunctions` để lấy RVA của hàm rồi cộng `ModuleBase`:
   $$\text{FunctionVA} = \text{ModuleBase} + \text{AddressOfFunctions}[j]$$

```mermaid
flowchart LR
    A["1. AddressOfNames[i]<br/>Khớp chuỗi 'NtAllocateVirtualMemory'"] --> B["2. AddressOfNameOrdinals[i]<br/>Trả về chỉ số Ordinal 16-bit j"]
    B --> C["3. AddressOfFunctions[j]<br/>Trả về RVA của hàm (vd: 0x0009D420)"]
    C --> D["4. ModuleBase + RVA<br/>Địa chỉ ảo (VA) thực tế của stub"]
```

### Ví dụ mã C++ phân giải hàm qua EAT (thay thế `GetProcAddress`)

```cpp
FARPROC ResolveExportByName(PVOID pModuleBase, LPCSTR szTargetName) {
    auto pBase   = reinterpret_cast<PBYTE>(pModuleBase);
    auto pDosHdr = reinterpret_cast<PIMAGE_DOS_HEADER>(pBase);
    auto pNtHdrs = reinterpret_cast<PIMAGE_NT_HEADERS>(pBase + pDosHdr->e_lfanew);

    DWORD dwExportRva = pNtHdrs->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    auto pExportDir   = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(pBase + dwExportRva);

    auto pdwNames     = reinterpret_cast<PDWORD>(pBase + pExportDir->AddressOfNames);
    auto pwOrdinals   = reinterpret_cast<PWORD>(pBase + pExportDir->AddressOfNameOrdinals);
    auto pdwFunctions = reinterpret_cast<PDWORD>(pBase + pExportDir->AddressOfFunctions);

    for (DWORD i = 0; i < pExportDir->NumberOfNames; i++) {
        LPCSTR szCurrentName = reinterpret_cast<LPCSTR>(pBase + pdwNames[i]);
        if (strcmp(szCurrentName, szTargetName) == 0) {
            WORD wOrdinal = pwOrdinals[i]; // Lấy chỉ số trung gian (WORD)
            return reinterpret_cast<FARPROC>(pBase + pdwFunctions[wOrdinal]);
        }
    }
    return nullptr;
}
```

> [!info] Export Forwarding (Chuyển tiếp hàm xuất) trong EAT
> Nếu RVA lấy từ `AddressOfFunctions` rơi *vào bên trong* dải byte `[ExportDir.VirtualAddress, ExportDir.VirtualAddress + ExportDir.Size)`, mục này **không** trỏ tới mã máy thực thi. Thay vào đó, nó là một **forwarded export** trỏ tới chuỗi ASCII dạng `"TargetDll.FunctionName"` hoặc `"TargetDll.#Ordinal"` (ví dụ `"NTDLL.RtlAllocateHeap"` hay `"gup.curl_easy_setopt"`). Khi Windows Loader gặp mục này, nó tự động nạp `TargetDll` và chuyển tiếp thẳng tới hàm đích. Cơ chế này là nền tảng PE cốt lõi của kỹ thuật [[DLL Sideloading and DLL Proxying|DLL Proxying]] (xem [[DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files]]).

---

## 5. Import Directory, IAT và Import by Ordinal

Đối xứng với EAT, mục `OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]` trỏ tới mảng cấu trúc `IMAGE_IMPORT_DESCRIPTOR` — mỗi phần tử đại diện cho một DLL phụ thuộc mà file thực thi cần khi khởi chạy.

1. **Import Lookup Table (ILT / OriginalFirstThunk):** Liệt kê mọi ký hiệu cần nhập từ từng DLL phụ thuộc.
2. **Import Address Table (IAT / FirstThunk):** Ban đầu giống ILT trên đĩa; khi nạp tiến trình, Windows Loader tìm từng DLL theo [[Windows DLL Search Order and SafeDllSearchMode|Windows DLL Search Order]] và ghi đè từng ô trong IAT bằng địa chỉ ảo thực tế của hàm đích.
3. **Import by Name vs. Import by Ordinal:** Bit cao nhất của mỗi mục `IMAGE_THUNK_DATA` (`IMAGE_ORDINAL_FLAG64` / `IMAGE_ORDINAL_FLAG32`) quy định file thực thi nhập hàm theo:
   - **Tên ASCII** (ví dụ `curl_easy_init` từ `libcurl.dll`), hoặc
   - **Chỉ số Ordinal thuần túy** (ví dụ `Ordinal 4` từ `msdtctm.dll`, không lưu chuỗi tên).

Công cụ `dumpbin /IMPORTS <binary>` hiển thị toàn bộ danh sách DLL nhập vào và chỉ rõ hàm nào bị nhập theo ordinal — bước phân tích bắt buộc trong [[DLL Sideloading and DLL Proxying]].

---

## 6. Vai trò trong các kỹ thuật nghiên cứu bảo mật

- **[[Hell's Gate]]:** Tự duyệt DOS/NT/EAT để thay thế `GetProcAddress`, lấy địa chỉ stub `Nt*` trực tiếp trong `ntdll.dll` mà không gọi API bị giám sát.
- **[[NTDLL Unhooking]]:** Đọc `IMAGE_SECTION_HEADER` (hoặc `BaseOfCode`/`SizeOfCode`) để tìm `.text`, xử lý chênh lệch alignment đĩa (`0x400`) và bộ nhớ (`0x1000`), đồng thời đọc `TimeDateStamp` + `SizeOfImage` để tra cứu [[Windows Symbol Server, Winbindex, and PE Build Metadata|Microsoft Symbol Server]].
- **[[DLL Sideloading and DLL Proxying]]:** Phân tích Import Directory (import theo tên hay ordinal) và xây dựng chuỗi forwarder trong EAT của Proxy DLL.

---

## Liên kết liên quan
- [[Hell's Gate]]
- [[NTDLL Unhooking]]
- [[DLL Sideloading and DLL Proxying]]
- [[Process Environment Block (PEB) and Thread Environment Block (TEB)]]
- [[API Hashing and the djb2 Algorithm]]
- [[Windows System Calls and Direct Syscalls]]
- [[DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files]]
- [[Windows Symbol Server, Winbindex, and PE Build Metadata]]
