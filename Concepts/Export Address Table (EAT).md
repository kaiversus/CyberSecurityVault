---
title: "Export Address Table (EAT)"
aliases:
  - EAT
  - IMAGE_EXPORT_DIRECTORY
  - Export Forwarding
  - AddressOfFunctions
  - AddressOfNames
  - AddressOfNameOrdinals
tags:
  - cyber-security
  - windows-internals
  - binary-analysis
  - pe-format
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Portable Executable (PE) Format]]"
  - "[[API Hashing]]"
  - "[[djb2 Hash Algorithm]]"
  - "[[DLL Export Mechanisms]]"
  - "[[Module-Definition (.def) Files]]"
  - "[[Hell's Gate]]"
  - "[[DLL Sideloading and DLL Proxying]]"
---

# Export Address Table (EAT)

> [!abstract] Định nghĩa
> **Export Address Table (EAT)** — được mô tả qua cấu trúc `IMAGE_EXPORT_DIRECTORY` tại `OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]` trong [[Portable Executable (PE) Format]] — là bảng tra cứu của một DLL ánh xạ tên hàm và số thứ tự (*ordinal*) được xuất ra sang địa chỉ ảo trong bộ nhớ, đồng thời hỗ trợ cơ chế chuyển tiếp hàm xuất (**Export Forwarding**).

---

## 1. Cấu trúc 3 mảng song song của `IMAGE_EXPORT_DIRECTORY`

Một DLL có thể xuất một số hàm **chỉ bằng ordinal** (không có tên ASCII), khiến `NumberOfFunctions` lớn hơn `NumberOfNames`. Do đó chỉ số `i` trong `AddressOfNames` **không thể** dùng trực tiếp để đánh chỉ mục cho `AddressOfFunctions`, mà phải đi qua mảng trung gian `AddressOfNameOrdinals`:

```mermaid
flowchart LR
    A["1. AddressOfNames[i] (DWORD RVA)<br/>Khớp chuỗi 'NtAllocateVirtualMemory'"] --> B["2. AddressOfNameOrdinals[i] (WORD)<br/>Trả về chỉ số Ordinal 16-bit j"]
    B --> C["3. AddressOfFunctions[j] (DWORD RVA)<br/>Trả về RVA của hàm (vd: 0x0009D420)"]
    C --> D["4. ModuleBase + RVA<br/>Địa chỉ ảo (VA) thực tế của stub"]
```

### Quy trình tra cứu chuẩn
1. Duyệt `AddressOfNames` (`PDWORD`, độ dài `NumberOfNames`): tính $\text{pFunctionName} = \text{ModuleBase} + \text{AddressOfNames}[i]$, so sánh tên (hoặc băm theo [[API Hashing]] / [[djb2 Hash Algorithm]]).
2. Khi khớp tại $i$, đọc chỉ số 16-bit $j = \text{AddressOfNameOrdinals}[i]$ (kiểu `WORD` 2-byte).
3. Lấy địa chỉ thực: $\text{FunctionVA} = \text{ModuleBase} + \text{AddressOfFunctions}[j]$.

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
            WORD wOrdinal = pwOrdinals[i]; // Chỉ số trung gian 16-bit (WORD)
            return reinterpret_cast<FARPROC>(pBase + pdwFunctions[wOrdinal]);
        }
    }
    return nullptr;
}
```

---

## 2. Export Forwarding (Chuyển tiếp hàm xuất) trong EAT

Nếu RVA lấy từ `AddressOfFunctions[j]` rơi **vào bên trong** dải byte `[ExportDir.VirtualAddress, ExportDir.VirtualAddress + ExportDir.Size)`, mục này **không** trỏ tới mã máy thực thi mà là một **forwarded export** trỏ tới chuỗi ASCII dạng `"TargetDll.FunctionName"` hoặc `"TargetDll.#Ordinal"` (vd: `"NTDLL.RtlAllocateHeap"` hay `"gup.curl_easy_setopt"`).

Khi Windows Loader gặp mục này, nó tự động nạp `TargetDll` và nối thẳng IAT tới hàm đích — nền tảng cốt lõi của **Linker Export Forwarding** trong [[DLL Export Mechanisms]] và [[DLL Sideloading and DLL Proxying]].

---

## Liên kết liên quan
- [[Portable Executable (PE) Format]]
- [[API Hashing]]
- [[djb2 Hash Algorithm]]
- [[DLL Export Mechanisms]]
- [[Module-Definition (.def) Files]]
- [[Hell's Gate]]
- [[DLL Sideloading and DLL Proxying]]
