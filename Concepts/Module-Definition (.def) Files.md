---
title: "Module-Definition (.def) Files"
aliases:
  - Module-Definition File
  - DEF File
  - .def File
  - dumpbin
tags:
  - cyber-security
  - windows-internals
  - compilers
  - dll-loading
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[DLL Export Mechanisms]]"
  - "[[DLL Sideloading and DLL Proxying]]"
  - "[[Export Address Table (EAT)]]"
  - "[[Name Mangling - Symbol Decoration]]"
---

# Tệp Module-Definition (`.def`)

> [!abstract] Định nghĩa
> **Module-Definition (`.def`) file** là tệp cấu hình văn bản truyền cho trình liên kết MSVC (*Linker -> Input -> Module Definition File*) nhằm kiểm soát chi tiết các thuộc tính của file DLL/EXE được biên dịch — đặc biệt là **gán số thứ tự ordinal tường minh (`@N`)**, xuất hàm không tên (`NONAME`), loại bỏ ảnh hưởng của [[Name Mangling - Symbol Decoration|C++ Name Mangling]], và cấu hình export forwarding trong [[Export Address Table (EAT)]].

---

## 1. Vì sao cần tệp `.def` khi làm việc với Ordinal?

Khi chỉ dùng `extern "C" __declspec(dllexport)` (xem [[DLL Export Mechanisms]]), trình liên kết MSVC mặc định đánh số ordinal tuần tự từ `1`. Tuy nhiên nhiều tệp thực thi Windows nhập hàm **hoàn toàn bằng số ordinal không liên tiếp**.

- **Case Study thực tế (`msdtc.exe` → `msdtctm.dll`):** Chạy `dumpbin /IMPORTS msdtc.exe` cho thấy `msdtc.exe` nhập hàm `DtcMainExt` từ `msdtctm.dll` duy nhất theo **Ordinal 4** (không có tên chuỗi trong bảng import). Nếu DLL thay thế chỉ xuất hàm ở Ordinal 1, Windows Loader sẽ hủy tiến trình ngay lập tức do không tìm thấy Ordinal 4.

---

## 2. Cú pháp chuẩn của tệp `.def`

```def
; msdtctm.def — Ép trình liên kết MSVC gán đúng Ordinal 4 cho hàm DtcMainExt
LIBRARY msdtctm
EXPORTS
    DtcMainExt @4
```

Các chỉ thị quan trọng:
- **`LIBRARY <tên>`:** Khai báo tên module nội bộ lưu trong `IMAGE_EXPORT_DIRECTORY.Name`.
- **`EXPORTS`:** Liệt kê danh sách hàm xuất ra theo định dạng `entryname[=internal_name] [@ordinal [NONAME]]`.
  - **`@4`**: Gán chính xác chỉ số Ordinal 4 trong EAT.
  - **`NONAME`**: Chỉ xuất theo số ordinal, không ghi chuỗi tên ASCII vào bảng `AddressOfNames`.
  - **`Foo=OrigDll.Foo @10`**: Hỗ trợ khai báo Linker Export Forwarding tương tự `#pragma comment(linker, ...)`.

---

## 3. Khi nào chọn `.def` thay vì `__declspec(dllexport)` / `#pragma`?

| Nhu cầu biên dịch DLL | `__declspec(dllexport)` | `#pragma comment(linker)` | Tệp `.def` |
| :--- | :---: | :---: | :---: |
| Xuất hàm đơn giản theo tên | Tốt nhất | Được | Được |
| Ép số **Ordinal tùy ý** (vd: `@4`) | **Không hỗ trợ** | Được | **Chuẩn mực & sạch nhất** |
| Xuất chỉ số `NONAME` (ẩn tên khỏi EAT) | Không | Được | **Tốt nhất** |
| Chuyển tiếp hàng chục hàm ([[DLL Sideloading and DLL Proxying\|DLL Proxying]]) | Không | **Gọn trực tiếp trong C++** | Rất tốt (tách riêng file) |

---

## Liên kết liên quan
- [[DLL Export Mechanisms]]
- [[DLL Sideloading and DLL Proxying]]
- [[Export Address Table (EAT)]]
- [[Name Mangling - Symbol Decoration]]
