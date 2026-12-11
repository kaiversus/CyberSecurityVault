---
title: "Per-Boot Shared ASLR"
aliases:
  - Shared ASLR
  - Per-Boot ASLR
  - System DLL ASLR
tags:
  - cyber-security
  - windows-internals
  - memory-layout
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Windows Process Creation Lifecycle]]"
  - "[[NTDLL Unhooking]]"
  - "[[Process Environment Block (PEB)]]"
  - "[[Virtual Memory Protections]]"
  - "[[Portable Executable (PE) Format]]"
---

# Per-Boot Shared ASLR

> [!abstract] Định nghĩa
> **Per-Boot Shared System DLL ASLR** là cơ chế tối ưu bộ nhớ của Windows: thay vì ngẫu nhiên hóa địa chỉ nền của các DLL hệ thống (`ntdll.dll`, `kernel32.dll`, `kernelbase.dll`...) độc lập cho từng tiến trình, Windows chỉ ngẫu nhiên hóa chúng **một lần duy nhất mỗi phiên khởi động máy (*per-boot*)**. Nhờ đó mọi tiến trình cùng kiến trúc đều ánh xạ `ntdll.dll` vào **cùng một địa chỉ ảo** và chia sẻ chung cùng các khung RAM vật lý (qua [[Virtual Memory Protections|Copy-on-Write]]) mà không cần tính lại *base relocation* riêng lẻ.

---

## 1. Tính bất biến địa chỉ giữa các tiến trình trong cùng phiên khởi động

```mermaid
flowchart LR
    subgraph Parent ["Tiến trình cha (ntdll.dll hiện tại)"]
        P1["Base: 0x00007FFA24100000<br/>SizeOfImage: 0x1F8000<br/>Trạng thái: Đã khởi tạo đầy đủ (có thể có hook)"]
    end

    subgraph Child ["Tiến trình con tạm dừng (ntdll.dll nguyên bản)"]
        C1["Base: 0x00007FFA24100000 (GIỐNG HỆT)<br/>SizeOfImage: 0x1F8000 (GIỐNG HỆT)<br/>Trạng thái: Ảnh sạch vừa map từ kernel"]
    end

    C1 -- "ReadProcessMemory(hChild, pLocalBase, ...)" --> P1
```

Hệ quả kỹ thuật trực tiếp trong [[NTDLL Unhooking]] (nguồn tiến trình tạm dừng/gỡ lỗi):
- Tiến trình cha chỉ cần lấy `pLocalNtdllBase` từ chính [[Process Environment Block (PEB)|PEB]] cục bộ và `SizeOfImage` từ [[Portable Executable (PE) Format|PE Header]] của mình.
- Sau khi tạo tiến trình con bằng `CREATE_SUSPENDED` hoặc `DEBUG_PROCESS` (xem [[Windows Process Creation Lifecycle]]), tiến trình cha truyền thẳng `pLocalNtdllBase` và `SizeOfImage` vào `ReadProcessMemory` để đọc trọn vẹn ảnh `ntdll.dll` sạch mà **không cần duyệt PEB từ xa** của tiến trình con.

---

## Liên kết liên quan
- [[Windows Process Creation Lifecycle]]
- [[NTDLL Unhooking]]
- [[Process Environment Block (PEB)]]
- [[Virtual Memory Protections]]
- [[Portable Executable (PE) Format]]
