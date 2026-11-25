# StartVTXHookDriverFromNone 代码审计报告

> 审计范围：`VTX.cpp` / `Hook.cpp` / `Hook.h` / `PageTable.cpp` / `PageTable.h` / `VTX.h` / `VMCS.h` / `Basic.h` / `Basic.cpp` / `common.cpp` / `main.cpp` / `FunctionTest.cpp` / `CasLockers.h` / 三个 `.asm`
> 重点关注：E5（多核 / 多 socket / >50 逻辑处理器 / 服务器 MTRR 行为）下的死机
> 说明：行号对应当前 `master`（`01d5a9b`）。所有结论均为静态阅读得出，未在 E5 实机验证。

---

## 0. 速查表

| # | 级别 | 位置 | 现象 | 触发条件 |
|---|---|---|---|---|
| 1 | P0 | `Basic.h:439-448` + `Hook.cpp:692` | 堆破坏 / 野 free | 逻辑处理器 > 50 |
| 2 | P0 | `Hook.cpp:440-444, 464-478` | 取消 hook 后无限 EPT violation | 调一次 `RemoveHook` |
| 3 | P0 | `Hook.cpp:611-644` + `VTX.cpp:1636` | 同一 WRMSR 无限 VM-Exit | guest 写 0x200~0x3FF 任一 MSR |
| 4 | P0 | `VTX.cpp:1765-1769` + `Hook.cpp:274` | 无限 EPT violation | 两张 EPT 结构不一致 |
| 5 | P0 | `PageTable.cpp:938-965` | 析构未构造对象 / 野指针 Free | EPT 建表内存不足 |
| 6 | P0 | `PageTable.cpp:81-98` | DISPATCH 级执行分页代码 → 0xA | 首次 `IsPagePresent` 发生在 DISPATCH |
| 7 | P1 | `Hook.cpp:459-460` | 野指针写 → 0xA | `FindPageTableByPhyAddr` 失败 |
| 8 | P1 | `Hook.cpp:532-540` | use-after-free（读） | 删除最后一个 hook |
| 9 | P1 | `VTX_asm.asm:225` | 栈未 16 字节对齐 → 随机 #GP | 调用链/编译选项变化 |
| 10 | P1 | `VTX.cpp:1228-1240` | 注入事件错误码丢失/陈长度 | guest 收到 #PF/#GP |
| 11 | P1 | `Hook.cpp:305-478` | 半成品页表 → 野指针 | 安装/删除 hook 时被抢占 |
| 12 | P1 | `VTXDriverSDK.h:100-104` | 调用即 0xE2 | 按 SDK 头文件调用 |
| 13 | P1 | `VTX.cpp:1763-1773` | exit reason 越界取函数指针 | 新 CPU 的 exit reason > 64 |
| 14 | P1 | `VTX_asm.asm:240-257` | VM-entry 失败被当成正常退出 | 任意 VM-entry 失败 |
| 15 | P2 | `VTX_asm.asm:283-289` | 反检测失效 + CPU Model 被改 | 任何反作弊 |
| 16 | P2 | `VTX.cpp:1467-1470` | `CR4.VMXE` 泄露给 guest | 任何反作弊 |
| 17 | P2 | `Hook.cpp:618` | PAT 写被当成 MTRR 吞掉 | guest 写 IA32_PAT |
| 18 | P2 | `PageTable.cpp:911` | 每 EPT 预铺 1TB ≈ 4MB | 核数越多越致命 |
| 19 | P2 | `PageTable.cpp:617-665` | DISPATCH 下遍历 52 万项 | MTRR 写 / Add/RemoveHook |
| 20 | P2 | `PageTable.cpp:43, 199` | MTRR 匹配逻辑错，永远查不到 | 始终 |
| 21 | P2 | `PageTable.cpp:52-77` | MTRR 快照永不刷新 | 始终 |
| 22 | P2 | `PageTable.cpp:843-847` | 改权限把页打成 UC | 每个被 hook 的页 |
| 23 | P2 | `Hook.cpp:354, 469` | swap page 是可写快照 | 目标页被写 |
| 24 | P2 | `Hook.cpp:345` | 每个 CPU 一份 swap 页 | 核数 × hook 数 |
| 25 | P2 | `Hook.cpp:756-795` | trampoline 不重定位 RIP 相对指令 | 首指令含 RIP 相对/rel 跳转 |
| 26 | P2 | `Hook.cpp:759-772` | XED 反复初始化 / state 未初始化 | 每次建 trampoline |
| 27 | P2 | `CasLockers.h:43-51` | 读锁 check-then-act 竞态 | 并发 MSR hook |
| 28 | P2 | `Hook.h:313, 346` | VM-Exit 里自旋抢锁 | 并发 MSR hook |
| 29 | P2 | `Basic.h:439-448` | 缩容时越界析构 + 析构新数组 | 拷贝赋值 |
| 30 | P2 | `Basic.h:377-410` | `Remove` 不析构 / `Insert` 断言 | — |
| 31 | P2 | `Basic.h:329-335` | `EmplaceBack` 语义错 | — |
| 32 | P2 | `Hook.h:576-620` | 重复定义 `optParam`（编译不过） | 实例化 `DisableMsrHook` |
| 33 | P2 | `Basic.h:169` | `IA32_MSR_VTX_VMFUNC = 0x49`（应为 0x491） | guest 写 PRED_CMD |
| 34 | P2 | `VTX.cpp:606-609` | 拦截位少一位（0x490） | — |
| 35 | P2 | `VTX.cpp:263-296` | 主控字 bit8-12 标签错位 | 被 `adjustVTXValue` 兜住 |
| 36 | P2 | `VTX.cpp:1775-1780` | 每次退出都按 TF 注入 #DB | guest 单步 |
| 37 | P2 | `VTX.cpp:1243-1312` | `IDT_VECTORING` 丢失 | 事件投递期间再次退出 |
| 38 | P2 | `Hook_asm.asm:18, 61-62` | 硬编码 PCR 偏移 / rsp 字段不一致 | LSTAR hook |
| 39 | P2 | `VTX.cpp:701-708` | 直接改 `IA32_FEATURE_CONTROL`（不可逆） | BIOS 未锁 |
| 40 | P2 | 8 处 | 全部收敛成 `0xE2`，无法区分 | — |
| 41 | P3 | 环境 | HVCI/VBS 下不可用 | 内存完整性开启 |
| 42 | P3 | 环境 | SMI → VMX-abort → 重启 | 服务器周期性 SMI |
| 43 | P3 | `VTX.h:485` | `EPTP.PhysAddr` 40 位 | 内存 > 1TB |
| 44 | P3 | `main.cpp:87` | 未清 `DO_DEVICE_INITIALIZING` | — |
| 45 | P3 | 多处 | 死代码 / 未编入工程 | — |

---

## 1. P0：必然崩溃 / 必然冻死

### 1.1 `hookData` 第 51 个元素摧毁堆（**E5 专属**）

`KernelVector::SetCapacity`（`Basic.h:428-455`）扩容时把元素移动赋值进**未构造的池内存**：

```cpp
ElementType* pNewData = (ElementType*)pMemAlloc(newCapacity * sizeof(ElementType)); // 未构造
for (SIZE_TYPE idx = 0; idx < copyLength; ++idx)
    pNewData[idx] = static_cast<ElementType&&>(pData[idx]);   // 对裸内存调用 operator=
```

POD 元素无害；但 `hookData` 是 `KernelVector<EptHookData>`，`EptHookData` 含三个 `KernelVector`，其移动赋值（`Basic.h:277-292`）第一句是：

```cpp
this->~KernelVector();     // 对未初始化内存调析构 → 读垃圾 pData/length → 野 free
```

`EptHookManager::Init`（`Hook.cpp:692`）逐个 `EmplaceBack`，首次容量 50（`Basic.h:331`），**第 51 个**触发扩容 → 崩。

| 机器 | 逻辑处理器 | 结果 |
|---|---|---|
| 桌面 8~32 线程 | ≤ 50 | 不触发 |
| 单路 E5-2699v4 | 44 | 不触发 |
| 双路 E5-2680v4 | 56 | **崩** |
| 双路 E5-2699v4 | 88 | **崩** |

**修复**：

```cpp
for (SIZE_TYPE idx = 0; idx < copyLength; ++idx)
    CallConstructor(pNewData + idx, static_cast<ElementType&&>(pData[idx]));

for (SIZE_TYPE idx = 0; idx < capacity; ++idx)   // 析构旧数组，不是新数组
    CallDestroyer(pData + idx);
```

### 1.2 取消 hook 后原页面永久不可执行 → 无限 EPT violation

1. 安装时把**外部 EPT** 该页设为 `X=0`（`Hook.cpp:464-478`）；
2. `RemoveHookInSignleCore`（`Hook.cpp:489-608`）**从不恢复 X=1**；
3. 想靠 `UsingSmallPage(false)` 恢复大页也失败，因为原页面的 `SmallPageRecord.refCnt` 初值是 0（`Hook.cpp:440-444`，对比 swap 页的 `Hook.cpp:411` 是 1），`--refCnt` 变成 `0xFFFF...FF`，`if (!(--record.refCnt))` 永不成立。

结果：unhook 后 guest 执行该页 → EPT violation → `HandleEptViolation` 的 `0x0C` 分支查不到 swap 记录 → 只切 EPT、返回 true → 再执行再 fault → **死循环**。

**修复**：

```cpp
newItem.refCnt = 1;                       // Hook.cpp:441

// RemoveHookInSignleCore 末尾
EptEntry restore = {};
restore.fields.readAccess = true;
restore.fields.writeAccess = true;
restore.fields.executeAccess = true;
corePageTableManager1.ChangePageTableEntryPermession(pOriginPhyAddr, restore, 1);
```

另建议：`HandleEptViolation` 在 `swapPageIdx == INVALID_INDEX` 且是 execute 故障时，直接把该项补成可执行，避免"X=0 但没有 swap 记录"的任何状态变成死循环。

### 1.3 MTRR / PAT 写被吞掉且不推进 RIP → 同一 WRMSR 无限退出

```cpp
// VTX.cpp:1636
if (pMsrInterceptPlugin != NULL && pMsrInterceptPlugin->HandleMsrInterceptWrite(...))
    return;                                 // 没推进 RIP
JumpToNextInstruction(pGuestRegisters->rip);
```

```cpp
// Hook.cpp:640  EptHookManager::HandleMsrInterceptWrite
return true;                                // 既没写 MSR，也没推进 RIP
```

且判断范围过宽（`Hook.cpp:618`）：`PHYSBASE0 + 511` 覆盖 0x200~0x3FF，包含 **IA32_PAT (0x277)**。

**修复**：

```cpp
// VTX.cpp：把推进提到最前，兜住所有插件
JumpToNextInstruction(pGuestRegisters->rip);

// Hook.cpp：MTRR 只是做 EPT 内存类型的簿记，必须返回 false 让上层真正写 MSR
return false;

// Hook.cpp:618：正确的范围
const UINT32 varCnt = (UINT32)(__readmsr(IA32_MSR_MTRR_CAPABILITIES) & 0xFF);
(msrNum >= IA32_MSR_MTRR_PHYSBASE0 && msrNum < IA32_MSR_MTRR_PHYSBASE0 + varCnt * 2)
```

同时 `PageTable.cpp:398` 那份返回 `false` 的实现是**死代码**（`EptHookManager` 没有转发给它）。

### 1.4 EPT violation 处理失败被静默吞掉

```cpp
// VTX.cpp:1765-1769
if (exitReason == EXIT_REASON_EPT_VIOLATION) {
    if (pEptVInterceptPlugin != NULL)
        pEptVInterceptPlugin->HandleEptViolation(...);   // 返回值被丢弃
}
```

处理不了就静默回 guest，guest 再 fault → 死循环。而 `Hook.cpp:274` 的 `&&` 语义是"任一边失败就算失败"：

```cpp
result = pageTableManager1.HandleEptViolation(...) &&
         pageTableManager2.HandleEptViolation(...);
```

**修复**：保留返回值，`false` 时 `KeBugCheckEx`（不要静默回 guest）；两个管理器改为独立调用、按活动 EPTP 判断。

### 1.5 `PageTableManager::Init` 半失败会析构未构造对象

`PageTable.cpp:938-965`：`AllocNonPagedMem` 不清零，`pageTableCnt = cpuCnt` 先记满，循环中途 `break` 后 `Deinit()` 却对**全部** `pageTableCnt` 个对象调析构 → 垃圾 `pEptPageTableVa` / `levelNRecords` → 野 free。

**修复**：用"已构造数量"计数（不能用清零判断，因为 `INVALID_ADDR = (PTR_TYPE)-1 ≠ 0`）。

### 1.6 非分页代码调用 PAGED 函数

`PageTable.cpp:81-98` 的 `IsPagePresent`（`.text`）调用 `VTXManager::CheckFeatures()`（`#pragma code_seg("PAGE")` + `PAGED_CODE()`，`VTX.cpp:739`）。调用链在 VM-Exit 里（可能在 DISPATCH）：

- Debug：`PAGED_CODE()` 断言；
- Release：PAGE 段被回收后 → DISPATCH 级 #PF → `0xA`。

**修复**：初始化时把 `ExecOnlyEPT` 缓存在一个普通全局变量里，`IsPagePresent` 只读全局。

---

## 2. P1：蓝屏 / 野指针

### 2.1 `pSwapPageEptEntry` 缺 `INVALID_ADDR` 校验

```cpp
// Hook.cpp:459-460
EptPageTable* pEptTable = (EptPageTable*)corePageTableManager2.FindPageTableByPhyAddr(pOriginPhyAddr, 1);
hookData[idx].swapPageRecord[swapPageIdx].pSwapPageEptEntry = &pEptTable->entries[(pOriginPhyAddr >> 12) & 0x1ff];
```

失败时 `pEptTable == (EptPageTable*)INVALID_ADDR`，取地址得到 `0xFFFF...F8` 这类非规范地址，之后 `HandleEptViolation` 里 `pSwapPageEptEntry->fields.executeAccess = true` → 野写。必须判空。

### 2.2 `RemoveHookInSignleCore` 用已释放的内存

`Hook.cpp:532` 先 `FreeExecutableNonPagedMem(swapPageVirtAddr)`，`Hook.cpp:540` 又拿它做 `MmGetPhysicalAddress`。物理地址应在 free 之前取好；否则 swap 页的 `SmallPageRecord` 永远减不到 0（泄漏 + 该 2MB 区域永久停留 4KB 模式）。

### 2.3 `VmEntry` 调用 C++ 时栈未 16 字节对齐

```asm
; VTX_asm.asm:225
ALLOC_STACK_AND_CALL VmExitHandler, 28h
```

`HOST_RSP` 是手动设成 16 字节对齐的，VM-Exit **不会**压 0x28 字节的硬件 frame（`.pushframe` 已被注释掉）。`sub rsp,28h` + `call` 后，被调用者入口 `rsp ≡ 0 (mod 16)`，违反 x64 ABI（应为 8）。一旦任一调用链用 `movaps` 就会 #GP。

**修复**：改为 `20h`。

### 2.4 注入事件不置 "deliver error code"、长度/错误码不清零

```cpp
// VTX.cpp:1234
InjectEvent.Fields.DeliverErrorCode = 0;                       // 恒 0
// VTX.cpp:1238-1239
if (WriteLength > 0) __vmx_vmwrite(VM_ENTRY_INSTRUCTION_LEN, WriteLength);  // 0 时留旧值
```

`#PF`/`#GP` 需要 bit11=1 才会把 `VM_ENTRY_EXCEPTION_ERROR_CODE` 压栈；现在压进去的是无效值，guest 的缺页处理会拿到错的错误码。`VmxInjectEvent` 应带 `deliverErrorCode` 参数，并且每次都写 LEN（含 0）、注入后清 `VM_ENTRY_INTR_INFO_FIELD`。

### 2.5 安装/删除 hook 与同核 EPT violation 竞争

`AddHookInSignleCore` 在 PASSIVE 下改"本 CPU 正在用的 EPT"，不关中断。若期间被抢占，其它线程在该核 fault 会看到半成品页表：

- `UsingSmallPage(true)` 先把 2MB 项置 0（`PageTable.cpp:708`）→ 别的线程 fault → `FixPageFault` 把这个 2MB **重新建成大页** → 回到 `AddHookInSignleCore` 时 `MapSmallPageByPhyAddr` 撞上 `largePage` 静默 `return STATUS_SUCCESS`（`PageTable.cpp:239-243`）→ `SwapSmallPagePpn` 失败 → `pSwapPageEptEntry` 变野指针（接 2.1）。

**建议**：安装期间关中断 + "正在修改"标志，或先切到外部 EPT 再改。

### 2.6 SDK 公开的接口一个都没实现

`VTXDriverSDK.h:100-104` 宣传 `0x400000fc` 的 4 个子功能，驱动侧 `HandleVmCall`（`Hook.h:372`）只实现了 `0x400000fe`。`VTXManager::VmExitHandler_Vmcall`（`VTX.cpp:1559-1560`）对未知 vmcall 直接 `KeBugCheck`。

→ 任何按 SDK 头文件调 `AddEptHook/DelEptHook/AddFunctionCaller/DelFunctionCaller` 的代码 = **立刻 0xE2**。

### 2.7 exit reason 越界读函数指针表

`VTX.h:284` `exitHandlerArray[65]`，索引未掩码。新 CPU 有 67(ENCLS)/74(BUS_LOCK)/78+(UINTR) 等。建议 `exitReason &= 0xFFFF` + 边界检查。

### 2.8 VM-entry 失败被当成正常退出

`VTX_asm.asm:240-257`：`vmresume` 失败后直接落到 `exit_virtualization`，把 VM-entry 失败当成正常 VM-Exit 返回 guest。结果：CPU 停在 root mode、EPT 失效、hook 静默失灵、VMCS 仍 loaded。应读 `VM_INSTRUCTION_ERROR` 并 `KeBugCheckEx`。

---

## 3. P2：功能错 / 性能 / 反检测

### 3.1 隐藏 VMX 清错寄存器

`VTX_asm.asm:283-289` 清的是 `CPUID.1:EAX[5]`（Model 字段的一部分），而 VMX 位是 **`ECX[5]`**（`CheckVTX` 里读的 `cpuid[2]` 才对）。

- **VMX 完全没隐藏** → VMP/反作弊一眼看穿；
- 反而改坏 CPU Model：E5 v3 (0x306F2) / v4 (0x406F1) 的 bit5=1 → guest 被告知是 Broadwell 0x3D；Skylake-SP (0x50654) bit5=0 不受影响 —— 正好"只有某些 CPU 出问题"。

顺带 `cmp eax,eax / jne return` 是死代码。

### 3.2 `MOV from CR4` 返回带 VMXE 的值

`VTX.cpp:1467-1470` 读 `GUEST_CR4`（含 bit13=1），应读 `CR4_READ_SHADOW`（`CR0` 同理读 `CR0_READ_SHADOW`）。

### 3.3 MTRR 拦截范围覆盖 PAT

见 1.3。

### 3.4 每个 EPT 预铺 1TB

`PageTable.cpp:911`：`CallEptLargePageProcessor(..., 0x0, 0xFFFFFFFFFF, ...)` → 每张 EPT 1024 个 L2 表 = 4MB；两个 `PageTableManager` × 每 CPU 一份：

```
非分页池 ≈ 4.03MB × 2 × cpuCnt
16 线程 ≈ 128MB；56 线程 ≈ 450MB；88 线程 ≈ 700MB
```

**修复**：只铺到真实物理内存上界（`MmGetPhysicalMemoryRanges`），其余靠已有的 `HandleEptViolation → FixPageFault` 按需建表。

### 3.5 DISPATCH 下的长任务

`UpdateMemoryTypeSub`（`PageTable.cpp:617-659`）一次遍历约 52 万项；`_invept(INV_ALL_CONTEXTS)` 刷整机 EPT TLB。这些都在 VM-Exit 里跑 → DPC_WATCHDOG 风险（`VTX.cpp:912` 注释里提到的问题只修了一半）。建议增量更新 + `INV_SINGLE_CONTEXT`。

### 3.6 MTRR 缓存逻辑错误

```cpp
// PageTable.cpp:43
record.addressWithMask = base.pageFrameNumber & mask.pageFrameNumber;
// PageTable.cpp:199
if (!(bucket[idx].addressWithMask & address)) return bucket[idx].type;   // 不是 MTRR 匹配条件
```

正确条件是 `(addr & mask.PFN) == (base.PFN & mask.PFN)`。而且插入用 `addressWithMask` 做哈希、查询用完整地址 → 桶都不一致，**永远查不到**。另外 `MtrrData.variable[64]`（`PageTable.h:128`）无上界检查。

### 3.7 MTRR 快照永不刷新

`PageTable.cpp:52-77` 的 `isInited` 从不清零 → `UpdateMemoryType` 永远用驱动载入那一刻的 MTRR。另外 `isInited` 非原子，多核并发会重复构造 `KernelVector`（`IsPagePresent` 的 `static unsigned char data` 同理）。

### 3.8 改权限把页打成 UC

`PageTable.cpp:843-847` 只保留 PFN 和 largePage，`memoryType` 被清 0（UC）。hook 热点页（如 `ExAllocatePoolWithTag`）变非缓存 → 性能断崖。应同时保留 `memoryType` / `ignorePat`。

### 3.9 swap page 是可写快照

`Hook.cpp:354` 拷贝原页、`Hook.cpp:469` 换帧，内部 EPT 只清 X 不清 W → hook 期间对目标页的写落到 swap 页：写入丢失、`0xCC` 可能被改掉、自修改代码直接错乱。建议内部 EPT 设 W=0 + 写故障里双写。

### 3.10 每 CPU 一份 swap 页

`hookData` 按 CPU 分，同一页拷 `cpuCnt` 份（`Hook.cpp:345`）。88 核 × N 个 hook 就是 N×88×4KB。可全局共享一份。

### 3.11 trampoline 不重定位 RIP 相对指令

`Hook.cpp:756-795` 把首条指令原样搬走再接 `jmp [rip+0]`。若首条是 `mov rax,[rip+X]` / `lea` / `jcc rel` / `call rel32` → 位移全错。应用 XED 检查 `branch_displacement_width` / RIP 相对，否则拒绝。

### 3.12 XED 初始化

`Hook.cpp:759-764` `isXedInited` 从不置 true → 每次 `xed_tables_init()`；`xed_state_t dstate = {}` 少了 `xed_state_init2`，`stack_addr_width = 0`。

### 3.13 读写锁竞态 / VM-Exit 里自旋

`CasLockers.h:43-51` 读锁是 check-then-increment，读者可能被写者插队；`Hook.h:313/346` 在 VM-Exit（可能 DISPATCH）里 `ReadLock()` 自旋。MSR 拦截路径应改用 per-CPU 无锁数据。

### 3.14 `KernelVector` 其它问题

| 位置 | 问题 |
|---|---|
| `Basic.h:439-448` | 缩容时析构的是**新**数组，且上界用 `capacity` → 越界析构 |
| `Basic.h:377-410` | `Remove` 不析构被删元素（泄漏）；`Insert` 在 `idx == Length()` 直接 `KeBugCheck` |
| `Basic.h:329-335` | `EmplaceBack` = 默认构造 + 移动赋值，不是 emplace |

### 3.15 `DisableMsrHook` 编译不过（模板实例化才暴露）

`Hook.h:581` 与 `597` 重复定义 `MsrOperationParameter optParam = {};`；同时用的是 `SetRegsThenVTXCall`（无 `__try`），与 `EnableMsrHook` 不一致。现在因为 `DisableLStrHook` 没被调用才没暴露。

### 3.16 MSR 编号写错

`Basic.h:169` `IA32_MSR_VTX_VMFUNC = 0x49`，应为 **0x491**。0x49 是 `IA32_PRED_CMD` → `VTX.cpp:1701` 的 case 把 guest 对该 MSR 的写**静默丢弃**。

### 3.17 拦截位少一位

`VTX.cpp:606-609` `NUMBER_DEFAULT_MSR_WRITE_INTERCEPT = 0x490 - 0x480 = 16`，只覆盖 0x480~0x48F，漏了 0x490（`IA32_MSR_VTX_TRUE_ENTRY_CTLS`），对应 case 是死分支。

### 3.18 主控字 bit8-12 标签错位

`VTX.cpp:263-296` 的 `VTX_CPU_BASED_CONTROLS` 从 bit8 起整体偏移一个（`Reserved3` 占了 INVLPG 位）：`INVLPGExiting` 实际是 MWAIT、`MWAITExiting` 实际是 RDPMC、`RDPMCExiting` 实际是 RDTSC、`RDTSCExiting` 落在保留位（被 `adjustVTXValue` 清掉，所以 `RDTSCExiting = TRUE` 实际上没生效）。功能恰好被兜住，但语义全错。

### 3.19 TF 注入逻辑

`VTX.cpp:1775-1780`：每次 VM-Exit 只要 guest `RFLAGS.TF=1` 就注入 `#DB`。TF 由硬件在 guest 内自然处理，这里会凭空产生 `#DB`。

### 3.20 `IDT_VECTORING` 丢失

`VmExitHandler_ExceptionNmi`（`VTX.cpp:1243`）只重投递 `VM_EXIT_INTR_INFO`，不管 `IDT_VECTORING_INFO_FIELD`；退出发生在事件投递期间时被挂起的事件会丢。

### 3.21 LSTAR hook 的 PCR 偏移

`Hook_asm.asm:18-19` 硬编码 `gs:[0x10]` / `gs:[0x1A8]`（无版本校验，且把 `gs:[0x10]` 当临时槽）；`Hook_asm.asm:62` 把用户 rsp 存到 `GenericRegisters.rsp`(0x188)，而 `Hook.h:41` 注释与 `FunctionTest.cpp:17` 按 `extraInfo1`(0x190) 读 → 打印恒 0。`stac/clac` 被注释，SMAP 下回调访问用户内存会 #PF。

### 3.22 直接改 `IA32_FEATURE_CONTROL`

`VTX.cpp:701-708`：`Lock=1` 不可逆，且只写当前 CPU。建议只读，未启用时直接报错退出。

---

## 4. P3：环境 / 诊断 / 整洁性

| 项 | 说明 |
|---|---|
| 错误全是 `0xE2` | 8 处 `KeBugCheck(MANUALLY_INITIATED_CRASH)`，无法从蓝屏码区分原因。建议 `KeBugCheckEx(0xE2, 0x100 + exitReason, rip, ...)` |
| HVCI / VBS / 核心隔离 | `NonPagedPoolExecute` 分配会被拒 → `AddHook` 静默失败；且 VMXON 通常不可用 |
| SMI / VMX-abort | 服务器周期性 SMI + SMM 里的 VMX 操作 → CPU shutdown（表现为**重启**而非卡死） |
| `EPTP.PhysAddr` 40 位 | 内存 > 1TB 的机器上 EPT PML4 可能落在 1TB 以上 → 截断 → misconfig |
| `main.cpp:87` | 未清 `DO_DEVICE_INITIALIZING`；无 `IRP_MJ_DEVICE_CONTROL`；用 `sprintf`/`strcmp` |
| `RunOnEachCore`（`Basic.h:64`） | 无 IRQL 断言、无"确实跑在目标 CPU 上"的校验；`KeSetSystemGroupAffinityThread` 失败时会在错的 CPU 上 `vmxon` |
| `Hook.cpp:661/664/679` | 用 `KeQueryMaximumProcessorCountEx` 当循环上界（应 `cpuCnt`），目前靠 `RunOnEachCore` 内部 `break` 保命 |
| 死代码 | `Basic_asm.asm`（未编入工程且逻辑错）、`FillMachineFrame`、`GetSysPXEVirtAddr`、`GetEptFinalAddrForPhyAddr`、`ArgPack.h`、`KernelDpcWorker.h`（含 UAF）、`PerformanceCounter.h`、`regsBackup.genericRegisters1` |
| `FunctionCallerManager::Deinit` | 用 `Clear()`，`Deinit` 被调两次时长度错乱 |

---

## 5. 修复顺序

1. **P0-1**（>50 核堆破坏）—— 双路 E5 必中，改动 2 行
2. **P0-2 / P0-3 / P0-4**（三个死循环）—— 改动约 20 行
3. **P1-2.1 / 2.2 / 2.3**（野指针 + 栈对齐）—— 改动约 10 行
4. **P0-5 / P0-6**（析构 + 分页）—— 改动约 15 行
5. **P2-3.1 / 3.2**（反检测）—— 改动约 10 行
6. 其余按需

---

## 6. 验证方案

### 6.1 Driver Verifier

```
verifier /standard /force_irql_checking /driver StartVTXHookDriverFromNone.sys
verifier /querysettings
```

- `/force_irql_checking` → 抓 1.6（分页代码）和 2.3（栈对齐）
- `/pool_tracking` → 抓 1.1（野 free）、2.1（野写）
- `/special_pool` → 抓 1.1、2.2（UAF）

### 6.2 退出风暴检测（定位死循环）

```cpp
// VTXManager::VmExitHandler 开头
PTR_TYPE exitReason = 0, rip = 0;
__vmx_vmread(VM_EXIT_REASON, &exitReason);
__vmx_vmread(GUEST_RIP, &rip);
exitReason &= 0xFFFF;

UINT32 cpu = pVMMVirtCpuInfo->otherInfo.cpuIdx;
static PTR_TYPE lastRip[MAX_CPUS] = {};
static UINT64  stormCnt[MAX_CPUS] = {};
if (lastRip[cpu] == rip) {
    if (++stormCnt[cpu] == 1000) {
        KdPrint(("VMEXIT STORM cpu=%u rip=%llx reason=%llu qual=%llx\n",
                 cpu, rip, exitReason, _vmread(EXIT_QUALIFICATION)));
        KeBugCheckEx(MANUALLY_INITIATED_CRASH, 0x100 + (ULONG)exitReason, rip, cpu, 0);
    }
} else { lastRip[cpu] = rip; stormCnt[cpu] = 0; }
```

判读：`reason=31/32` → 1.3（MSR 死循环）；`reason=48` → 1.2 / 1.4（EPT 风暴）。

### 6.3 E5 复现矩阵

| 步骤 | 观察点 |
|---|---|
| 装驱动，什么都不做 | `>50` 线程是否在 `EptHookManager::Init` 崩（P0-1） |
| 调一次 `DelEptHook` | 是否冻死（P0-2） |
| 运行会写 MTRR/PAT 的负载（GPU 驱动 / `MmMapIoSpace` WC） | 是否冻死（P0-3） |
| poolmon 看非分页池 | 是否一装就少 400~700MB（P2-3.4） |
| 是否**重启**而非蓝屏 | 怀疑 SMI/VMX-abort（P3） |

---

## 7. 已核对无误的部分（省时间）

- `VMCS.h` 全部字段编码（`VIRTUAL_PROCESSOR_ID 0x0`、`GUEST_IA32_PAT 0x2804`、`HOST_TR_BASE 0x6c0a`、`HOST_RSP 0x6c14`、`HOST_RIP 0x6c16`、`EPT_POINTER 0x201a`、`CR0_GUEST_HOST_MASK 0x6000` …）—— 正确
- `EptEntry` 位域布局（R/W/X、memoryType、largePage、PFN、SuppressVE）—— 正确
- `IA32_VTX_*` 控制位、`VTX_VM_ENTER_CONTROLS` / `VTX_VM_EXIT_CONTROLS` / `VTX_PIN_BASED_CONTROLS` / `VTX_SECONDARY_CPU_BASED_CONTROLS` —— 正确（除 3.18 的主控字 bit8-12 标签）
- `adjustVTXValue` 的 `(desired & allowed1) | required1` —— 与 KVM `adjust_vmx_controls` 一致，正确
- `SetRegsThenVTXCall` 的寄存器回写偏移（`common_asm.asm`）—— 正确
- `VmEntry` / `_save_or_load_regs` 的栈平衡与寄存器约定 —— 正确（除 2.3 的 16 字节对齐）

---

## 8. 复核记录：`0bb8ecd` + 未提交改动

复核对象：`0bb8ecd "AI helps fix bugs."`（已提交）+ `Hook.cpp` / `PageTable.cpp` / `VTX.cpp` 的未提交修改。

### 8.1 确认已修好（9 项）

| 原编号 | 修复点 | 复核位置 | 结论 |
|---|---|---|---|
| #33 | `IA32_MSR_VTX_VMFUNC` 0x49 → 0x491 | `Basic.h:169` | ✅ 正确 |
| #30 | `KernelVector::Remove` 补 `CallDestroyer` | `Basic.h:406` | ✅ 正确 |
| #1 | `SetCapacity` 先构造再移动赋值（消除 >50 核堆破坏主路径） | `Basic.h:442-446` | ✅ 主路径正确（边界见 8.3-d） |
| #2a | 原页面 `SmallPageRecord.refCnt` 初值 0 → 1 | `Hook.cpp:446` | ✅ 正确 |
| #8 | `swapPagePhyAddr` 在 free 之前取 | `Hook.cpp:527` | ✅ 正确 |
| #2.10 | `getEptEntry` 2MB 索引 `>>21` / 4KB 索引 `>>12` | `PageTable.cpp:519,523` | ✅ 正确 |
| #32 | `DisableMsrHook` 重复 `optParam` | `Hook.h:581` | ✅ 正确（`processorNum/affinity` 仍未使用，无碍） |
| #47 | `KeQueryMaximumProcessorCountEx` → `KeQueryActiveProcessorCountEx` | `Hook.cpp:658,661,676` | ✅ 正确 |
| #22 | `ChangePageTableEntryPermession` 保留 `memoryType` | `PageTable.cpp:847` | ✅ 正确（`ignorePat` 未保留，影响很小） |

### 8.2 修得不彻底（4 项，仍需改）

**(a) MSR 写仍被吞掉** —— `Hook.cpp:622` 加了 `JumpToNextInstruction`，死循环没了，但 `Hook.cpp:643` 仍然 `return true`，上层 `VTX.cpp:1636-1639` 直接返回 → **MSR 写入从未真正执行**：

- guest 的 MTRR / PAT 写全部无效；
- `VTX.cpp:1658` 的 `case IA32_MSR_PAT` 成为不可达代码；
- 拦截范围仍是 `PHYSBASE0 + 511`（`Hook.cpp:620`），覆盖 `IA32_PAT(0x277)`。

应为：范围改 `2 * variableRangeCount`，并 `return false`（让 `VTX.cpp` 执行 `__writemsr`）。

**(b) CPUID 反检测的“修复”是空操作** —— `VTX_asm.asm:283-289`：

```asm
pop rax            ; rax = leaf
test eax,eax
jne return         ; ← leaf != 0 直接返回 ⇒ leaf 1（VMX 位所在）根本走不到掩码
mov eax, [r10 + 170h]
mov ebx, 20h
not ebx
and ecx, ebx       ; 掩的是 ECX
mov [r10 + 170h], eax   ; ← 写回的是 EAX，被掩的 ECX 丢了
```

净效果：`CPUID.1:ECX[5]`（VMX）仍然可见；EAX 不再被破坏算是副作用改善。正确写法：

```asm
	pop rax
	cmp eax, 1
	jne return
	mov eax, [r10 + 160h]      ; result ECX
	and eax, 0FFFFFFDFh        ; clear bit 5
	mov [r10 + 160h], eax
return:
	ret
```

**(c) `CheckFeatures` 只是换了段，`PAGED_CODE()` 还在** —— `VTX.cpp:739-741` 改为 `#pragma code_seg()`，但函数体里仍有 `PAGED_CODE()`；Debug 构建下若从 DISPATCH 调用会 `ASSERT(FALSE)`。当前首次调用发生在 `PageTableManager::Init`（PASSIVE），所以不致命，建议把 `PAGED_CODE()` 一并删掉。

**(d) `SetCapacity` 两个边界缺陷** —— `Basic.h:442-443`：

- `for (idx = 0; idx < capacity; ++idx) CallConstructor(pNewData + idx);` 构造的是 `capacity` 个，而缓冲区只有 `newCapacity` 个 → **缩容时越界构造**（`operator=(const KernelVector&)` 会触发，当前无人调用，latent）；
- 多次扩容会对**已构造**元素重复 placement-new（`KernelVector` 成员被重新初始化 → 泄漏 / UB）；`hookData` 只扩容一次（50→100），>100 逻辑处理器才会踩到。

稳妥写法：只构造 `copyLength` 个，其余留给 `EmplaceBack` 自己构造；扩容时不重复构造已有元素。

### 8.3 本轮修改**新引入的两个回归**（优先修）

**(A) `HandleEptViolation` 的 INVEPT 全部失效且缺失 → 新的无限 EPT violation 风险**

未提交改动把 `_invept` 移进了两个 `else` 分支（`Hook.cpp:216-220`、`245-249`），但：

1. 那里 `EPTP` 还是 `{}`（第 192 行声明，第 254/267 行才赋值）→ `ctx.PEPT = 0` → `PageWalkLength = 0` → **INVEPT 无效（ZF=1，什么也不做）**；
2. 真正需要刷新的路径——`pSwapPageEptEntry->fields.executeAccess = true/false`（`Hook.cpp:204`、`233`）——现在**完全没有 INVEPT**。CPU 可能继续使用旧的 paging-structure cache（X=0）→ 同一页反复 EPT violation → **死循环**。

两个可选修法：

- **最小回退**：把 `_invept` 移回公共尾部（此时 `EPTP` 已赋值），恢复原逻辑；
- **正确优化（推荐）**：`AddHook` 时把内部 EPT 的该 4KB 项**一次性**设成 `R=1,W=1,X=1` 并 `INVEPT`，运行期只切换 `EPTP`（切换 EPTP 本身不需要刷新），彻底删掉 `hookStatus.pLastActiveHookPageVirtAddr` 相关的运行时 toggle。

**(B) `AddHookInSignleCore` 无条件 `SwapSmallPagePpn` → 同页第二个 hook 把帧交换回去**

`Hook.cpp:468` 由 `if (NT_SUCCESS(status) && needChangePagePermission)` 改成 `if (NT_SUCCESS(status))`。`SwapSmallPagePpn` 是**无条件交换**，所以对同一 4KB 页装第二个 hook 时会再交换一次 → 内部 EPT 又指回原页 → **两个 hook 同时失效**（`0xCC` 不再可执行）。

正确条件是用 `newSwapCntRef`（“本次新建了 swap 页”）：每个被 hook 的**页**只交换一次。这同时修掉了原来的另一个毛病（同一 2MB 区内 hook 不同页时，第二个页原本不会交换）。

### 8.4 仍未修复（按严重度）

| 原编号 | 问题 | 状态 |
|---|---|---|
| #5 | `PageTableManager::Init` 半失败析构未构造对象 | 未修（`PageTable.cpp:938-965`） |
| #2b | unhook 后原页 X 不恢复 | **部分修**：仅当该 2MB 区引用计数归零才通过 `UsingSmallPage(false)` 顺带恢复（`Hook.cpp:578`）；**同 2MB 内有两个 hook 时，删掉其中一个该页永久 X=0 → 仍会死循环** |
| #7 | `pSwapPageEptEntry` 缺 `INVALID_ADDR` 校验 | 未修（`Hook.cpp:463-464`） |
| #9 | `VmEntry` 栈未 16 字节对齐（`28h` 应为 `20h`） | 未修（`VTX_asm.asm:225`） |
| #10 | `VmxInjectEvent` 不置 `DeliverErrorCode`、长度不清零 | 未修（`VTX.cpp:1234,1238`） |
| #12 | SDK `0x400000fc` 四个接口未实现 → 调用即 `0xE2` | 未修 |
| #13 | `exitHandlerArray` 索引未掩码/未越界检查 | 未修（`VTX.cpp:1772`） |
| #14 | VM-entry 失败被当成正常退出 | 未修（`VTX_asm.asm:240-257`） |
| #4 | EPT violation 返回值被丢弃 | 未修（`VTX.cpp:1765`，触发概率低但应有诊断） |
| #16 | `MOV from CR4` 返回带 VMXE 的值 | 未修（`VTX.cpp:1469`） |
| #17 | MTRR/PAT 拦截范围 | 未修（见 8.2-a） |
| #18/19 | 1TB 预铺 EPT + 52 万项遍历 | 未修（`PageTable.cpp:911` / `617-665`） |
| #20/21 | MTRR 匹配逻辑与快照 | 未修（`PageTable.cpp:43,199,52-77`） |
| #23/24 | swap page 可写快照、每 CPU 一份 | 未修 |
| #25/26 | trampoline 不重定位、XED 重复初始化 | 未修（`Hook.cpp:756-795`） |
| #27/28 | 读锁竞态、VM-Exit 内自旋 | 未修 |
| #36/37/38 | TF 注入、IDT vectoring、PCR 偏移 | 未修 |
| #39 | 直接改 `IA32_FEATURE_CONTROL` | 未修 |
| #40 | 所有错误收敛成 `0xE2` | 未修 |
| #3b | `PageTableManager::HandleMsrInterceptWrite` 加了 `JumpToNextInstruction` 却仍 `return false` → **会双重推进 RIP** | 新引入（当前是死代码，但一旦接入就是 bug；`PageTable.cpp:407,426`） |

### 8.5 建议修复顺序

1. 回退/重做 **8.3-A**（INVEPT 失效，死循环风险最高）
2. 修 **8.3-B**（`newSwapCntRef` 条件）
3. 修 **8.2-a**（`return false` + 范围），让 MSR 写真正生效
4. 修 **8.2-b**（CPUID 掩码写回 ECX）
5. 补 **#9**（一行）、**#7**（一行）、**#5**（十几行）
6. 处理 **#2b** 的多 hook 同 2MB 场景
7. 其余按需

---

## 9. 当前状态（本节取代 §8 的状态描述）

复核时间点：`0bb8ecd` + 工作区未提交改动（`Basic.h` / `Hook.cpp` / `PageTable.cpp` / `VTX.cpp` / `VTX_asm.asm`）。

### 9.1 已确认修好（13 项）

| 原编号 | 项 | 位置 | 状态 |
|---|---|---|---|
| #33 | `IA32_MSR_VTX_VMFUNC` → 0x491 | `Basic.h:169` | ✅ |
| #30 | `KernelVector::Remove` 补析构 | `Basic.h:406` | ✅ |
| #1 / #29 | `SetCapacity` 只构造 `copyLength` 个 + 正确析构区间 | `Basic.h:442-452` | ✅ grow/shrink 均正确 |
| #2a | 原页 `SmallPageRecord.refCnt = 1` | `Hook.cpp:446` | ✅ |
| #8 | `swapPagePhyAddr` 在 free 之前取 | `Hook.cpp:527` | ✅ |
| #2.10 | `getEptEntry` 索引 `>>21` / `>>12` | `PageTable.cpp:517,521` | ✅ |
| #32 | `DisableMsrHook` 重复 `optParam` | `Hook.h` | ✅ |
| #47 | `KeQueryActiveProcessorCountEx` | `Hook.cpp:658,661,676` | ✅ |
| #22 | 保留 `memoryType` | `PageTable.cpp:845` | ✅ |
| #6 | `CheckFeatures` 移出 PAGE 段 + 删 `PAGED_CODE()` | `VTX.cpp:739-741` | ✅ |
| #15 | CPUID 掩码：`cmp eax,1` + 掩 ECX + 写回 `[r10+160h]` | `VTX_asm.asm:283-287` | ✅ |
| #3a | MTRR 插件 `return false`；RIP 推进交还 VTX | `Hook.cpp:644` / `PageTable.cpp:424` | ✅ MSR 写已真正生效 |
| #3c | 移除插件内的 `JumpToNextInstruction`（消除双重推进） | `Hook.cpp:622` / `PageTable.cpp:407` | ✅ |

### 9.2 仍然没改的 2 个回归（优先修，会死机/失效）

**(A) `HandleEptViolation` 的 INVEPT 无效且缺失**

- `Hook.cpp:192` `EPT_TABLE_POINTER EPTP = {};`
- `Hook.cpp:218` / `247` `ctx.PEPT = EPTP.AsUInt64;` → 此时仍是 **0**，`PageWalkLength=0` → INVEPT 无效（ZF=1）
- `Hook.cpp:220` / `249` `_invept(...)`
- 而 `Hook.cpp:204` / `233` 的 `pSwapPageEptEntry->fields.executeAccess = true/false` 修改了内部 EPT 页表项，**没有任何 INVEPT**

→ CPU 可能继续使用旧的 paging-structure cache（X=0）→ 同一页反复 EPT violation → 死循环。

最小回退：删掉 `216-220`、`245-249` 两处，在 `result = true;` 之前恢复：

```cpp
EPT_CTX ctx = {};
ctx.PEPT = EPTP.AsUInt64;
_invept(INV_SINGLE_CONTEXT, &ctx);
```

推荐方案：`AddHook` 时把内部 EPT 该页一次设成常驻 `X=1` 并 `INVEPT`；运行期只切 `EPTP`（切 EPTP 无需刷新），删掉 `pLastActiveHookPageVirtAddr` 的运行时 toggle。

**(B) `AddHookInSignleCore` 无条件 `SwapSmallPagePpn`**

`Hook.cpp:468` `if (NT_SUCCESS(status))` → `Hook.cpp:473` `SwapSmallPagePpn(...)`。交换语义，同一 4KB 页装第二个 hook 时再交换一次 → 换回去 → 两个 hook 同时失效。

```cpp
if (NT_SUCCESS(status) && newSwapCntRef)
```

### 9.3 完全没动过的（按严重度）

| 原编号 | 问题 | 位置 |
|---|---|---|
| #2b | unhook 后原页 X 不恢复：仅当该 2MB 引用计数归零才顺带恢复；**同 2MB 内两个 hook，删一个 → 该页永久 X=0 → 死循环** | `Hook.cpp:571-597` |
| #5 | `PageTableManager::Init` 半失败析构未构造对象 → 野 free | `PageTable.cpp:938-965` |
| #7 | `pSwapPageEptEntry` 缺 `INVALID_ADDR` 校验 | `Hook.cpp:463-464` |
| #9 | `VmEntry` 栈未 16 字节对齐（`28h` → `20h`） | `VTX_asm.asm:225` |
| #10 | `VmxInjectEvent` 不置 `DeliverErrorCode`、`VM_ENTRY_INSTRUCTION_LEN` 不清零 | `VTX.cpp:1234,1238` |
| #13 | `exitHandlerArray` 索引未掩码/未越界（新 CPU reason > 64） | `VTX.cpp:1772` |
| #14 | VM-entry 失败被当正常退出 | `VTX_asm.asm:240-257` |
| #4 | EPT violation 返回值被丢弃 | `VTX.cpp:1765` |
| #12 | SDK `0x400000fc` 未实现 → 调用即 `0xE2` | `VTXDriverSDK.h:100-104` |
| #16 | `MOV from CR4` 返回值含 VMXE | `VTX.cpp:1469` |
| #17 | MTRR 拦截范围仍含 `PAT`（现在只是多余开销，不再致命） | `Hook.cpp:620` |
| #18 | 每 EPT 预铺 1TB ≈ 4MB × 2 × 核数 | `PageTable.cpp:911` |
| #19 | `UpdateMemoryType` 一次遍历 52 万项（VM-Exit 内） | `PageTable.cpp:617-665` |
| #20 | MTRR 匹配/哈希逻辑错 → 永远查不到 | `PageTable.cpp:43,199` |
| #21 | MTRR 快照永不刷新、`isInited` 非原子 | `PageTable.cpp:52-77` |
| #23 | swap page 是可写快照（写丢失 / `0xCC` 可被改坏） | `Hook.cpp:354,469` |
| #24 | 每个 CPU 一份 swap 页 | `Hook.cpp:345` |
| #25 | trampoline 不重定位 RIP 相对指令 | `Hook.cpp:756-795` |
| #26 | `isXedInited` 永假、`xed_state` 未初始化 | `Hook.cpp:759-772` |
| #27 | `ReadWriteLock` 读锁竞态 | `CasLockers.h:43-51` |
| #28 | VM-Exit 内 `locker.ReadLock()` 自旋 | `Hook.h:313,346` |
| #31 | `EmplaceBack` = 默认构造 + 移动赋值 | `Basic.h:329-335` |
| #34 | 拦截位少一位（`0x490`） | `VTX.cpp:606-609` |
| #35 | 主控字 bit8-12 标签整体错一位 | `VTX.cpp:263-296` |
| #36 | 每次退出按 TF 注入 `#DB` | `VTX.cpp:1775` |
| #37 | `IDT_VECTORING_INFO_FIELD` 未处理 | `VTX.cpp:1243` |
| #38 | LSTAR hook 硬编码 PCR 偏移、rsp 字段与注释不一致 | `Hook_asm.asm:18,61` |
| #39 | 直接改 `IA32_FEATURE_CONTROL`（不可逆、只改当前核） | `VTX.cpp:701-708` |
| #40 | 8 处错误全收敛成 `0xE2` | 多处 |
| #43 | `EPTP.PhysAddr` 40 位（>1TB 内存） | `VTX.h:485` |
| #44 | 未清 `DO_DEVICE_INITIALIZING` | `main.cpp:87` |
| #45 | 死代码（`Basic_asm.asm` 未编入工程等） | — |
| #46 | `RunOnEachCore` 无 IRQL / 目标核校验 | `Basic.h:64-92` |
| #48 | `FunctionCallerManager::Deinit` 用 `Clear()` | `Hook.cpp:818-826` |

### 9.4 下一步（最小集合）

只差 3 处就能消掉「装驱动即崩 / 用一会儿即死机」：

1. `9.2-A` 的 INVEPT 回退（约 6 行）
2. `9.2-B` 的 `newSwapCntRef` 条件（1 行）
3. `#9` 的 `28h → 20h`（1 行）

再往后是 `#5`、`#7`、`#2b`，然后是性能项 `#18`/`#19`。

