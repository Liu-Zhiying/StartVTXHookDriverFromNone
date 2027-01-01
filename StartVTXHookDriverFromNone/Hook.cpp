#include "Hook.h"
#include <intrin.h>

extern "C" PTR_TYPE LStarHookCallback;
extern "C" PTR_TYPE OldLStarEntry;
extern "C" PTR_TYPE LStarHookCallbackParam1;
extern "C" PTR_TYPE LStarHookCallbackParam2;
extern "C" PTR_TYPE LStarHookCallbackParam3;
extern "C" void LStarHookEntry();
extern "C" void _mystac();
extern "C" void
_myclac();

constexpr UINT32 GUEST_CALL_VMM_VTXCALL_FUNCTION = 0x400000ff;
//1号和2号已经被占用
constexpr UINT32 COPY_BYTE_VTXCALL_SUBFUNCTION = 0x00000003;
constexpr UINT32 FORCE_EPTTABLE1_VTXCALL_SUBFUNCTION = 0x00000004;

#pragma code_seg("PAGE")
void SetLStrHookEntryParameters(PTR_TYPE oldEntry, PTR_TYPE pCallback, PTR_TYPE param1, PTR_TYPE param2, PTR_TYPE param3)
{
	PAGED_CODE();
	//设置参数
	LStarHookCallback = pCallback;
	OldLStarEntry = oldEntry;
	LStarHookCallbackParam1 = param1;
	LStarHookCallbackParam2 = param2;
	LStarHookCallbackParam3 = param3;
}

//获取LStarHookEntry，这个函数的地址在hook时是MSR_LSTAR的实际地址
#pragma code_seg("PAGE")
PTR_TYPE GetLStarHookEntry()
{
	PAGED_CODE();
	return (PTR_TYPE)LStarHookEntry;
}

#pragma code_seg()
SIZE_TYPE EptHookData::FindHookRecordByOriginVirtAddr(PTR_TYPE pOriginAddr) const
{
	SIZE_TYPE result = INVALID_INDEX;

	for (SIZE_TYPE idx = 0; idx < hookRecords.Length(); ++idx)
	{
		if (hookRecords[idx].pOriginVirtAddr == (PVOID)pOriginAddr)
		{
			result = idx;
			break;
		}
	}

	return result;
}

#pragma code_seg()
SIZE_TYPE EptHookData::FindSmallPageLevel2RefCntByPhyAddr(PTR_TYPE phyAddr) const
{
	SIZE_TYPE result = INVALID_INDEX;

	for (SIZE_TYPE idx = 0; idx < smallPageRecord.Length(); ++idx)
	{
		if (smallPageRecord[idx].level3PhyAddr == phyAddr)
		{
			result = idx;
			break;
		}
	}

	return result;
}

#pragma code_seg()
SIZE_TYPE EptHookData::FindSwapPageRefCntByOriginPhyAddr(PTR_TYPE phyAddr) const
{
	SIZE_TYPE result = INVALID_INDEX;

	for (SIZE_TYPE idx = 0; idx < swapPageRecord.Length(); ++idx)
	{
		if (swapPageRecord[idx].pOriginPhyAddr == phyAddr)
		{
			result = idx;
			break;
		}
	}

	return result;
}

#pragma code_seg()
SIZE_TYPE EptHookData::FindSwapPageRefCntByOriginVirtAddr(PTR_TYPE pOriginAddr) const
{
	SIZE_TYPE result = INVALID_INDEX;

	for (SIZE_TYPE idx = 0; idx < swapPageRecord.Length(); ++idx)
	{
		if (swapPageRecord[idx].pOriginVirtAddr == (PVOID)pOriginAddr)
		{
			result = idx;
			break;
		}
	}

	return result;
}

SIZE_TYPE EptHookData::FindSwapPageRefCntBySwapVirtAddr(PTR_TYPE pSwapAddr) const
{
	SIZE_TYPE result = INVALID_INDEX;

	for (SIZE_TYPE idx = 0; idx < swapPageRecord.Length(); ++idx)
	{
		if (swapPageRecord[idx].pSwapVirtAddr == (PVOID)pSwapAddr)
		{
			result = idx;
			break;
		}
	}

	return result;
}


#pragma code_seg("PAGE")
void EptHookManager::SetupVTXManager(VTXManager& vtxManager)
{
	PAGED_CODE();

	//设置初始EPT页表
	vtxManager.SetEptpProvider(&pageTableManager1);
	//拦截EPTV
	vtxManager.SetEptVInterceptPluginsr(this);
	//拦截BP
	vtxManager.SetBreakpointPlugin(this);
	//拦截MSR
	vtxManager.SetMsrInterceptPlugin(this);
	//拦截VmCall
	vtxManager.SetVmCallPlugin(this);
}

#pragma code_seg()
bool EptHookManager::HandleBreakpoint(VirtCpuInfo* pVirtCpuInfo, GenericRegisters* pGuestRegisters)
{
	UNREFERENCED_PARAMETER(pGuestRegisters);

	bool result = false;

	const EptHookData& data = hookData[pVirtCpuInfo->otherInfo.cpuIdx];

	//如果匹配到hook，直接跳转
	SIZE_TYPE hookIdx = data.FindHookRecordByOriginVirtAddr(pGuestRegisters->rip);

	if (hookIdx != INVALID_INDEX)
	{
		pGuestRegisters->rip = (UINT64)data.hookRecords[hookIdx].pGotoVirtAddr;
		result = true;
	}

	return result;
}

#pragma code_seg()
bool EptHookManager::HandleEptViolation(VirtCpuInfo* pVirtCpuInfo, GenericRegisters* pGuestRegisters)
{
	UNREFERENCED_PARAMETER(pGuestRegisters);

	bool result = false;

	PHYSICAL_ADDRESS pa = {};
	pa.QuadPart = _vmread(GUEST_PHYSICAL_ADDRESS);
	EPT_VIOLATION_DATA info = { _vmread(EXIT_QUALIFICATION) };

	//页表可读，没有执行权限
	//切换到内部页表，执行hook代码
	if (info.Fields.Execute && info.Fields.PTERead)
	{
		//获取CPU IDX
		UINT32 cpuIdx = pVirtCpuInfo->otherInfo.cpuIdx;

		//获取对应的核心页表管理器
		CoreEptPageTableManager& internalCorePageTableManager = pageTableManager2.GetCoreEptPageTables()[cpuIdx];

		PTR_TYPE tempPhyAddr = INVALID_ADDR;

		EPT_TABLE_POINTER EPTP = {};

		tempPhyAddr = internalCorePageTableManager.GetEptPageTablePa();

		EPTP.AsUInt64 = tempPhyAddr | (3ULL << 3) | VTX_MEM_TYPE_WRITEBACK;

		_vmwrite(EPT_POINTER, EPTP.AsUInt64);

		result = true;
	}
	//页表可执行，没有读写权限
	//切换到外部页表，过PG
	else if ((info.Fields.Write || info.Fields.Read) && info.Fields.PTEExecute)
	{
		//获取CPU IDX
		UINT32 cpuIdx = pVirtCpuInfo->otherInfo.cpuIdx;

		//获取对应的核心页表管理器
		CoreEptPageTableManager& externalCorePageTableManager = pageTableManager1.GetCoreEptPageTables()[cpuIdx];

		PTR_TYPE tempPhyAddr = INVALID_ADDR;

		EPT_TABLE_POINTER EPTP = {};

		//切换到外部页表
		tempPhyAddr = externalCorePageTableManager.GetEptPageTablePa();

		EPTP.AsUInt64 = tempPhyAddr | (3ULL << 3) | VTX_MEM_TYPE_WRITEBACK;

		_vmwrite(EPT_POINTER, EPTP.AsUInt64);

		result = true;
	}
	else
	{
		result = pageTableManager1.HandleEptViolation(pVirtCpuInfo, pGuestRegisters) &&
			pageTableManager2.HandleEptViolation(pVirtCpuInfo, pGuestRegisters);
	}


	return result;
}

#pragma code_seg()
bool EptHookManager::HandleVmCall(VirtCpuInfo* pVirtCpuInfo, GenericRegisters* pGuestRegisters)
{
	bool handled = false;

	UNREFERENCED_PARAMETER(pVirtCpuInfo);

	switch ((UINT32)pGuestRegisters->rax)
	{
	case GUEST_CALL_VMM_VTXCALL_FUNCTION:
	{
		switch ((UINT32)pGuestRegisters->rcx)
		{
			// rbx source address
			// rdx destination address
		case COPY_BYTE_VTXCALL_SUBFUNCTION:
		{
			handled = true;

			JumpToNextInstruction(pGuestRegisters->rip);

			*((UINT8*)pGuestRegisters->rbx) = *((UINT8*)pGuestRegisters->rdx);

			break;
		}
		case FORCE_EPTTABLE1_VTXCALL_SUBFUNCTION:
		{
			handled = true;

			JumpToNextInstruction(pGuestRegisters->rip);

			//获取CPU IDX
			UINT32 cpuIdx = pVirtCpuInfo->otherInfo.cpuIdx;

			//获取对应的核心页表管理器
			CoreEptPageTableManager& externalCorePageTableManager = pageTableManager1.GetCoreEptPageTables()[cpuIdx];

			PTR_TYPE tempPhyAddr = INVALID_ADDR;

			EPT_TABLE_POINTER EPTP = {};

			//切换到外部页表
			tempPhyAddr = externalCorePageTableManager.GetEptPageTablePa();

			EPTP.AsUInt64 = tempPhyAddr | (3ULL << 3) | VTX_MEM_TYPE_WRITEBACK;

			_vmwrite(EPT_POINTER, EPTP.AsUInt64);

			break;
		}
		default:
			break;
		}
	}
	}

	return handled;
}

#pragma code_seg("PAGE")
void EptHookManager::SetMsrPremissionMap(RTL_BITMAP& bitmap)
{
	pageTableManager1.SetMsrPremissionMap(bitmap);
}

#pragma code_seg()
NTSTATUS EptHookManager::AddHookInSignleCore(const EptHookRecord& record, UINT32 idx)
{
	NTSTATUS status = STATUS_SUCCESS;
	PTR_TYPE pOriginPhyAddr = MmGetPhysicalAddress(record.pOriginVirtAddr).QuadPart;
	PTR_TYPE pOriginPageVirtAddr = (PTR_TYPE)record.pOriginVirtAddr & 0xfffffffffffff000;
	SIZE_TYPE smallPagIdx = INVALID_INDEX;
	SIZE_TYPE swapPageIdx = INVALID_INDEX;
	SIZE_TYPE hookIdx = INVALID_INDEX;
	UINT8* swapPageVirtAddr = NULL;
	PTR_TYPE swapPagePhyAddr = INVALID_ADDR;
	bool newSwapCntRef = false;

	CoreEptPageTableManager& corePageTableManager1 = pageTableManager1.GetCoreEptPageTables()[idx];
	CoreEptPageTableManager& corePageTableManager2 = pageTableManager2.GetCoreEptPageTables()[idx];

	auto changeToSmallPage = [](CoreEptPageTableManager& pageTableManager, PTR_TYPE pa) -> NTSTATUS
		{
			NTSTATUS status = STATUS_SUCCESS;

			do
			{
				status = pageTableManager.UsingSmallPage(pa, true);

				if (!NT_SUCCESS(status)) break;

				status = pageTableManager.MapSmallPageByPhyAddr(pa, pa + 0x200000);

				if (!NT_SUCCESS(status))
				{
					pageTableManager.UsingSmallPage(pa, false);
					break;
				}

			} while (false);

			return status;
		};

	do
	{
		//检查hook条目是否存在
		hookIdx = hookData[idx].FindHookRecordByOriginVirtAddr((PTR_TYPE)pOriginPhyAddr);

		if (hookIdx != INVALID_INDEX)
		{
			status = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}

		hookData[idx].hookRecords.PushBack(record);

		swapPageIdx = hookData[idx].FindSwapPageRefCntByOriginVirtAddr(pOriginPageVirtAddr);

		if (swapPageIdx == INVALID_INDEX)
		{
			swapPageVirtAddr = (UINT8*)AllocExecutableNonPagedMem(PAGE_SIZE, HOOK_TAG);

			if (swapPageVirtAddr == NULL)
			{
				status = STATUS_UNSUCCESSFUL;
				break;
			}

			//拷贝数据
			RtlCopyMemory(swapPageVirtAddr, (PVOID)pOriginPageVirtAddr, PAGE_SIZE);
			//写入断点
			swapPageVirtAddr[(PTR_TYPE)record.pOriginVirtAddr & 0xfff] = EptHookCode;

			//插入交换页对条目
			SwapPageRecord newItem = {};

			newItem.pOriginVirtAddr = (PVOID)pOriginPageVirtAddr;
			newItem.pOriginPhyAddr = MmGetPhysicalAddress(newItem.pOriginVirtAddr).QuadPart;
			newItem.pSwapVirtAddr = swapPageVirtAddr;
			newItem.pSwapPhyAddr = MmGetPhysicalAddress(newItem.pSwapVirtAddr).QuadPart;
			newItem.refCnt = 1;

			swapPagePhyAddr = newItem.pSwapPhyAddr;

			newSwapCntRef = true;

			hookData[idx].swapPageRecord.PushBack(newItem);
		}
		else
		{
			SwapPageRecord swapPageRefCnt = {};

			//获取交换页对条目
			swapPageRefCnt = hookData[idx].swapPageRecord[swapPageIdx];

			//写入断点
			swapPageVirtAddr = (UINT8*)swapPageRefCnt.pSwapVirtAddr;

			UINT8 eptHookCodeCopy = EptHookCode;

			PTR_TYPE regs[4] = { GUEST_CALL_VMM_VTXCALL_FUNCTION, (PTR_TYPE)&eptHookCodeCopy, COPY_BYTE_VTXCALL_SUBFUNCTION, (PTR_TYPE)&swapPageVirtAddr[(PTR_TYPE)record.pOriginVirtAddr & 0xfff] };
			SetRegsThenVTXCallWrapper(&regs[0], &regs[1], &regs[2], &regs[3]);

			//递增计数
			++hookData[idx].swapPageRecord[swapPageIdx].refCnt;
		}

		//获取交换页的物理地址
		swapPagePhyAddr = MmGetPhysicalAddress((PVOID)swapPageVirtAddr).QuadPart;

		//设置交换页对应的页表为小页
		//先查询是否有设置为小页的记录
		smallPagIdx = hookData[idx].FindSmallPageLevel2RefCntByPhyAddr(swapPagePhyAddr & 0xFFFFFFFFFFE00000);

		if (smallPagIdx == INVALID_INDEX)
		{
			//如果没有查询到为小页的记录，就设置为小页，并新增记录
			status = changeToSmallPage(corePageTableManager1, swapPagePhyAddr & 0xFFFFFFFFFFE00000);

			if (!NT_SUCCESS(status))
				break;

			status = changeToSmallPage(corePageTableManager2, swapPagePhyAddr & 0xFFFFFFFFFFE00000);

			if (!NT_SUCCESS(status))
				break;

			SmallPageRecord newItem = {};

			newItem.level3PhyAddr = swapPagePhyAddr & 0xFFFFFFFFFFE00000;
			newItem.refCnt = 1;

			hookData[idx].smallPageRecord.PushBack(newItem);
		}
		else
		{
			++hookData[idx].smallPageRecord[smallPagIdx].refCnt;
		}

		//设置原始页对应的页表为小页
		//先查询是否有设置为小页的记录

		smallPagIdx = hookData[idx].FindSmallPageLevel2RefCntByPhyAddr(pOriginPhyAddr & 0xFFFFFFFFFFE00000);

		if (smallPagIdx == INVALID_INDEX)
		{
			//如果没有查询到为小页的记录，就设置为小页，并新增记录
			status = changeToSmallPage(corePageTableManager1, pOriginPhyAddr & 0xFFFFFFFFFFE00000);

			if (!NT_SUCCESS(status))
				break;

			status = changeToSmallPage(corePageTableManager2, pOriginPhyAddr & 0xFFFFFFFFFFE00000);

			if (!NT_SUCCESS(status))
				break;

			SmallPageRecord newItem = {};

			newItem.level3PhyAddr = pOriginPhyAddr & 0xFFFFFFFFFFE00000;
			newItem.refCnt = 1;

			hookData[idx].smallPageRecord.PushBack(newItem);
		}
		else
		{
			++hookData[idx].smallPageRecord[smallPagIdx].refCnt;
		}

	} while (false);

	swapPageIdx = hookData[idx].FindSwapPageRefCntByOriginVirtAddr(pOriginPageVirtAddr);

	if (NT_SUCCESS(status) && newSwapCntRef)
	{
		EptEntry permission = {};

		//设置页交换
		corePageTableManager2.SwapSmallPagePpn(pOriginPhyAddr, swapPagePhyAddr, 1);

		permission.fields.readAccess = false;
		permission.fields.writeAccess = false;
		permission.fields.executeAccess = true;

		corePageTableManager2.ChangePageTableEntryPermession(pOriginPhyAddr, permission, 1);

		permission.fields.readAccess = true;
		permission.fields.writeAccess = true;
		permission.fields.executeAccess = false;

		corePageTableManager1.ChangePageTableEntryPermession(pOriginPhyAddr, permission, 1);
	}

	MtrrData mtrrData = ReadMtrrData();
	corePageTableManager1.UpdateMemoryType(mtrrData);
	corePageTableManager2.UpdateMemoryType(mtrrData);

	EPT_CTX ctx = {};
	_invept(INV_ALL_CONTEXTS, &ctx);

	return status;
}

#pragma code_seg()
NTSTATUS EptHookManager::RemoveHookInSignleCore(PVOID pHookOriginVirtAddr, UINT32 idx)
{
	NTSTATUS status = STATUS_SUCCESS;
	PTR_TYPE pOriginPhyAddr = MmGetPhysicalAddress(pHookOriginVirtAddr).QuadPart;
	PTR_TYPE pOriginPageVirtAddr = (PTR_TYPE)pHookOriginVirtAddr & 0xfffffffffffff000;
	SIZE_TYPE smallPagIdx = INVALID_INDEX;
	SIZE_TYPE swapPageIdx = INVALID_INDEX;
	SIZE_TYPE hookIdx = INVALID_INDEX;
	UINT8* swapPageVirtAddr = NULL;
	UINT8* originPageVirtAddr = NULL;
	PTR_TYPE swapPagePhyAddr = INVALID_ADDR;
	EptEntry permission = {};

	CoreEptPageTableManager& corePageTableManager1 = pageTableManager1.GetCoreEptPageTables()[idx];
	CoreEptPageTableManager& corePageTableManager2 = pageTableManager2.GetCoreEptPageTables()[idx];

	do
	{
		//检查hook条目是否存在
		hookIdx = hookData[idx].FindHookRecordByOriginVirtAddr((PTR_TYPE)pHookOriginVirtAddr);

		if (hookIdx == INVALID_INDEX)
		{
			status = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}

		swapPageIdx = hookData[idx].FindSwapPageRefCntByOriginVirtAddr(pOriginPageVirtAddr);

		if (swapPageIdx != INVALID_INDEX)
		{
			SwapPageRecord& record = hookData[idx].swapPageRecord[swapPageIdx];

			swapPageVirtAddr = (UINT8*)record.pSwapVirtAddr;
			originPageVirtAddr = (UINT8*)record.pOriginVirtAddr;

			//获取交换页的物理地址
			swapPagePhyAddr = record.pSwapPhyAddr;
			
			//还原HOOK

			PTR_TYPE regs[4] = { GUEST_CALL_VMM_VTXCALL_FUNCTION, 0, FORCE_EPTTABLE1_VTXCALL_SUBFUNCTION, 0 };
			SetRegsThenVTXCallWrapper(&regs[0], &regs[1], &regs[2], &regs[3]);
			swapPageVirtAddr[(PTR_TYPE)pHookOriginVirtAddr & 0xfff] = originPageVirtAddr[(PTR_TYPE)pHookOriginVirtAddr & 0xfff];

			if (!(--record.refCnt))
			{
				//设置页交换
				corePageTableManager2.SwapSmallPagePpn(pOriginPhyAddr, swapPagePhyAddr, 1);

				permission.fields.readAccess = true;
				permission.fields.writeAccess = true;
				permission.fields.executeAccess = true;

				corePageTableManager1.ChangePageTableEntryPermession(record.pOriginPhyAddr, permission, 1);

				permission.fields.readAccess = true;
				permission.fields.writeAccess = true;
				permission.fields.executeAccess = true;

				corePageTableManager2.ChangePageTableEntryPermession(record.pOriginPhyAddr, permission, 1);

				EPT_CTX ctx = {};
				_invept(INV_ALL_CONTEXTS, &ctx);

				//释放内存
				FreeExecutableNonPagedMem(hookData[idx].swapPageRecord[swapPageIdx].pSwapVirtAddr, HOOK_TAG);

				//删除记录项
				hookData[idx].swapPageRecord.Remove(swapPageIdx);
			}
		}

		//递减计数，如果计数为0恢复大页并清除记录
		smallPagIdx = hookData[idx].FindSmallPageLevel2RefCntByPhyAddr(swapPagePhyAddr & 0xFFFFFFFFFFE00000);

		if (smallPagIdx != INVALID_INDEX)
		{
			SmallPageRecord& record = hookData[idx].smallPageRecord[smallPagIdx];
			if (!(--record.refCnt))
			{
				corePageTableManager1.UsingSmallPage(swapPagePhyAddr & 0xFFFFFFFFFFE00000, false);

				corePageTableManager2.UsingSmallPage(swapPagePhyAddr & 0xFFFFFFFFFFE00000, false);

				hookData[idx].smallPageRecord.Remove(smallPagIdx);
			}
		}

		//递减计数，如果计数为0恢复大页并清除记录
		smallPagIdx = hookData[idx].FindSmallPageLevel2RefCntByPhyAddr(pOriginPhyAddr & 0xFFFFFFFFFFE00000);

		if (smallPagIdx != INVALID_INDEX)
		{
			SmallPageRecord& record = hookData[idx].smallPageRecord[smallPagIdx];
			if (!(--record.refCnt))
			{
				corePageTableManager1.UsingSmallPage(pOriginPhyAddr & 0xFFFFFFFFFFE00000, false);

				corePageTableManager2.UsingSmallPage(pOriginPhyAddr & 0xFFFFFFFFFFE00000, false);

				hookData[idx].smallPageRecord.Remove(smallPagIdx);
			}
		}

		hookData[idx].hookRecords.Remove(hookIdx);

	} while (false);

	MtrrData mtrrData = ReadMtrrData();
	corePageTableManager1.UpdateMemoryType(mtrrData);
	corePageTableManager2.UpdateMemoryType(mtrrData);

	EPT_CTX ctx = {};
	_invept(INV_ALL_CONTEXTS, &ctx);

	return status;
}

#pragma code_seg()
bool EptHookManager::HandleMsrInterceptWrite(VirtCpuInfo* pVirtCpuInfo, GenericRegisters* pGuestRegisters, UINT32 msrNum)
{
	UNREFERENCED_PARAMETER(pGuestRegisters);

	if (msrNum == IA32_MSR_MTRR_DEF_TYPE || msrNum == IA32_MSR_MTRR_FIX64K_00000 ||
		msrNum == IA32_MSR_MTRR_FIX16K_80000 || msrNum == IA32_MSR_MTRR_FIX16K_A0000 ||
		(msrNum >= IA32_MSR_MTRR_FIX4K_C0000 && msrNum <= IA32_MSR_MTRR_FIX4K_F8000) ||
		(msrNum >= IA32_MSR_MTRR_PHYSBASE0 && msrNum <= IA32_MSR_MTRR_PHYSBASE0 + 511))
	{

		CR0 cr0 = {};
		__vmx_vmread(GUEST_CR0, &cr0.data);

		if (!cr0.fields.cacheDisable)
		{
			MtrrData mtrrData = ReadMtrrData();
			(pageTableManager1.GetCoreEptPageTables() + pVirtCpuInfo->otherInfo.cpuIdx)->UpdateMemoryType(mtrrData);
			(pageTableManager2.GetCoreEptPageTables() + pVirtCpuInfo->otherInfo.cpuIdx)->UpdateMemoryType(mtrrData);

			EPT_TABLE_POINTER EPTP = {};

			__vmx_vmread(EPT_POINTER, &EPTP.AsUInt64);

			EPT_CTX ctx = {};

			ctx.PEPT = EPTP.AsUInt64;

			_invept(INV_SINGLE_CONTEXT, &ctx);
		}

		return true;
	}

	return false;
}

#pragma code_seg("PAGE")
NTSTATUS EptHookManager::AddHook(const EptHookRecord& record)
{
	PAGED_CODE();

	auto processor = [&record, this](UINT32 cpuIdx) -> NTSTATUS
		{
			return AddHookInSignleCore(record, cpuIdx);
		};

	auto rollbacker = [&record, this](UINT32 cpuIdx) -> NTSTATUS
		{
			return RemoveHookInSignleCore(record.pOriginVirtAddr, cpuIdx);
		};

	NTSTATUS status = RunOnEachCore(0, KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS), processor);

	if (!NT_SUCCESS(status))
		RunOnEachCore(0, KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS), rollbacker);

	return NT_SUCCESS(status) ? status : STATUS_UNSUCCESSFUL;
}

#pragma code_seg("PAGE")
NTSTATUS EptHookManager::RemoveHook(PVOID pHookOriginVirtAddr)
{
	PAGED_CODE();

	auto processor = [pHookOriginVirtAddr, this](UINT32 cpuIdx) -> NTSTATUS
		{
			return RemoveHookInSignleCore(pHookOriginVirtAddr, cpuIdx);
		};

	NTSTATUS status = RunOnEachCore(0, KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS), processor);

	return status;
}

#pragma code_seg("PAGE")
NTSTATUS EptHookManager::Init()
{
	PAGED_CODE();

	cpuCnt = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);

	//hookData.SetCapacity(cpuCnt);
	for (SIZE_T cnt = 0; cnt < cpuCnt; ++cnt)
		hookData.EmplaceBack(static_cast<EptHookData&&>(EptHookData()));

	//构建内置页表
	NTSTATUS status = pageTableManager1.Init();

	if (!NT_SUCCESS(status))
		return status;

	status = pageTableManager2.Init();

	if (!NT_SUCCESS(status))
		return status;

	return STATUS_SUCCESS;
}

#pragma code_seg("PAGE")
void EptHookManager::Deinit()
{
	PAGED_CODE();

	for (SIZE_T idx1 = 0; idx1 < hookData.Length(); ++idx1)
	{
		//释放EPT HOOK 内存
		for (SIZE_TYPE idx2 = 0; idx2 < hookData[idx1].swapPageRecord.Length(); ++idx2)
			FreeExecutableNonPagedMem(hookData[idx1].swapPageRecord[idx2].pSwapVirtAddr, HOOK_TAG);
	}

	hookData.Clear();

	//析构内置EPT页表
	pageTableManager1.Deinit();

	pageTableManager2.Deinit();

	//清空成员
	cpuCnt = 0;
}


#pragma code_seg()
PVOID FunctionCallerManager::AllocFunctionCallerForHook(PVOID pFunction)
{
	constexpr unsigned char jmpOpCodeTemplate[] = { 0xff, 0x25, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	constexpr SIZE_TYPE jmpAddressOffset = 6;

	static bool isXedInited = false;

	//如果xed未初始化，初始化xed
	if (!isXedInited) {
		xed_tables_init();
		isXedInited = true;
	}

	//计算旧函数的第一条指令的长度
	xed_decoded_inst_t xedd;
	xed_state_t dstate = {};

	dstate.mmode = XED_MACHINE_MODE_LONG_64;

	xed_decoded_inst_zero_set_mode(&xedd, &dstate);

	xed_error_enum_t result = xed_ild_decode(&xedd, (unsigned char*)pFunction, XED_MAX_INSTRUCTION_BYTES);

	if (result != XED_ERROR_NONE)
		return NULL;

	unsigned int length = xed_decoded_inst_get_length(&xedd);

	//构造用于hook中调用旧函数的指令块
	PVOID pFunctionCaller = AllocExecutableNonPagedMem(length + sizeof jmpOpCodeTemplate, HOOK_TAG);

	if (pFunctionCaller == NULL)
		return NULL;

	RtlCopyMemory(pFunctionCaller, pFunction, length);
	RtlCopyMemory((PCHAR)pFunctionCaller + length, jmpOpCodeTemplate, sizeof jmpOpCodeTemplate);

	PTR_TYPE* pJmpAddress = (PTR_TYPE*)((PCHAR)pFunctionCaller + length + jmpAddressOffset);

	*pJmpAddress = ((PTR_TYPE)pFunction + length);

	return pFunctionCaller;
}

#pragma code_seg()
void FunctionCallerManager::FreeFunctionCallerForHook(PVOID pFunctionCaller)
{
	FreeExecutableNonPagedMem(pFunctionCaller, HOOK_TAG);
}

#pragma code_seg()
SIZE_TYPE FunctionCallerManager::FindFunctionCallerItemBySourceFunction(PVOID pSourceFunction)
{
	SIZE_TYPE callerCnt = functionCallerItems.Length();

	for (SIZE_TYPE idx = 0; idx < callerCnt; ++idx)
	{
		if (pSourceFunction == functionCallerItems[idx].pSourceFunction)
			return idx;
	}

	return INVALID_INDEX;
}

#pragma code_seg()
void FunctionCallerManager::Deinit()
{
	SIZE_TYPE callerCnt = functionCallerItems.Length();

	for (SIZE_TYPE idx = 0; idx < callerCnt; ++idx)
		FreeFunctionCallerForHook(functionCallerItems[idx].pFunctionCaller);

	functionCallerItems.Clear();
}

#pragma code_seg()
PVOID FunctionCallerManager::GetFunctionCaller(PVOID pSourceFunction)
{
	PVOID result = NULL;

	//查找有没有已经分配的Caller内存块
	SIZE_TYPE idx = FindFunctionCallerItemBySourceFunction(pSourceFunction);

	//有则返回，无则创建再返回
	if (idx != INVALID_INDEX)
	{
		result = functionCallerItems[idx].pFunctionCaller;
	}
	else
	{
		PVOID pNewFunctionCaller = AllocFunctionCallerForHook(pSourceFunction);

		if (pNewFunctionCaller != NULL)
		{
			FunctionCallerItem newItem = {};
			newItem.pFunctionCaller = pNewFunctionCaller;
			newItem.pSourceFunction = pSourceFunction;

			functionCallerItems.PushBack(newItem);

			result = pNewFunctionCaller;
		}
	}

	return result;
}

#pragma code_seg()
void FunctionCallerManager::RemoveFunctionCaller(PVOID pSourceFunction)
{
	//查找有没有已经分配的Caller内存块，有则删除记录并释放内存块
	SIZE_TYPE idx = FindFunctionCallerItemBySourceFunction(pSourceFunction);

	if (idx != INVALID_INDEX)
	{
		FreeFunctionCallerForHook(functionCallerItems[idx].pFunctionCaller);
		functionCallerItems.Remove(idx);
	}
}
