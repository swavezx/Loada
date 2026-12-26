#include <boot_info.hpp>

#include "arch/backend.hpp"
#include "core/logs/logs.hpp"
#include "core/vmexit/vmexit.hpp"
#include "core/vmexit/first/first.hpp"
#include "core/mem/alloc/page.hpp"
#include "core/slat/hook/hook.hpp"
#include "core/vcpu/vcpu.hpp"

extern "C" void* entry_point(const boot_info& bi)
{
	if (!arch::init(bi))
		return nullptr;

	mem::page::init(bi);
	vcpu::init(bi);
	vmexit::init(bi);
	vmexit::first::init(bi);
	slat::hook::init(bi);
	logs::init();

	return reinterpret_cast<void*>(&vmexit::detour);
}
