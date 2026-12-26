#include "vcpu.hpp"
#include <boot_info.hpp>
#include <vector.hpp>
#include <intrin.h>

namespace
{
	std::uint32_t curr_cpu_id_gs_off = 0;
	cstd::vector<vcpu> vcpus;
}

void vcpu::init(const boot_info& bi)
{
	curr_cpu_id_gs_off = bi.curr_cpu_id_gs_off;
	constexpr std::size_t fallback_cpu_count = 256;
	vcpus.resize(bi.cpu_count != 0 ? bi.cpu_count : fallback_cpu_count);
}

std::size_t vcpu::count()
{
	return vcpus.size();
}

std::size_t vcpu::curr_id()
{
	return __readgsdword(curr_cpu_id_gs_off);
}

bool vcpu::is_bsp()
{
	constexpr std::size_t bsp_id = 0;

	return curr_id() == bsp_id;
}

vcpu& vcpu::curr()
{
	const auto id = curr_id();
	if (id >= vcpus.size())
	{
		static vcpu fallback;
		return fallback;
	}

	return vcpus[id];
}

vcpu& vcpu::get(const std::size_t id)
{
	return vcpus[id];
}
