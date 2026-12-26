#pragma once
#include <cstdint>
#include <intrin.h>

enum class cpu_vendor
{
	unknown,
	intel,
	amd,
};

inline cpu_vendor detect_cpu_vendor() noexcept
{
	int regs[4] = {};

	__cpuid(regs, 0);

	const auto ebx = static_cast<std::uint32_t>(regs[1]);
	const auto ecx = static_cast<std::uint32_t>(regs[2]);
	const auto edx = static_cast<std::uint32_t>(regs[3]);

	if (ebx == 0x756E6547 && ecx == 0x6C65746E && edx == 0x49656E69)
		return cpu_vendor::intel;

	if (ebx == 0x68747541 && ecx == 0x444D4163 && edx == 0x69746E65)
		return cpu_vendor::amd;

	return cpu_vendor::unknown;
}
