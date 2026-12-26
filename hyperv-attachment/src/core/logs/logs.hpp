#pragma once
#include <guest_regs.hpp>
#include <ia32.hpp>
#include <log.hpp>
#include <cstddef>
#include <cstdint>

namespace logs
{
	bool init() noexcept;

	void add(const guest_regs& regs) noexcept;

	std::size_t flush(cr3 guest_cr3, std::uintptr_t guest_va,
	                  std::uint16_t count) noexcept;
}
