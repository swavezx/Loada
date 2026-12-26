#pragma once
#include "../../../arch/defs.hpp"

#include <cstddef>

struct boot_info;

namespace slat::hook
{
	void init_hide(const boot_info& bi) noexcept;

	bool hide(phys_addr gpa, std::size_t page_count = 1) noexcept;

	bool hide_heap() noexcept;
}
