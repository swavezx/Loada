#pragma once
#include "../../../arch/defs.hpp"
#include <ia32.hpp>

namespace slat::cr3
{
	inline ::cr3 hyperv{};
	inline ::cr3 shadow{};

	void init() noexcept;
	void init_shadow() noexcept;
}
