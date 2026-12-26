#pragma once
#include "../../../arch/defs.hpp"

namespace slat::cr3
{
	[[nodiscard]] bool deep_copy(const slat_entry* src_pml4, slat_entry* dest_pml4) noexcept;
}
