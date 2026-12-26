#pragma once
#include "cr3.hpp"

namespace slat::cr3
{
	slat_entry* find_split_leaf(::cr3 slat_cr3, phys_addr gpa) noexcept;

	bool merge(::cr3 slat_cr3, phys_addr gpa) noexcept;
}
