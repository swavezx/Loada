#pragma once
#include <cstddef>

#include "file.hpp"
#include "obj.hpp"
#include "status.hpp"

namespace efi
{
	inline file boot_partition;

	inline handle boot_device = nullptr;

	inline void* curr_phys_base = nullptr;
	inline std::uint64_t curr_img_size = 0;

	inline std::size_t cpu_count = 0;

	status find_boot_info() noexcept;
}
