#pragma once
#include "../efi/status.hpp"
#include <cstdint>

struct boot_info;

namespace hva
{
	efi::status load_from_disk();

	std::uint8_t* call_entry_point(const boot_info& bi);
}
