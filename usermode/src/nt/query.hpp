#pragma once
#include <cstdint>
#include <vector>

namespace nt
{
	constexpr std::uint32_t system_process_information_class = 5;
	constexpr std::uint32_t system_module_information_class = 11;

	// Calls NtQuerySystemInformation with a size probe, allocates, then fills.
	// Retries when the required size grows between probe and query.
	// Returns an empty vector on failure.
	std::vector<std::uint8_t> query_system_info(std::uint32_t info_class) noexcept;
}
