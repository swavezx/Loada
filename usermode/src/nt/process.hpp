#pragma once
#include "process_offsets.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// GetProcessPidByname, GetProcessBaseByname resolve through usermode Win32/NT APIs.
// GetProcessBase, GetModuleBase, GetProcessInfo and FindProcessByName walk guest
// process memory via hypercall.
namespace nt::process
{
	constexpr std::size_t eprocess_image_file_name_length = 15;

	struct process_info
	{
		std::uint32_t pid = 0;
		std::uintptr_t eprocess = 0;
		std::uint64_t cr3 = 0;
		std::uint64_t read_cr3 = 0;
		std::uintptr_t peb = 0;
		std::uintptr_t base = 0;
		std::string image_name;

		explicit operator bool() const noexcept
		{
			return pid != 0 && cr3 != 0 && peb != 0;
		}
	};

	std::uint32_t GetProcessPidByname(std::string_view name) noexcept;
	std::uintptr_t GetProcessBaseByname(std::string_view name) noexcept;
	std::uintptr_t GetProcessBase(std::uint32_t pid) noexcept;
	std::uintptr_t GetModuleBase(std::uint32_t pid, std::string_view module_name) noexcept;

	// Target identity and address-space roots, resolved from the guest EPROCESS
	// list through hypercalls. Both return std::nullopt when hyper-reV offsets are
	// unavailable or the process is not found.
	std::optional<process_info> GetProcessInfo(std::uint32_t pid) noexcept;
	std::optional<process_info> FindProcessByName(std::string_view name) noexcept;
}
