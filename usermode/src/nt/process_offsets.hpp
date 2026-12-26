#pragma once
#include <cstdint>
#include <optional>
#include <string>

// Single config block for every build-dependent value used by nt::process.
// Unset is std::nullopt, distinguishable from a real 0 offset.
// Every entry carries: kind | build | source | confirmed live status.
// Manual entries survive a rebuild; nt::process::pdb::resolve() fills only unset
// entries from the running ntoskrnl.exe CodeView record and its matching public PDB.
// Runtime-resolved values are derived, not confirmed live, until checked in the guest.
namespace nt::process::config
{
	// Fixed x64 ABI, not build-dependent.
	// [abi offset 0 | Windows x64 SDK | LIST_ENTRY.Flink | fixed ABI]
	inline constexpr std::uint64_t list_entry_flink_offset = 0;
	// [abi offset 0 | Windows x64 SDK | UNICODE_STRING.Length | fixed ABI]
	inline constexpr std::uint64_t unicode_string_length_offset = 0;
	// [abi offset 8 | Windows x64 SDK | UNICODE_STRING.Buffer | fixed ABI]
	inline constexpr std::uint64_t unicode_string_buffer_offset = 8;

	// [rva unset | build unset | DIA "PsActiveProcessHead", else circular LIST_ENTRY scan of ntoskrnl | derived, not confirmed live]
	inline std::optional<std::uint64_t> ps_active_process_head_rva;

	// [struct offset unset | build unset | WinDbg "dt nt!_EPROCESS ActiveProcessLinks" | not confirmed live]
	inline std::optional<std::uint64_t> eprocess_active_process_links;
	// [struct offset unset | build unset | WinDbg "dt nt!_EPROCESS UniqueProcessId" | not confirmed live]
	inline std::optional<std::uint64_t> eprocess_unique_process_id;
	// [struct offset unset | build unset | WinDbg "dt nt!_EPROCESS ImageFileName" | not confirmed live]
	inline std::optional<std::uint64_t> eprocess_image_file_name;
	// [struct offset unset | build unset | WinDbg "dt nt!_EPROCESS Pcb.DirectoryTableBase" | not confirmed live]
	inline std::optional<std::uint64_t> eprocess_directory_table_base;
	// [struct offset unset | build unset | WinDbg "dt nt!_EPROCESS Peb" | not confirmed live]
	inline std::optional<std::uint64_t> eprocess_peb;
	// [struct offset unset | build unset | WinDbg "dt nt!_EPROCESS SectionBaseAddress" | not confirmed live]
	inline std::optional<std::uint64_t> eprocess_section_base_address;

	// [struct offset unset | build unset | WinDbg "dt nt!_PEB ImageBaseAddress" | not confirmed live]
	inline std::optional<std::uint64_t> peb_image_base_address;
	// [struct offset unset | build unset | WinDbg "dt nt!_PEB Ldr" | not confirmed live]
	inline std::optional<std::uint64_t> peb_ldr_data;
	// [struct offset unset | build unset | WinDbg "dt nt!_PEB ApiSetMap" | not confirmed live]
	inline std::optional<std::uint64_t> peb_api_set_map;

	// [struct offset unset | build unset | WinDbg "dt nt!_PEB_LDR_DATA InLoadOrderModuleList" | not confirmed live]
	inline std::optional<std::uint64_t> peb_ldr_in_load_order_list_head;
	// [struct offset unset | build unset | WinDbg "dt nt!_LDR_DATA_TABLE_ENTRY InLoadOrderLinks" | not confirmed live]
	inline std::optional<std::uint64_t> ldr_in_load_order_links;
	// [struct offset unset | build unset | WinDbg "dt nt!_LDR_DATA_TABLE_ENTRY DllBase" | not confirmed live]
	inline std::optional<std::uint64_t> ldr_dll_base;
	// [struct offset unset | build unset | WinDbg "dt nt!_LDR_DATA_TABLE_ENTRY SizeOfImage" | not confirmed live]
	inline std::optional<std::uint64_t> ldr_size_of_image;
	// [struct offset unset | build unset | WinDbg "dt nt!_LDR_DATA_TABLE_ENTRY BaseDllName" | not confirmed live]
	inline std::optional<std::uint64_t> ldr_base_dll_name;

	// Runtime resolver state, attached to every value filled by pdb::resolve().
	// [runtime state | running ntoskrnl RSDS GUID+Age | msdl.microsoft.com + hypercall CodeView read | derived, not confirmed live]
	inline bool resolved_from_pdb = false;
	inline std::string resolved_build;

	enum class feature
	{
		list,
		process_base,
		module_base,
		api_set,
		inject,
	};

	inline constexpr const char* name(const feature f) noexcept
	{
		switch (f)
		{
		case feature::list:         return "process list";
		case feature::process_base: return "GetProcessBase";
		case feature::module_base:  return "GetModuleBase";
		case feature::api_set:      return "ApiSetMap";
		case feature::inject:       return "Injection";
		}
		return "unknown";
	}

	inline bool valid(const feature f) noexcept
	{
		const bool list = ps_active_process_head_rva.has_value()
			&& eprocess_active_process_links.has_value()
			&& eprocess_unique_process_id.has_value()
			&& eprocess_image_file_name.has_value()
			&& eprocess_directory_table_base.has_value();

		if (f == feature::list)
			return list;

		if (f == feature::process_base)
		{
			const bool peb_path = eprocess_peb.has_value()
				&& peb_image_base_address.has_value();
			return list && (peb_path || eprocess_section_base_address.has_value());
		}

		const bool modules = list
			&& eprocess_peb.has_value()
			&& peb_image_base_address.has_value()
			&& peb_ldr_data.has_value()
			&& peb_ldr_in_load_order_list_head.has_value()
			&& ldr_in_load_order_links.has_value()
			&& ldr_dll_base.has_value()
			&& ldr_size_of_image.has_value()
			&& ldr_base_dll_name.has_value();

		if (f == feature::module_base)
			return modules;

		const bool api_sets = modules && peb_api_set_map.has_value();

		if (f == feature::api_set)
			return api_sets;

		return api_sets;
	}
}
