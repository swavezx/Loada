#include "pdb.hpp"
#include "process_offsets.hpp"
#include "../hypercall/hypercall.hpp"
#include "../sys/kernel.hpp"
#include "../util/log.hpp"

#include <Windows.h>
#include <MemPDB/MemPDB.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace
{
	struct cv_record
	{
		std::string pdb_name;
		std::string guid_hex;
		std::string age_hex;
	};

	bool read_kernel(void* const dest, const std::uintptr_t va,
	                 const std::size_t size) noexcept
	{
		const auto cr3 = sys::kern::curr_cr3;
		if (size == 0 || cr3 == 0)
			return false;

		// ntoskrnl's header, debug directory and CodeView record sit in pageable
		// memory; a single untranslatable page would otherwise fail the whole PDB
		// resolve and disable process lookup. Reads are idempotent, so retry with
		// a short backoff to ride out a transient page-out.
		const auto local = reinterpret_cast<std::uintptr_t>(dest);
		for (int attempt = 0; attempt < 6; ++attempt)
		{
			if (hc::virt_copy(cr3, va, cr3, local, size))
				return true;
			if (attempt < 5)
				Sleep(1);
		}
		return false;
	}

	std::uint64_t read_kernel_u64(const std::uintptr_t va) noexcept
	{
		std::uint64_t v = 0;
		return read_kernel(&v, va, sizeof(v)) ? v : 0;
	}

	bool kernel_va(const std::uintptr_t va) noexcept
	{
		return va >= 0xFFFF800000000000ULL;
	}

	std::uint64_t load_u64(const std::uint8_t* const p) noexcept
	{
		std::uint64_t v = 0;
		std::memcpy(&v, p, sizeof(v));
		return v;
	}

	char lower_char(const char c) noexcept
	{
		return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
	}

	bool iequals(const std::string_view a, const std::string_view b) noexcept
	{
		if (a.size() != b.size())
			return false;
		for (std::size_t i = 0; i < a.size(); ++i)
		{
			if (lower_char(a[i]) != lower_char(b[i]))
				return false;
		}
		return true;
	}

	bool plausible_process_node(const std::uintptr_t eprocess) noexcept
	{
		using namespace nt::process::config;

		if (!kernel_va(eprocess)
			|| !eprocess_unique_process_id.has_value()
			|| !eprocess_directory_table_base.has_value()
			|| !eprocess_image_file_name.has_value())
			return false;

		std::uint32_t pid = 0;
		std::uint64_t dir_base = 0;
		std::array<char, 15> name{};

		if (!read_kernel(&pid, eprocess + *eprocess_unique_process_id, sizeof(pid))
			|| !read_kernel(&dir_base, eprocess + *eprocess_directory_table_base, sizeof(dir_base))
			|| !read_kernel(name.data(), eprocess + *eprocess_image_file_name, name.size()))
			return false;

		// The System process (PID 4) has Peb == 0; do not require it here.
		if (pid == 0 || pid >= (1u << 24) || dir_base == 0)
			return false;

		bool printable = false;
		for (const auto c : name)
		{
			if (c == '\0')
				break;
			const auto uc = static_cast<unsigned char>(c);
			if (uc < 0x20)
				return false;
			printable = true;
		}

		return printable;
	}

	bool validate_process_list(const std::uintptr_t head_flink,
	                           const std::uintptr_t head) noexcept
	{
		using namespace nt::process::config;

		const auto links = static_cast<std::uintptr_t>(*eprocess_active_process_links);
		if (head_flink < links)
			return false;

		std::unordered_set<std::uintptr_t> seen;
		std::uintptr_t link = head_flink;

		for (std::size_t i = 0; i < 4096; ++i)
		{
			if (link == head)
				return i > 0;

			if (!kernel_va(link) || link < links || !seen.insert(link).second)
				return false;

			if (!plausible_process_node(link - links))
				return false;

			const auto next = static_cast<std::uintptr_t>(
				read_kernel_u64(link + list_entry_flink_offset));
			if (!kernel_va(next))
				return false;

			link = next;
		}

		return false;
	}

	// Public ntoskrnl PDBs omit PsActiveProcessHead. Locate its LIST_ENTRY inside
	// the ntoskrnl image by matching circular Flink/Blink back-pointers and validating
	// the whole EPROCESS chain with PDB-derived offsets.
	std::optional<std::uint64_t> find_active_process_head(
		const std::uintptr_t base, const std::uint32_t image_size,
		std::size_t* const candidates = nullptr) noexcept
	{
		using namespace nt::process::config;

		if (candidates)
			*candidates = 0;

		const auto links = static_cast<std::uintptr_t>(*eprocess_active_process_links);
		std::vector<std::uint8_t> chunk(0x10000);

		auto scan_chunk = [&](const std::uintptr_t chunk_va,
		                      const std::size_t len) -> std::optional<std::uint64_t>
		{
			for (std::size_t i = 0; i + 16 <= len; i += 8)
			{
				const auto f = static_cast<std::uintptr_t>(load_u64(chunk.data() + i));
				const auto b = static_cast<std::uintptr_t>(load_u64(chunk.data() + i + 8));
				const auto cand = chunk_va + static_cast<std::uintptr_t>(i);

				if (!kernel_va(f) || !kernel_va(b) || f < links || b < links)
					continue;

				const auto first = f - links;
				const auto last = b - links;
				if (!kernel_va(first) || !kernel_va(last) || f == cand || b == cand)
					continue;

				const auto first_blink = static_cast<std::uintptr_t>(
					read_kernel_u64(f + list_entry_flink_offset + 8));
				if (first_blink != cand)
					continue;

				const auto last_flink = static_cast<std::uintptr_t>(
					read_kernel_u64(b + list_entry_flink_offset));
				if (last_flink != cand)
					continue;

				if (candidates)
					++*candidates;

				if (validate_process_list(f, cand))
					return static_cast<std::uint64_t>(cand - base);
			}

			return std::nullopt;
		};

		for (std::uint64_t pos = 0; pos + 16 <= image_size; pos += chunk.size())
		{
			const auto len = static_cast<std::size_t>(
				std::min<std::uint64_t>(chunk.size(), image_size - pos));
			const auto chunk_va = base + static_cast<std::uintptr_t>(pos);

			if (read_kernel(chunk.data(), chunk_va, len))
			{
				if (const auto found = scan_chunk(chunk_va, len))
					return found;
				continue;
			}

			// One unmapped page must not discard the surrounding 64 KiB.
			for (std::uint64_t sub = 0; sub < len; sub += 0x1000)
			{
				const auto sub_len = static_cast<std::size_t>(
					std::min<std::uint64_t>(0x1000, len - sub));
				if (sub_len < 16)
					break;

				const auto sub_va = chunk_va + static_cast<std::uintptr_t>(sub);
				if (!read_kernel(chunk.data(), sub_va, sub_len))
					continue;

				if (const auto found = scan_chunk(sub_va, sub_len))
					return found;
			}
		}

		return std::nullopt;
	}

	std::optional<cv_record> read_codeview(const std::uintptr_t base,
	                                       const std::uint32_t image_size) noexcept
	{
		IMAGE_DOS_HEADER dos{};
		if (!read_kernel(&dos, base, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
			return std::nullopt;

		if (dos.e_lfanew <= 0
			|| static_cast<std::uint64_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > image_size)
			return std::nullopt;

		IMAGE_NT_HEADERS64 nt{};
		if (!read_kernel(&nt, base + dos.e_lfanew, sizeof(nt))
			|| nt.Signature != IMAGE_NT_SIGNATURE
			|| nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC
			|| nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_DEBUG)
			return std::nullopt;

		const auto& dbg = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
		if (dbg.VirtualAddress == 0 || dbg.Size < sizeof(IMAGE_DEBUG_DIRECTORY))
			return std::nullopt;

		const auto count = dbg.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
		if (count > 64)
			return std::nullopt;

		std::vector<IMAGE_DEBUG_DIRECTORY> entries(count);
		if (!read_kernel(entries.data(), base + dbg.VirtualAddress,
		                 count * sizeof(IMAGE_DEBUG_DIRECTORY)))
			return std::nullopt;

		struct cv_header
		{
			std::uint32_t signature;
			GUID guid;
			std::uint32_t age;
		};
		static_assert(sizeof(cv_header) == 24);

		for (const auto& e : entries)
		{
			if (e.Type != IMAGE_DEBUG_TYPE_CODEVIEW
				|| e.AddressOfRawData == 0
				|| e.AddressOfRawData >= image_size)
				continue;

			std::array<char, 512> raw{};
			const auto avail = static_cast<std::size_t>(
				std::min<std::uint64_t>(raw.size(), image_size - e.AddressOfRawData));
			if (!read_kernel(raw.data(), base + e.AddressOfRawData, avail))
				continue;

			cv_header cv{};
			std::memcpy(&cv, raw.data(), sizeof(cv));
			if (cv.signature != 0x53445352) // 'RSDS'
				continue;

			std::string pdb_name;
			for (std::size_t i = sizeof(cv); i < avail && raw[i] != '\0'; ++i)
				pdb_name.push_back(raw[i]);

			const auto slash = pdb_name.find_last_of("\\/");
			if (slash != std::string::npos)
				pdb_name = pdb_name.substr(slash + 1);
			if (pdb_name.empty())
				continue;

			cv_record r{};
			r.pdb_name = std::move(pdb_name);
			r.guid_hex = std::format("{:08X}{:04X}{:04X}",
			                        cv.guid.Data1, cv.guid.Data2, cv.guid.Data3);
			for (const auto b : cv.guid.Data4)
				r.guid_hex += std::format("{:02X}", b);
			r.age_hex = std::format("{:X}", cv.age);
			return r;
		}

		return std::nullopt;
	}

	std::optional<std::uint64_t> symbol_rva(const MemPDB::PDB& pdb,
	                                        const char* const name,
	                                        const std::uint32_t image_size) noexcept
	{
		if (const auto g = pdb.TryResolveGlobal(name))
		{
			if (g->RVA != 0 && g->RVA < image_size)
				return static_cast<std::uint64_t>(g->RVA);
		}
		if (const auto f = pdb.TryResolveFunction(name))
		{
			if (f->RVA != 0 && f->RVA < image_size)
				return static_cast<std::uint64_t>(f->RVA);
		}
		return std::nullopt;
	}

	std::string normalize_type_name(std::string_view name)
	{
		auto trim = [](std::string_view& s) noexcept
		{
			while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
				s.remove_prefix(1);
			while (!s.empty() && (s.back() == ' ' || s.back() == '\t'))
				s.remove_suffix(1);
		};

		trim(name);
		for (const std::string_view prefix : { "const ", "volatile ", "struct ", "union ", "class " })
		{
			if (name.size() > prefix.size() && name.starts_with(prefix))
			{
				name.remove_prefix(prefix.size());
				break;
			}
		}
		while (!name.empty() && (name.back() == '*' || name.back() == '&'))
			name.remove_suffix(1);
		trim(name);
		return std::string(name);
	}

	std::optional<std::uint64_t> get_member_offset(const MemPDB::PDB& pdb,
	                                               const std::string_view type_name,
	                                               const std::string_view path) noexcept
	{
		auto udt = pdb.TryResolveStruct(std::string(type_name));
		if (!udt)
			return std::nullopt;

		std::uint64_t total = 0;
		std::size_t start = 0;

		while (true)
		{
			const auto dot = path.find('.', start);
			const auto segment = path.substr(start, dot == std::string_view::npos
			                                         ? std::string_view::npos
			                                         : dot - start);

			const MemPDB::Field* found = nullptr;
			for (const auto& f : udt->Fields)
			{
				if (iequals(f.Name, segment))
				{
					found = &f;
					break;
				}
			}
			if (!found)
				return std::nullopt;

			total += static_cast<std::uint64_t>(found->Offset);

			if (dot == std::string_view::npos)
				return total;

			const auto next_name = normalize_type_name(found->TypeName);
			if (next_name.empty())
				return std::nullopt;

			udt = pdb.TryResolveStruct(next_name);
			if (!udt)
				return std::nullopt;

			start = dot + 1;
		}
	}

	void fill(std::optional<std::uint64_t>& field,
	          const std::optional<std::uint64_t>& value) noexcept
	{
		if (!field.has_value() && value.has_value())
			field = value;
	}
}

void nt::process::pdb::resolve() noexcept
{
	using namespace nt::process::config;

	if (valid(feature::inject))
		return;

	const auto nt = sys::kern::nt();
	if (nt == sys::kern::modules_list.end() || nt->second.base == 0 || nt->second.size == 0)
	{
		LOG_ERR("pdb: ntoskrnl.exe module unavailable");
		return;
	}

	const auto image_size = nt->second.size;
	const auto cv = read_codeview(nt->second.base, image_size);
	if (!cv)
	{
		LOG_ERR("pdb: CodeView record not found in ntoskrnl.exe");
		return;
	}

	try
	{
		MemPDB::Config cfg;
		MemPDB::ParseOptions opt;
		opt.ResolveFunctions = true;
		opt.ResolveSizes = false;
		opt.ResolveArguments = false;
		opt.ResolveGlobals = true;
		opt.ResolveStructs = true;
		opt.InternStrings = true;
		opt.Parallel = true;
		cfg.Options = opt;

		const auto guid_age = cv->guid_hex + cv->age_hex;
		auto pdb = MemPDB::PDB::Parse(cv->pdb_name, guid_age, cfg);

		fill(ps_active_process_head_rva,
		     symbol_rva(pdb, "PsActiveProcessHead", image_size));
		std::size_t head_candidates = 0;
		if (!ps_active_process_head_rva.has_value()
			&& eprocess_active_process_links.has_value()
			&& eprocess_unique_process_id.has_value()
			&& eprocess_directory_table_base.has_value()
			&& eprocess_image_file_name.has_value())
			fill(ps_active_process_head_rva,
			     find_active_process_head(nt->second.base, image_size, &head_candidates));

		fill(eprocess_active_process_links,
		     get_member_offset(pdb, "_EPROCESS", "ActiveProcessLinks"));
		fill(eprocess_unique_process_id,
		     get_member_offset(pdb, "_EPROCESS", "UniqueProcessId"));
		fill(eprocess_image_file_name,
		     get_member_offset(pdb, "_EPROCESS", "ImageFileName"));
		fill(eprocess_directory_table_base,
		     get_member_offset(pdb, "_EPROCESS", "Pcb.DirectoryTableBase"));
		fill(eprocess_peb,
		     get_member_offset(pdb, "_EPROCESS", "Peb"));
		fill(eprocess_section_base_address,
		     get_member_offset(pdb, "_EPROCESS", "SectionBaseAddress"));

		fill(peb_image_base_address,
		     get_member_offset(pdb, "_PEB", "ImageBaseAddress"));
		fill(peb_ldr_data,
		     get_member_offset(pdb, "_PEB", "Ldr"));
		fill(peb_api_set_map,
		     get_member_offset(pdb, "_PEB", "ApiSetMap"));

		fill(peb_ldr_in_load_order_list_head,
		     get_member_offset(pdb, "_PEB_LDR_DATA", "InLoadOrderModuleList"));
		fill(ldr_in_load_order_links,
		     get_member_offset(pdb, "_LDR_DATA_TABLE_ENTRY", "InLoadOrderLinks"));
		fill(ldr_dll_base,
		     get_member_offset(pdb, "_LDR_DATA_TABLE_ENTRY", "DllBase"));
		fill(ldr_size_of_image,
		     get_member_offset(pdb, "_LDR_DATA_TABLE_ENTRY", "SizeOfImage"));
		fill(ldr_base_dll_name,
		     get_member_offset(pdb, "_LDR_DATA_TABLE_ENTRY", "BaseDllName"));

		resolved_build = std::format("ntoskrnl RSDS {}{} (MemPDB)", cv->guid_hex, cv->age_hex);
		resolved_from_pdb = true;

		if (!valid(feature::list))
		{
			std::string missing;
			auto add = [&](const char* const n, const std::optional<std::uint64_t>& v) noexcept
			{
				if (!v.has_value())
				{
					if (!missing.empty())
						missing += ", ";
					missing += n;
				}
			};
			add("ps_active_process_head_rva", ps_active_process_head_rva);
			add("eprocess_active_process_links", eprocess_active_process_links);
			add("eprocess_unique_process_id", eprocess_unique_process_id);
			add("eprocess_image_file_name", eprocess_image_file_name);
			add("eprocess_directory_table_base", eprocess_directory_table_base);
			LOG_ERR("pdb: incomplete symbol set for {} (missing: {}; head candidates: {})",
			        resolved_build, missing, head_candidates);
			return;
		}

		LOG_INFO("pdb: resolved offsets from {}", resolved_build);
	}
	catch (const std::exception& e)
	{
		LOG_ERR("pdb: MemPDB failed for {}_{}{}.pdb: {}",
		        cv->pdb_name, cv->guid_hex, cv->age_hex, e.what());
	}
}
