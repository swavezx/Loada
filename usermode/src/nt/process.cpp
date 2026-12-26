#include "process.hpp"
#include "pdb.hpp"
#include "query.hpp"
#include "../hypercall/hypercall.hpp"
#include "../sys/kernel.hpp"
#include "../util/log.hpp"

#define NOMINMAX
#include <Windows.h>
#include <winternl.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>

static_assert(offsetof(SYSTEM_PROCESS_INFORMATION, ImageName) == 0x38);
static_assert(offsetof(SYSTEM_PROCESS_INFORMATION, UniqueProcessId) == 0x50);
static_assert(sizeof(SYSTEM_PROCESS_INFORMATION) == 0x100);

namespace
{
	constexpr std::uint64_t min_kernel_va = 0xFFFF800000000000ULL;
	constexpr std::size_t max_processes = 4096;
	constexpr std::size_t max_modules = 4096;
	constexpr std::size_t max_name_bytes = 512;
#if defined(_WIN64)
	// [abi offset 0x10 | Windows x64 PEB | ImageBaseAddress | fixed ABI]
	constexpr std::uintptr_t peb_image_base_address_offset = 0x10;
#else
	// [abi offset 0x08 | Windows x86 PEB | ImageBaseAddress | fixed ABI]
	constexpr std::uintptr_t peb_image_base_address_offset = 0x08;
#endif

	struct unique_handle
	{
		explicit unique_handle(const HANDLE handle) noexcept : handle_(handle) {}
		~unique_handle()
		{
			if (handle_ != nullptr)
				CloseHandle(handle_);
		}

		unique_handle(const unique_handle&) = delete;
		unique_handle& operator=(const unique_handle&) = delete;

		[[nodiscard]] HANDLE get() const noexcept { return handle_; }
		explicit operator bool() const noexcept { return handle_ != nullptr; }

	private:
		HANDLE handle_ = nullptr;
	};

	enum class walk_result
	{
		not_found,
		found,
		error,
	};

	struct process_entry
	{
		std::uintptr_t eprocess = 0;
		std::uint32_t pid = 0;
		std::uint64_t read_cr3 = 0;
		std::uint64_t dir_base = 0;
		std::uintptr_t peb = 0;
	};

	std::mutex resolve_mutex;

	void ensure_resolved() noexcept
	{
		if (nt::process::config::valid(nt::process::config::feature::inject))
			return;

		// Resolve lazily, but do not latch a failure: a transient paged-out
		// read of ntoskrnl's CodeView record must not disable process lookup
		// for the rest of the session. resolve() is idempotent and returns
		// early once the config is valid, so retrying on the next command is
		// free once it has succeeded.
		const std::lock_guard<std::mutex> lock(resolve_mutex);
		if (nt::process::config::valid(nt::process::config::feature::inject))
			return;

		nt::process::pdb::resolve();
	}

	bool gate(const nt::process::config::feature f, const char* const api) noexcept
	{
		ensure_resolved();

		if (nt::process::config::valid(f))
			return true;

		LOG_ERR("{} disabled: process_offsets.hpp config unset ({})",
		        api, nt::process::config::name(f));
		return false;
	}

	bool canonical_va(const std::uintptr_t va) noexcept
	{
		const auto sign = static_cast<std::int64_t>(va) >> 47;
		return sign == 0 || sign == -1;
	}

	bool kernel_va(const std::uintptr_t va) noexcept
	{
		return va >= min_kernel_va;
	}

	bool read_bytes(const std::uint64_t cr3, const std::uintptr_t va,
	                void* const out, const std::size_t size) noexcept
	{
		const auto self_cr3 = sys::kern::curr_cr3;
		if (size == 0 || self_cr3 == 0 || cr3 == 0 || !canonical_va(va)
			|| size > std::numeric_limits<std::uintptr_t>::max() - va)
			return false;

		return hc::virt_copy(cr3, va, self_cr3,
		                     reinterpret_cast<std::uintptr_t>(out), size);
	}

	template <class T>
	bool read(const std::uint64_t cr3, const std::uintptr_t va, T& out) noexcept
	{
		return read_bytes(cr3, va, &out, sizeof(T));
	}

	std::uint64_t read_u64(const std::uint64_t cr3, const std::uintptr_t va) noexcept
	{
		std::uint64_t v = 0;
		return read(cr3, va, v) ? v : 0;
	}

	std::string_view file_part(const std::string_view s) noexcept
	{
		const auto pos = s.find_last_of("\\/");
		return pos == std::string_view::npos ? s : s.substr(pos + 1);
	}

	bool iequal_ascii(const std::string_view a, const std::string_view b) noexcept
	{
		if (a.size() != b.size())
			return false;

		for (std::size_t i = 0; i < a.size(); ++i)
		{
			const auto ca = static_cast<unsigned char>(a[i]);
			const auto cb = static_cast<unsigned char>(b[i]);
			const auto la = ca >= 'A' && ca <= 'Z' ? ca + 32 : ca;
			const auto lb = cb >= 'A' && cb <= 'Z' ? cb + 32 : cb;

			if (la != lb)
				return false;
		}

		return true;
	}

	std::optional<std::uint32_t> usermode_pid(const std::string_view name) noexcept
	{
		const auto target = file_part(name);
		if (target.empty())
			return std::nullopt;

		const auto buf = nt::query_system_info(nt::system_process_information_class);
		if (buf.size() < sizeof(SYSTEM_PROCESS_INFORMATION))
			return std::nullopt;

		const auto base = reinterpret_cast<std::uintptr_t>(buf.data());
		const auto end = base + buf.size();
		std::size_t offset = 0;

		for (std::size_t i = 0; i < max_processes; ++i)
		{
			if (offset > buf.size()
				|| buf.size() - offset < sizeof(SYSTEM_PROCESS_INFORMATION))
				break;

			SYSTEM_PROCESS_INFORMATION info{};
			std::memcpy(&info, buf.data() + offset, sizeof(info));

			const auto length = static_cast<std::size_t>(info.ImageName.Length);
			const auto buffer = reinterpret_cast<std::uintptr_t>(info.ImageName.Buffer);

			if (length != 0 && (length & 1) == 0 && length <= max_name_bytes
				&& buffer >= base && buffer <= end && length <= end - buffer)
			{
				const auto* const raw = reinterpret_cast<const std::uint8_t*>(buffer);
				std::string ascii;
				ascii.reserve(length / 2);
				bool ascii_only = true;

				for (std::size_t j = 0; j < length; j += 2)
				{
					const auto lo = raw[j];
					const auto hi = raw[j + 1];

					if (hi != 0 || lo == 0 || lo > 0x7F)
					{
						ascii_only = false;
						break;
					}

					ascii.push_back(static_cast<char>(lo));
				}

				if (ascii_only && iequal_ascii(file_part(ascii), target))
					return static_cast<std::uint32_t>(
						reinterpret_cast<std::uintptr_t>(info.UniqueProcessId));
			}

			const auto next = static_cast<std::size_t>(info.NextEntryOffset);
			if (next == 0 || next > buf.size() - offset)
				break;
			offset += next;
		}

		return std::nullopt;
	}

	std::uintptr_t usermode_image_base(const std::uint32_t pid) noexcept
	{
		if (pid == 0)
			return 0;

		const unique_handle process{ OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
		                                          FALSE, static_cast<DWORD>(pid)) };
		if (!process)
			return 0;

		PROCESS_BASIC_INFORMATION basic{};
		if (NtQueryInformationProcess(process.get(), ProcessBasicInformation,
		                              &basic, sizeof(basic), nullptr) < 0
			|| basic.PebBaseAddress == nullptr)
			return 0;

		std::uintptr_t base = 0;
		SIZE_T read = 0;
		const auto address = reinterpret_cast<LPCVOID>(
			reinterpret_cast<std::uintptr_t>(basic.PebBaseAddress)
			+ peb_image_base_address_offset);

		if (!ReadProcessMemory(process.get(), address, &base, sizeof(base), &read)
			|| read != sizeof(base))
			return 0;

		return base;
	}

	bool resolve_head(std::uintptr_t& head) noexcept
	{
		const auto nt = sys::kern::nt();
		if (nt == sys::kern::modules_list.end() || nt->second.size == 0)
			return false;

		const auto rva = *nt::process::config::ps_active_process_head_rva;
		if (rva >= nt->second.size)
			return false;

		head = static_cast<std::uintptr_t>(
			nt->second.base + static_cast<std::uintptr_t>(rva));
		return kernel_va(head);
	}

	template <class Pred>
	walk_result find_process(Pred&& pred, process_entry& out) noexcept
	{
		using namespace nt::process::config;

		std::uintptr_t head = 0;
		if (!resolve_head(head))
			return walk_result::error;

		const auto read_cr3 = sys::kern::curr_cr3;
		if (read_cr3 == 0)
			return walk_result::error;

		const auto links = static_cast<std::uintptr_t>(*eprocess_active_process_links);
		if (links < list_entry_flink_offset)
			return walk_result::error;

		const auto head_flink = static_cast<std::uintptr_t>(
			read_u64(read_cr3, head + list_entry_flink_offset));
		if (head_flink == 0 || !kernel_va(head_flink))
			return walk_result::error;

		std::unordered_set<std::uintptr_t> seen;
		std::uintptr_t link = head_flink;

		for (std::size_t i = 0; i < max_processes; ++i)
		{
			if (link == head)
				return walk_result::not_found;

			if (!kernel_va(link) || link < links || !seen.insert(link).second)
				return walk_result::error;

			process_entry e{};
			e.eprocess = link - links;
			e.read_cr3 = read_cr3;

			if (!read(read_cr3, e.eprocess + *eprocess_unique_process_id, e.pid))
				return walk_result::error;

			if (!read(read_cr3, e.eprocess + *eprocess_directory_table_base, e.dir_base)
				|| !canonical_va(static_cast<std::uintptr_t>(e.dir_base)))
				return walk_result::error;

			if (eprocess_peb.has_value())
			{
				if (!read(read_cr3, e.eprocess + *eprocess_peb, e.peb)
					|| (e.peb != 0 && !canonical_va(e.peb)))
					return walk_result::error;
			}

			if (pred(e))
			{
				out = e;
				return walk_result::found;
			}

			const auto next = static_cast<std::uintptr_t>(
				read_u64(read_cr3, link + list_entry_flink_offset));
			if (next == 0 || !kernel_va(next))
				return walk_result::error;

			link = next;
		}

		return walk_result::error;
	}

	std::optional<process_entry> find_by_pid(const std::uint32_t pid) noexcept
	{
		process_entry out{};
		const auto r = find_process([pid](const process_entry& e)
		{
			return e.pid == pid;
		}, out);

		return r == walk_result::found ? std::optional<process_entry>(out) : std::nullopt;
	}

	bool read_unicode_ascii(const std::uint64_t cr3, const std::uintptr_t us_va,
	                        std::string& out) noexcept
	{
		using namespace nt::process::config;

		std::uint16_t length = 0;
		std::uintptr_t buffer = 0;

		if (!read(cr3, us_va + unicode_string_length_offset, length))
			return false;
		if (length > max_name_bytes)
			return false;
		if (length == 0)
		{
			out.clear();
			return true;
		}

		if (!read(cr3, us_va + unicode_string_buffer_offset, buffer)
			|| buffer == 0 || !canonical_va(buffer))
			return false;

		std::array<std::uint8_t, max_name_bytes> raw{};
		if (!read_bytes(cr3, buffer, raw.data(), length))
			return false;

		out.clear();
		out.reserve(length / 2);

		for (std::size_t i = 0; i + 1 < length; i += 2)
		{
			const auto lo = raw[i];
			const auto hi = raw[i + 1];

			if (hi != 0 || lo == 0 || lo > 0x7F)
				return false;

			const auto c = static_cast<char>(lo);
			out.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c);
		}

		return true;
	}

	bool read_eprocess_name(const std::uint64_t cr3, const std::uintptr_t eprocess,
	                        std::string& out) noexcept
	{
		std::array<char, nt::process::eprocess_image_file_name_length> raw{};
		if (!read_bytes(cr3,
		                eprocess + static_cast<std::uintptr_t>(*nt::process::config::eprocess_image_file_name),
		                raw.data(), raw.size()))
			return false;

		out.clear();
		for (const auto c : raw)
		{
			if (c == '\0')
				break;
			const auto uc = static_cast<unsigned char>(c);
			if (uc < 0x20 || uc > 0x7E)
				return false;
			out.push_back(c);
		}

		return !out.empty();
	}

	std::string_view strip_exe(const std::string_view name) noexcept
	{
		const auto dot = name.rfind('.');
		return dot == std::string_view::npos ? name : name.substr(0, dot);
	}

	bool process_name_matches(const std::string_view image_name,
	                          const std::string_view target) noexcept
	{
		if (iequal_ascii(image_name, target))
			return true;

		const auto image_stem = strip_exe(image_name);
		const auto target_stem = strip_exe(target);

		if (target.find('.') == std::string_view::npos)
			return iequal_ascii(image_stem, target_stem);

		if (image_name.size() == nt::process::eprocess_image_file_name_length
			&& target.size() > image_name.size()
			&& iequal_ascii(image_name, target.substr(0, image_name.size())))
			return true;

		return false;
	}

	std::optional<nt::process::process_info> make_process_info(const process_entry& e) noexcept
	{
		using namespace nt::process::config;

		if (e.pid == 0 || e.dir_base == 0 || e.peb == 0)
			return std::nullopt;

		nt::process::process_info info{};
		info.pid = e.pid;
		info.eprocess = e.eprocess;
		info.cr3 = e.dir_base;
		info.read_cr3 = e.read_cr3;
		info.peb = e.peb;

		read_eprocess_name(e.read_cr3, e.eprocess, info.image_name);

		if (peb_image_base_address.has_value())
		{
			std::uintptr_t base = 0;
			if (read(e.dir_base, e.peb + *peb_image_base_address, base)
				&& base != 0 && canonical_va(base))
				info.base = base;
		}

		if (info.base == 0 && eprocess_section_base_address.has_value())
		{
			std::uintptr_t base = 0;
			if (read(e.read_cr3, e.eprocess + *eprocess_section_base_address, base))
				info.base = base;
		}

		return info;
	}

	std::uintptr_t module_base(const process_entry& e,
	                           const std::string_view name) noexcept
	{
		using namespace nt::process::config;

		const auto target = file_part(name);
		if (target.empty() || e.dir_base == 0 || e.peb == 0)
			return 0;

		const auto ldr = static_cast<std::uintptr_t>(
			read_u64(e.dir_base, e.peb + *peb_ldr_data));
		if (ldr == 0 || !canonical_va(ldr))
			return 0;

		const auto head = ldr
			+ static_cast<std::uintptr_t>(*peb_ldr_in_load_order_list_head)
			+ static_cast<std::uintptr_t>(list_entry_flink_offset);
		const auto links = static_cast<std::uintptr_t>(*ldr_in_load_order_links);
		if (links < list_entry_flink_offset)
			return 0;

		std::uintptr_t link = static_cast<std::uintptr_t>(read_u64(e.dir_base, head));
		if (link == 0 || !canonical_va(link))
			return 0;

		std::unordered_set<std::uintptr_t> seen;

		for (std::size_t i = 0; i < max_modules; ++i)
		{
			if (link == head)
				return 0;

			if (!canonical_va(link) || link < links || !seen.insert(link).second)
				return 0;

			const auto entry = link - links;
			std::string dll_name;

			if (read_unicode_ascii(e.dir_base, entry + *ldr_base_dll_name, dll_name)
				&& iequal_ascii(dll_name, target))
			{
				std::uintptr_t base = 0;
				return read(e.dir_base, entry + *ldr_dll_base, base) ? base : 0;
			}

			link = static_cast<std::uintptr_t>(
				read_u64(e.dir_base, link + list_entry_flink_offset));
			if (link == 0)
				return 0;
		}

		return 0;
	}
}

std::uint32_t nt::process::GetProcessPidByname(const std::string_view name) noexcept
{
	const auto pid = usermode_pid(name);
	return pid ? *pid : 0;
}

std::uintptr_t nt::process::GetProcessBaseByname(const std::string_view name) noexcept
{
	const auto pid = usermode_pid(name);
	return pid ? usermode_image_base(*pid) : 0;
}

std::uintptr_t nt::process::GetProcessBase(const std::uint32_t pid) noexcept
{
	if (!gate(config::feature::process_base, "GetProcessBase") || pid == 0)
		return 0;

	const auto found = find_by_pid(pid);
	if (!found)
		return 0;

	if (config::peb_image_base_address.has_value()
		&& config::eprocess_peb.has_value()
		&& found->dir_base != 0 && found->peb != 0)
	{
		std::uintptr_t base = 0;

		if (read(found->dir_base, found->peb + *config::peb_image_base_address, base)
			&& base != 0)
			return base;
	}

	if (config::eprocess_section_base_address.has_value())
	{
		std::uintptr_t base = 0;

		if (read(found->read_cr3,
		         found->eprocess + *config::eprocess_section_base_address, base))
			return base;
	}

	return 0;
}

std::uintptr_t nt::process::GetModuleBase(const std::uint32_t pid,
                                          const std::string_view module_name) noexcept
{
	if (!gate(config::feature::module_base, "GetModuleBase") || pid == 0)
		return 0;

	const auto found = find_by_pid(pid);
	if (!found)
		return 0;

	return module_base(*found, module_name);
}

std::optional<nt::process::process_info> nt::process::GetProcessInfo(const std::uint32_t pid) noexcept
{
	if (!gate(config::feature::inject, "GetProcessInfo") || pid == 0)
		return std::nullopt;

	const auto found = find_by_pid(pid);
	if (!found)
		return std::nullopt;

	return make_process_info(*found);
}

std::optional<nt::process::process_info> nt::process::FindProcessByName(const std::string_view name) noexcept
{
	if (!gate(config::feature::inject, "FindProcessByName"))
		return std::nullopt;

	const auto target = file_part(name);
	if (target.empty())
		return std::nullopt;

	process_entry found{};
	const auto r = find_process([&](const process_entry& e)
	{
		std::string image_name;
		return e.pid != 0 && e.peb != 0
			&& read_eprocess_name(e.read_cr3, e.eprocess, image_name)
			&& process_name_matches(image_name, target);
	}, found);

	if (r != walk_result::found)
		return std::nullopt;

	return make_process_info(found);
}
