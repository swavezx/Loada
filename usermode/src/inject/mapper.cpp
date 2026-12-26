#include "mapper.hpp"

#include "../arch/arch.hpp"
#include "../hook/encode.hpp"
#include "../hypercall/hypercall.hpp"
#include "../nt/alloc.hpp"
#include "../nt/process.hpp"
#include "../sys/dump.hpp"
#include "../sys/kernel.hpp"
#include "../util/file.hpp"
#include "../util/log.hpp"

#include <pe/image.hpp>

#include <Windows.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace
{
	using std::uint8_t;
	using std::uint16_t;
	using std::uint32_t;
	using std::uint64_t;
	using std::uintptr_t;

	constexpr uint32_t max_image_size = 64u * 1024u * 1024u;
	constexpr std::size_t stub_slot_2 = 0x200; // second stub lives mid-page
	constexpr std::size_t stub_slot_probe = 0x400; // discovery probe lives in a third slot
	constexpr int poll_tries = 2000;            // ~4s at 2ms
	constexpr DWORD poll_sleep_ms = 2;

	// trigger-discovery budget: per-candidate wait window and candidate cap
	constexpr int probe_tries = 10;             // ~20ms per candidate at 2ms
	constexpr DWORD probe_sleep_ms = 2;
	constexpr std::size_t max_probe_cands = 192;

	uint64_t self_cr3() noexcept
	{
		return sys::kern::curr_cr3;
	}

	bool tread(const uint64_t cr3, const uintptr_t va, void* const out, const std::size_t n) noexcept
	{
		return cr3 != 0 && self_cr3() != 0
			&& hc::virt_copy(cr3, va, self_cr3(), reinterpret_cast<uintptr_t>(out), n);
	}

	bool twrite(const uint64_t cr3, const uintptr_t va, const void* const in, const std::size_t n) noexcept
	{
		return cr3 != 0 && self_cr3() != 0
			&& hc::virt_copy(self_cr3(), reinterpret_cast<uintptr_t>(in), cr3, va, n);
	}

	bool twrite_zero(const uint64_t cr3, const uintptr_t va, const std::size_t n) noexcept
	{
		const std::vector<uint8_t> z(n, 0);
		return twrite(cr3, va, z.data(), n);
	}

	constexpr uint32_t round_up(const uint32_t v, const uint32_t a) noexcept
	{
		return (v + (a - 1)) & ~(a - 1);
	}

	// one shadowed target page: execute view = our locked buffer, read view =
	// the original target page. hook_remove on teardown.
	struct page_shadow
	{
		nt::alloc mem;
		uintptr_t gpa = 0;

		page_shadow() noexcept = default;
		page_shadow(nt::alloc m, const uintptr_t g) noexcept : mem(std::move(m)), gpa(g) {}

		page_shadow(page_shadow&& o) noexcept : mem(std::move(o.mem)), gpa(std::exchange(o.gpa, 0)) {}

		page_shadow& operator=(page_shadow&& o) noexcept
		{
			if (this != &o)
			{
				reset();
				mem = std::move(o.mem);
				gpa = std::exchange(o.gpa, 0);
			}
			return *this;
		}

		page_shadow(const page_shadow&) = delete;
		page_shadow& operator=(const page_shadow&) = delete;

		~page_shadow() noexcept { reset(); }

		void reset() noexcept
		{
			if (gpa)
				hc::hook_remove(std::exchange(gpa, 0));
			mem.reset();
		}
	};

	// Builds a shadow over target page `tva` (in address space `tcr3`) carrying
	// `content` as its execute view. Returns the shadow and, through `exec_mem`,
	// a stable pointer to the backing buffer for later live edits.
	std::optional<page_shadow> shadow_page(const uint64_t tcr3, const uintptr_t tva,
	                                        const std::span<const uint8_t> content,
	                                        uint8_t** const exec_mem = nullptr) noexcept
	{
		nt::alloc mem(arch::page_size);
		if (!mem)
		{
			LOG_ERR("inject: shadow alloc failed");
			return std::nullopt;
		}

		mem.lock();
		std::memset(mem.get(), 0, arch::page_size);

		const auto n = content.size() < arch::page_size ? content.size() : arch::page_size;
		if (n)
			std::memcpy(mem.get(), content.data(), n);

		const auto target_gpa = hc::translate_va(tcr3, tva);
		const auto shadow_gpa = hc::translate_va(self_cr3(), reinterpret_cast<uintptr_t>(mem.get()));

		if (!target_gpa || !shadow_gpa || !hc::hook_add(target_gpa, shadow_gpa))
		{
			LOG_ERR("inject: hook_add failed for {:#x}", tva);
			return std::nullopt;
		}

		if (exec_mem)
			*exec_mem = mem.get();

		return page_shadow{ std::move(mem), target_gpa };
	}

	// --- live session registry -------------------------------------------------

	struct session
	{
		uint32_t id = 0;
		uint32_t pid = 0;
		uint64_t cr3 = 0;
		uintptr_t region = 0;
		uint32_t size = 0;
		uintptr_t entry = 0;
		uintptr_t trigger = 0; // hijacked pointer VA, 0 if none
		uint64_t orig = 0;     // original pointer value, restored on unmap
		std::vector<page_shadow> shadows;
	};

	std::vector<session> g_sessions;
	uint32_t g_next_id = 1;

	// --- import / export resolver ----------------------------------------------

	class resolver
	{
	public:
		resolver(const uint32_t pid, const uint64_t cr3) noexcept : pid_(pid), cr3_(cr3) {}

		uintptr_t by_name(const std::string& mod, const std::string_view name, const int depth = 0) noexcept
		{
			return resolve(mod, false, 0, name, depth);
		}

		uintptr_t by_ordinal(const std::string& mod, const uint32_t ord, const int depth = 0) noexcept
		{
			return resolve(mod, true, ord, {}, depth);
		}

	private:
		const sys::dump::img_dump* get_dump(const std::string& mod, const uintptr_t base) noexcept
		{
			const auto it = cache_.find(mod);
			if (it != cache_.end())
				return it->second ? &it->second : nullptr;

			auto dump = sys::dump::run(base, cr3_);
			const auto [ins, _] = cache_.emplace(mod, std::move(dump));
			return ins->second ? &ins->second : nullptr;
		}

		uintptr_t resolve(const std::string& mod, const bool by_ord, const uint32_t ord,
		                  const std::string_view name, const int depth) noexcept
		{
			if (depth > 8)
				return 0;

			const auto base = nt::process::GetModuleBase(pid_, mod);
			if (!base)
			{
				LOG_ERR("inject: module not loaded in target: {}", mod);
				return 0;
			}

			const auto* const dump = get_dump(mod, base);
			if (!dump)
				return 0;

			const auto& data = dump->data;
			const auto sz = data.size();
			const auto* const b = data.data();
			const auto* const img = dump->img();

			const auto& dir = img->nt_hdrs()->optional_hdr.data_dirs.exports;
			const auto dir_rva = dir.virtual_address;
			const auto dir_size = dir.size;

			if (!dir_rva || static_cast<std::size_t>(dir_rva) + sizeof(pe::export_directory) > sz)
				return 0;

			const auto* const ed = reinterpret_cast<const pe::export_directory*>(b + dir_rva);
			const auto n_funcs = ed->number_of_functions;
			const auto n_names = ed->number_of_names;
			const auto ord_base = ed->base;

			if (static_cast<std::size_t>(ed->address_of_functions) + static_cast<std::size_t>(n_funcs) * 4 > sz)
				return 0;

			const auto* const funcs = reinterpret_cast<const uint32_t*>(b + ed->address_of_functions);

			uint32_t func_rva = 0;

			if (by_ord)
			{
				if (ord < ord_base || ord - ord_base >= n_funcs)
					return 0;
				func_rva = funcs[ord - ord_base];
			}
			else
			{
				if (static_cast<std::size_t>(ed->address_of_names) + static_cast<std::size_t>(n_names) * 4 > sz
					|| static_cast<std::size_t>(ed->address_of_name_ordinals) + static_cast<std::size_t>(n_names) * 2 > sz)
					return 0;

				const auto* const names = reinterpret_cast<const uint32_t*>(b + ed->address_of_names);
				const auto* const name_ords = reinterpret_cast<const uint16_t*>(b + ed->address_of_name_ordinals);

				for (uint32_t i = 0; i < n_names; ++i)
				{
					const auto nr = names[i];
					if (nr >= sz)
						continue;

					const auto* const s = reinterpret_cast<const char*>(b + nr);
					const auto max_len = sz - nr;
					if (::strnlen(s, max_len) >= max_len)
						continue;

					if (name == s)
					{
						const auto fi = name_ords[i];
						if (fi < n_funcs)
							func_rva = funcs[fi];
						break;
					}
				}
			}

			if (!func_rva)
				return 0;

			// a forwarder's rva points back inside the export directory at a
			// "OTHERDLL.Name" or "OTHERDLL.#ordinal" string
			if (func_rva >= dir_rva && func_rva < dir_rva + dir_size)
			{
				if (func_rva >= sz)
					return 0;

				const auto* const fwd = reinterpret_cast<const char*>(b + func_rva);
				const auto max_len = sz - func_rva;
				const auto len = ::strnlen(fwd, max_len);
				if (len >= max_len)
					return 0;

				const std::string_view s{ fwd, len };
				const auto dot = s.find('.');
				if (dot == std::string_view::npos)
					return 0;

				std::string fwd_mod{ s.substr(0, dot) };
				if (fwd_mod.find('.') == std::string::npos)
					fwd_mod += ".dll";

				const auto rest = s.substr(dot + 1);
				if (!rest.empty() && rest.front() == '#')
				{
					uint32_t fwd_ord = 0;
					for (std::size_t i = 1; i < rest.size(); ++i)
					{
						if (rest[i] < '0' || rest[i] > '9')
							return 0;
						fwd_ord = fwd_ord * 10 + static_cast<uint32_t>(rest[i] - '0');
					}
					return resolve(fwd_mod, true, fwd_ord, {}, depth + 1);
				}

				return resolve(fwd_mod, false, 0, rest, depth + 1);
			}

			return base + func_rva;
		}

		uint32_t pid_;
		uint64_t cr3_;
		std::unordered_map<std::string, sys::dump::img_dump> cache_;
	};

	// --- PE build in a local mapped-layout buffer ------------------------------

	struct built
	{
		std::vector<uint8_t> buf;
		uint32_t size_of_image = 0;
		uint32_t entry_rva = 0;
		uint64_t preferred_base = 0;
	};

	std::optional<built> build_mapped(const std::span<const uint8_t> file) noexcept
	{
		if (file.size() < arch::page_size)
		{
			LOG_ERR("inject: file too small");
			return std::nullopt;
		}

		const auto* const disk = reinterpret_cast<const pe::image*>(file.data());
		if (!disk->dos_hdr()->ok() || !disk->nt_hdrs()->ok())
		{
			LOG_ERR("inject: not a PE");
			return std::nullopt;
		}

		if (!disk->is_x64())
		{
			LOG_ERR("inject: x64 image required");
			return std::nullopt;
		}

		const auto& opt = disk->nt_hdrs()->optional_hdr;
		const auto soi = opt.size_of_image;
		const auto soh = opt.size_of_headers;

		if (opt.section_alignment != arch::page_size)
		{
			LOG_ERR("inject: section alignment {:#x} must be {:#x}", opt.section_alignment, arch::page_size);
			return std::nullopt;
		}

		if (soi == 0 || soi > max_image_size || soh > soi || soh > file.size())
		{
			LOG_ERR("inject: implausible size_of_image/headers");
			return std::nullopt;
		}

		built out;
		out.buf.assign(soi, 0);
		out.size_of_image = soi;
		out.entry_rva = disk->entry_point();
		out.preferred_base = disk->base_addr();

		std::memcpy(out.buf.data(), file.data(), soh);

		for (const auto& s : disk->sections())
		{
			if (s.virtual_address >= soi)
				continue;

			const auto copy = s.size_of_raw_data < s.virtual_size ? s.size_of_raw_data : s.virtual_size;
			if (copy == 0)
				continue;

			if (static_cast<std::size_t>(s.pointer_to_raw_data) + copy > file.size())
				continue;

			const auto avail = soi - s.virtual_address;
			const auto n = copy < avail ? copy : avail;

			std::memcpy(out.buf.data() + s.virtual_address, file.data() + s.pointer_to_raw_data, n);
		}

		return out;
	}

	bool page_is_exec(const pe::image* const disk, const uint32_t page_rva) noexcept
	{
		for (const auto& s : disk->sections())
		{
			const auto start = s.virtual_address;
			const auto len = round_up(s.virtual_size > s.size_of_raw_data ? s.virtual_size : s.size_of_raw_data,
			                          arch::page_size);
			if (page_rva >= start && page_rva < start + len)
				return s.characteristics.mem_execute != 0;
		}
		return false;
	}

	// --- host cover pages ------------------------------------------------------

	// a whole page of 0x00 inside an executable section: never executed by the
	// host, so its execute view can be replaced without breaking the host.
	uint32_t find_exec_cover_page(const sys::dump::img_dump& host) noexcept
	{
		const auto& data = host.data;
		for (const auto& s : host.img()->sections())
		{
			if (!s.characteristics.mem_execute)
				continue;

			const auto start = arch::page_base(s.virtual_address + arch::page_size - 1);
			const auto end = s.virtual_address + s.virtual_size;

			for (uint32_t p = start; p + arch::page_size <= end && p + arch::page_size <= data.size(); p += arch::page_size)
			{
				bool all_zero = true;
				for (uint32_t i = 0; i < arch::page_size; ++i)
				{
					if (data[p + i] != 0)
					{
						all_zero = false;
						break;
					}
				}
				if (all_zero)
					return p;
			}
		}
		return 0;
	}

	// n consecutive 0x00 in a writable, non-code section: scratch the stubs own.
	uint32_t find_writable_cover(const sys::dump::img_dump& host, const uint32_t n) noexcept
	{
		const auto& data = host.data;
		for (const auto& s : host.img()->sections())
		{
			if (!s.characteristics.mem_write || s.characteristics.mem_execute)
				continue;

			const auto start = s.virtual_address;
			const auto end = s.virtual_address + s.virtual_size;
			uint32_t run = 0;

			for (uint32_t p = start; p < end && p < data.size(); ++p)
			{
				run = data[p] == 0 ? run + 1 : 0;
				if (run >= n)
					return p - n + 1;
			}
		}
		return 0;
	}

	// --- trampoline encoders ---------------------------------------------------

	struct emitter
	{
		std::vector<uint8_t> s;

		void raw(const std::initializer_list<uint8_t> l) { s.insert(s.end(), l); }
		void u32(const uint32_t v) { for (unsigned i = 0; i < 4; ++i) s.push_back(hook::b(v, i)); }
		void u64(const uint64_t v) { for (unsigned i = 0; i < 8; ++i) s.push_back(hook::b(v, i)); }
		void jmp(const uintptr_t t) { const auto j = hook::encode_abs_jmp(t); s.insert(s.end(), j.begin(), j.end()); }
	};

	// one-shot guard at done_abs; calls VirtualAlloc(NULL,size,MEM_COMMIT|RESERVE,
	// PAGE_EXECUTE_READWRITE); stores the return at result_abs; then jmps orig.
	std::vector<uint8_t> emit_alloc_stub(const uintptr_t done_abs, const uintptr_t result_abs,
	                                     const uint32_t size, const uintptr_t valloc_abs,
	                                     const uintptr_t orig) noexcept
	{
		emitter e;
		e.raw({ 0x50 });                                   // push rax
		e.raw({ 0x48, 0xB8 }); e.u64(done_abs);            // mov rax, done
		e.raw({ 0x80, 0x38, 0x00 });                       // cmp byte [rax], 0
		e.raw({ 0x75, 0x00 }); const auto jne = e.s.size() - 1;
		e.raw({ 0xC6, 0x00, 0x01 });                       // mov byte [rax], 1
		e.raw({ 0x58 });                                   // pop rax
		e.raw({ 0x51, 0x52, 0x41, 0x50, 0x41, 0x51 });     // push rcx; rdx; r8; r9
		e.raw({ 0x48, 0x83, 0xEC, 0x28 });                 // sub rsp, 0x28
		e.raw({ 0x31, 0xC9 });                             // xor ecx, ecx   (lpAddress)
		e.raw({ 0xBA }); e.u32(size);                      // mov edx, size  (dwSize)
		e.raw({ 0x41, 0xB8, 0x00, 0x30, 0x00, 0x00 });     // mov r8d, 0x3000
		e.raw({ 0x41, 0xB9, 0x40, 0x00, 0x00, 0x00 });     // mov r9d, 0x40
		e.raw({ 0x48, 0xB8 }); e.u64(valloc_abs);          // mov rax, VirtualAlloc
		e.raw({ 0xFF, 0xD0 });                             // call rax
		e.raw({ 0x48, 0xB9 }); e.u64(result_abs);          // mov rcx, result
		e.raw({ 0x48, 0x89, 0x01 });                       // mov [rcx], rax
		e.raw({ 0x48, 0x83, 0xC4, 0x28 });                 // add rsp, 0x28
		e.raw({ 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59 });     // pop r9; r8; rdx; rcx
		e.jmp(orig);
		const auto pass = e.s.size();
		e.raw({ 0x58 });                                   // pop rax
		e.jmp(orig);
		e.s[jne] = static_cast<uint8_t>(static_cast<int8_t>(pass - (jne + 1)));
		return std::move(e.s);
	}

	// one-shot guard at done_abs; calls DllMain(region, DLL_PROCESS_ATTACH, 0);
	// then jmps orig, caller args intact.
	std::vector<uint8_t> emit_call_stub(const uintptr_t done_abs, const uintptr_t region,
	                                    const uintptr_t dllmain_abs, const uintptr_t orig) noexcept
	{
		emitter e;
		e.raw({ 0x50 });                                   // push rax
		e.raw({ 0x48, 0xB8 }); e.u64(done_abs);            // mov rax, done
		e.raw({ 0x80, 0x38, 0x00 });                       // cmp byte [rax], 0
		e.raw({ 0x75, 0x00 }); const auto jne = e.s.size() - 1;
		e.raw({ 0xC6, 0x00, 0x01 });                       // mov byte [rax], 1
		e.raw({ 0x58 });                                   // pop rax
		e.raw({ 0x51, 0x52, 0x41, 0x50, 0x41, 0x51 });     // push rcx; rdx; r8; r9
		e.raw({ 0x48, 0x83, 0xEC, 0x28 });                 // sub rsp, 0x28
		e.raw({ 0x48, 0xB9 }); e.u64(region);              // mov rcx, region  (hinstDLL)
		e.raw({ 0xBA, 0x01, 0x00, 0x00, 0x00 });           // mov edx, 1       (DLL_PROCESS_ATTACH)
		e.raw({ 0x45, 0x31, 0xC0 });                       // xor r8d, r8d     (lpReserved)
		e.raw({ 0x48, 0xB8 }); e.u64(dllmain_abs);         // mov rax, entry
		e.raw({ 0xFF, 0xD0 });                             // call rax
		e.raw({ 0x48, 0x83, 0xC4, 0x28 });                 // add rsp, 0x28
		e.raw({ 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59 });     // pop r9; r8; rdx; rcx
		e.jmp(orig);
		const auto pass = e.s.size();
		e.raw({ 0x58 });                                   // pop rax
		e.jmp(orig);
		e.s[jne] = static_cast<uint8_t>(static_cast<int8_t>(pass - (jne + 1)));
		return std::move(e.s);
	}

	// transparent probe: flips `done` then tail-jumps the real import with every
	// register and the caller's return address intact. used only to detect that a
	// pointer slot is one the target actually calls.
	std::vector<uint8_t> emit_probe_stub(const uintptr_t done_abs, const uintptr_t orig) noexcept
	{
		emitter e;
		e.raw({ 0x50 });                        // push rax
		e.raw({ 0x48, 0xB8 }); e.u64(done_abs); // mov rax, done
		e.raw({ 0xC6, 0x00, 0x01 });            // mov byte [rax], 1
		e.raw({ 0x58 });                        // pop rax
		e.jmp(orig);
		return std::move(e.s);
	}

	// arms the hijacked pointer and waits for the target thread to flip `done`
	bool fire_and_wait(const uint64_t cr3, const uintptr_t trigger, const uintptr_t stub_va,
	                   const uintptr_t done_va) noexcept
	{
		if (!twrite(cr3, trigger, &stub_va, sizeof(stub_va)))
		{
			LOG_ERR("inject: failed to arm trigger");
			return false;
		}

		for (int i = 0; i < poll_tries; ++i)
		{
			uint8_t done = 0;
			if (tread(cr3, done_va, &done, 1) && done)
				return true;
			Sleep(poll_sleep_ms);
		}

		LOG_ERR("inject: timed out waiting for trigger to fire");
		return false;
	}

	// writes the image into `region` and, when concealing, shadows every
	// executable page (execute = image, read = cover) and zeroes the real page
	bool place_image(session& sess, const built& b, const pe::image* const disk,
	                 const bool conceal) noexcept
	{
		for (uint32_t off = 0; off < b.size_of_image; off += arch::page_size)
		{
			const auto n = b.size_of_image - off < arch::page_size ? b.size_of_image - off : arch::page_size;
			const auto va = sess.region + off;

			if (conceal && page_is_exec(disk, off))
			{
				auto ps = shadow_page(sess.cr3, va, std::span<const uint8_t>(b.buf.data() + off, n));
				if (!ps)
					return false;

				if (!twrite_zero(sess.cr3, va, n))
					return false;

				sess.shadows.push_back(std::move(*ps));
			}
			else
			{
				if (!twrite(sess.cr3, va, b.buf.data() + off, n))
				{
					LOG_ERR("inject: image write failed at {:#x}", va);
					return false;
				}
			}
		}

		return true;
	}

	// --- automated trigger discovery -------------------------------------------

	bool addr_in_userspace(const uint64_t va) noexcept
	{
		return va >= 0x10000 && va < 0x0000'8000'0000'0000ULL;
	}

	// per-frame UI / render / input modules fire many times a frame, so their
	// import slots are probed first. not a correctness dependency — only order.
	bool module_is_hot(const std::string& mod) noexcept
	{
		std::string m;
		m.reserve(mod.size());
		for (const auto c : mod)
			m.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c);

		static constexpr std::string_view hot[] = {
			"user32", "win32u", "gdi32", "dxgi", "d3d9", "d3d11", "d3d12",
			"opengl32", "vulkan", "d2d1", "dcomp", "dwmapi", "kernel32",
			"gameoverlayrenderer",
		};
		for (const auto h : hot)
			if (m.find(h) != std::string_view::npos)
				return true;
		return false;
	}

	struct candidate
	{
		uintptr_t slot = 0;
		uint64_t orig = 0;
		std::string mod;
		std::string name;
	};

	// Probes the target main module's import thunks to find a pointer the target
	// calls on its own. Arms each slot with a probe that flips `done` and
	// tail-jumps the real import, waits a short window, restores the slot whether
	// or not it fired. Returns the first slot observed firing, 0 if none did.
	// Every probed slot is left exactly as it was found.
	uintptr_t discover_trigger(const uint64_t cr3, const uintptr_t main_base,
	                           const uintptr_t stub_va, uint8_t* const stub_mem,
	                           const uintptr_t done_va) noexcept
	{
		if (!main_base)
		{
			LOG_ERR("inject: target main module base unknown, cannot auto-trigger");
			return 0;
		}

		auto dump = sys::dump::run(main_base, cr3);
		if (!dump)
		{
			LOG_ERR("inject: failed to dump target main module for trigger scan");
			return 0;
		}

		std::vector<candidate> hot, cold;
		const auto* const img = dump.img();

		for (const auto imp : img->imports())
		{
			if (hot.size() + cold.size() >= max_probe_cands)
				break;

			const auto slot = main_base + imp.iat_slot.rva();

			uint64_t orig = 0;
			if (!tread(cr3, slot, &orig, sizeof(orig)))
				continue;
			if (!addr_in_userspace(orig) || !hc::translate_va(cr3, orig))
				continue;

			candidate c;
			c.slot = slot;
			c.orig = orig;
			c.mod = std::string{ imp.module_name };
			c.name = imp.is_ordinal
				? ("#" + std::to_string(imp.ordinal))
				: std::string{ imp.import_name };

			(module_is_hot(c.mod) ? hot : cold).push_back(std::move(c));
		}

		if (hot.empty() && cold.empty())
		{
			LOG_ERR("inject: no resolvable import pointers in target main module");
			return 0;
		}

		const auto probe_one = [&](const candidate& c) noexcept -> bool
		{
			const uint8_t zero = 0;
			twrite(cr3, done_va, &zero, 1);

			const auto stub = emit_probe_stub(done_va, static_cast<uintptr_t>(c.orig));
			std::memcpy(stub_mem + stub_slot_probe, stub.data(), stub.size());

			const auto probe_va = stub_va + stub_slot_probe;
			if (!twrite(cr3, c.slot, &probe_va, sizeof(probe_va)))
				return false;

			bool fired = false;
			for (int i = 0; i < probe_tries; ++i)
			{
				uint8_t done = 0;
				if (tread(cr3, done_va, &done, 1) && done)
				{
					fired = true;
					break;
				}
				Sleep(probe_sleep_ms);
			}

			twrite(cr3, c.slot, &c.orig, sizeof(c.orig)); // restore, fired or not
			return fired;
		};

		for (auto* const bucket : { &hot, &cold })
		{
			for (const auto& c : *bucket)
			{
				if (probe_one(c))
				{
					LOG_INFO("inject: trigger {:#x} via {}!{}", c.slot, c.mod, c.name);
					return c.slot;
				}
			}
		}

		return 0;
	}
}

inject::result inject::map(const options& opt) noexcept
{
	result r{};

	if (opt.pid == 0 || opt.dll_path.empty())
	{
		LOG_ERR("inject: pid and dll_path required");
		return r;
	}

	const auto info = nt::process::GetProcessInfo(opt.pid);
	if (!info)
	{
		LOG_ERR("inject: target pid {} not found", opt.pid);
		return r;
	}

	const auto file = util::file::read(opt.dll_path);
	if (file.empty())
	{
		LOG_ERR("inject: cannot read {}", opt.dll_path);
		return r;
	}

	auto b = build_mapped(file);
	if (!b)
		return r;

	const auto* const disk = reinterpret_cast<const pe::image*>(file.data());
	const auto cr3 = info->cr3;

	// host cover + scratch + stub page are needed whenever we borrow a thread:
	// to allocate (no --at region), to run the entry point, or when a trigger is
	// supplied. borrowing needs a pointer the target calls on its own — given by
	// --trigger, otherwise discovered by probing the target's import table.
	uintptr_t host_base = 0, stub_va = 0, scratch_va = 0;
	uint8_t* stub_mem = nullptr;
	session stage_shadow; // holds the stub page shadow until the session is built
	uintptr_t trig = opt.trigger;
	const bool borrow = opt.trigger != 0 || opt.at == 0 || b->entry_rva != 0;

	if (borrow)
	{
		host_base = nt::process::GetModuleBase(opt.pid, opt.host);
		if (!host_base)
		{
			LOG_ERR("inject: host module {} not loaded in target", opt.host);
			return r;
		}

		const auto host = sys::dump::run(host_base, cr3);
		if (!host)
		{
			LOG_ERR("inject: failed to dump host {}", opt.host);
			return r;
		}

		const auto exec_rva = find_exec_cover_page(host);
		const auto scratch_rva = find_writable_cover(host, 16);
		if (!exec_rva || !scratch_rva)
		{
			LOG_ERR("inject: no cover page in {} (try a larger --host)", opt.host);
			return r;
		}

		stub_va = host_base + exec_rva;
		scratch_va = host_base + scratch_rva;

		if (!hc::translate_va(cr3, stub_va) || !hc::translate_va(cr3, scratch_va))
		{
			LOG_ERR("inject: host cover not resident (try --host ntdll.dll)");
			return r;
		}

		if (!twrite_zero(cr3, scratch_va, 16))
		{
			LOG_ERR("inject: scratch init failed");
			return r;
		}

		// shadow the stub page now; its execute view is edited live between phases
		std::array<uint8_t, arch::page_size> blank{};
		auto ps = shadow_page(cr3, stub_va, blank, &stub_mem);
		if (!ps)
			return r;

		stage_shadow.shadows.push_back(std::move(*ps));
	}

	// scratch layout: [0]=alloc result u64, [8]=alloc_done, [9]=call_done, [10]=probe_done
	const auto result_va = scratch_va + 0;
	const auto alloc_done_va = scratch_va + 8;
	const auto call_done_va = scratch_va + 9;
	const auto probe_done_va = scratch_va + 10;

	// --- trigger discovery -----------------------------------------------------
	// no pointer supplied — find one the target calls on its own
	if (borrow && trig == 0)
	{
		trig = discover_trigger(cr3, info->base, stub_va, stub_mem, probe_done_va);
		if (!trig)
		{
			LOG_ERR("inject: no self-called pointer found in target's main module; "
			        "interact with the target so a frame runs, or pass --trigger <va>");
			return r;
		}
	}

	// --- allocation ------------------------------------------------------------
	uintptr_t region = opt.at;

	if (region == 0)
	{
		if (!stub_mem || trig == 0)
		{
			LOG_ERR("inject: no --at region and no trigger to borrow VirtualAlloc");
			return r;
		}

		resolver res(opt.pid, cr3);
		const auto valloc = res.by_name("kernel32.dll", "VirtualAlloc");
		if (!valloc)
		{
			LOG_ERR("inject: could not resolve kernel32!VirtualAlloc");
			return r;
		}

		uint64_t orig = 0;
		if (!tread(cr3, trig, &orig, sizeof(orig)))
		{
			LOG_ERR("inject: cannot read trigger pointer");
			return r;
		}

		const auto stub = emit_alloc_stub(alloc_done_va, result_va, b->size_of_image, valloc, orig);
		std::memcpy(stub_mem, stub.data(), stub.size());

		if (!fire_and_wait(cr3, trig, stub_va, alloc_done_va))
			return r;

		if (!tread(cr3, result_va, &region, sizeof(region)) || region == 0)
		{
			LOG_ERR("inject: VirtualAlloc returned null in target");
			return r;
		}
	}

	// --- relocate + resolve imports against the live target --------------------
	const auto delta = static_cast<uint64_t>(region) - b->preferred_base;

	if (delta)
	{
		auto* const mapped = reinterpret_cast<pe::image*>(b->buf.data());
		for (const auto reloc : mapped->relocs())
		{
			if (reloc.type != pe::reloc_type::dir64)
				continue;

			const auto rva = reloc.loc.rva();
			if (static_cast<std::size_t>(rva) + 8 > b->buf.size())
				continue;

			uint64_t v = 0;
			std::memcpy(&v, b->buf.data() + rva, 8);
			v += delta;
			std::memcpy(b->buf.data() + rva, &v, 8);
		}
	}

	// stamp the new base so the image sees its own load address
	{
		auto* const mapped = reinterpret_cast<pe::image*>(b->buf.data());
		mapped->nt_hdrs()->optional_hdr.image_base = region;
	}

	{
		resolver res(opt.pid, cr3);
		const auto* const mapped = reinterpret_cast<const pe::image*>(b->buf.data());

		for (const auto imp : mapped->imports())
		{
			const std::string mod{ imp.module_name };
			const auto fn = imp.is_ordinal
				? res.by_ordinal(mod, imp.ordinal)
				: res.by_name(mod, imp.import_name);

			if (!fn)
			{
				if (imp.is_ordinal)
					LOG_ERR("inject: unresolved import {}!#{}", mod, imp.ordinal);
				else
					LOG_ERR("inject: unresolved import {}!{}", mod, std::string(imp.import_name));
				return r;
			}

			const auto rva = imp.iat_slot.rva();
			if (static_cast<std::size_t>(rva) + 8 > b->buf.size())
				continue;

			const uint64_t v = fn;
			std::memcpy(b->buf.data() + rva, &v, 8);
		}
	}

	// --- publish into the target ----------------------------------------------
	session sess;
	sess.id = g_next_id;
	sess.pid = opt.pid;
	sess.cr3 = cr3;
	sess.region = region;
	sess.size = b->size_of_image;
	sess.entry = region + b->entry_rva;

	if (borrow)
	{
		sess.trigger = trig;
		if (!tread(cr3, trig, &sess.orig, sizeof(sess.orig)))
			sess.orig = 0;
		// carry the stub page shadow into the session so it outlives this call
		sess.shadows.push_back(std::move(stage_shadow.shadows.front()));
	}

	if (!place_image(sess, *b, disk, opt.conceal))
		return r; // sess dtor removes any shadows already installed

	// --- borrow the entry call -------------------------------------------------
	if (b->entry_rva != 0 && borrow)
	{
		const auto call = emit_call_stub(call_done_va, region, sess.entry, sess.orig);
		std::memcpy(stub_mem + stub_slot_2, call.data(), call.size());

		if (!fire_and_wait(cr3, trig, stub_va + stub_slot_2, call_done_va))
		{
			// pointer restored by unmap path below; surface as a soft failure
			LOG_ERR("inject: image mapped but DllMain did not fire");
		}
	}

	// restore the hijacked pointer; the stub self-guards, so later calls are
	// already passing through to orig — this just erases the pointer footprint
	if (borrow && sess.orig)
		twrite(cr3, trig, &sess.orig, sizeof(sess.orig));

	g_next_id++;
	g_sessions.push_back(std::move(sess));

	r.ok = true;
	r.id = g_sessions.back().id;
	r.region = region;
	r.entry = g_sessions.back().entry;
	r.size = b->size_of_image;

	LOG_INFO("inject: mapped id={} region={:#x} entry={:#x} size={:#x}",
	         r.id, r.region, r.entry, r.size);
	return r;
}

bool inject::unmap(const uint32_t id) noexcept
{
	for (auto it = g_sessions.begin(); it != g_sessions.end(); ++it)
	{
		if (it->id != id)
			continue;

		if (it->trigger && it->orig)
			twrite(it->cr3, it->trigger, &it->orig, sizeof(it->orig));

		g_sessions.erase(it); // page_shadow dtors call hook_remove
		LOG_INFO("inject: unmapped id={}", id);
		return true;
	}

	LOG_ERR("inject: no session id={}", id);
	return false;
}

void inject::list() noexcept
{
	if (g_sessions.empty())
	{
		LOG_INFO("inject: no live sessions");
		return;
	}

	for (const auto& s : g_sessions)
		LOG_INFO("id={} pid={} region={:#x} entry={:#x} size={:#x} shadows={}",
		         s.id, s.pid, s.region, s.entry, s.size, s.shadows.size());
}
