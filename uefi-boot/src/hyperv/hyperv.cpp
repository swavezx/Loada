#include "hyperv.hpp"
#include "../hook/hook.hpp"
#include "../hyperv_attachment/hva.hpp"
#include "../efi/boot.hpp"
#include "../mem/heap.hpp"
#include "../mem/range.hpp"
#include "../sig/sig.hpp"
#include <boot_info.hpp>
#include <cpu_vendor.hpp>

namespace
{
	cpu_vendor active_vendor = cpu_vendor::unknown;
	hook code_cave_hk;

	[[nodiscard]] std::uint8_t* find_vmexit_handler(const mem::code_range& rng) noexcept
	{
		switch (detect_cpu_vendor())
		{
		case cpu_vendor::intel:
			active_vendor = cpu_vendor::intel;
			return sig::intel_vmexit_handler.find(rng.begin, rng.end);
		case cpu_vendor::amd:
			active_vendor = cpu_vendor::amd;
			return sig::amd_vmexit_handler.find(rng.begin, rng.end);
		default:
			return nullptr;
		}
	}

	[[nodiscard]] const sig::rel& vmexit_rel() noexcept
	{
		if (active_vendor == cpu_vendor::amd)
			return *sig::amd_vmexit_handler.rel;

		return *sig::intel_vmexit_handler.rel;
	}

	[[nodiscard]] std::uint8_t* resolve_orig_vmexit_handler(std::uint8_t* const vmexit_handler) noexcept
	{
		const sig::rel& rel = vmexit_rel();

		return util::resolve_rel<std::uint8_t*>(vmexit_handler, rel.rva_off, rel.rip_off);
	}

	[[nodiscard]] std::uint8_t* find_amd_vmcb_gadget(const mem::code_range& rng) noexcept
	{
		if (active_vendor != cpu_vendor::amd)
			return nullptr;

		return sig::amd_vmcb_gadget.find(rng.begin, rng.end);
	}

	[[nodiscard]] std::uint8_t* setup_near_trampoline(const mem::code_range& rng, std::uint8_t* const vmexit_detour) noexcept
	{
		const auto code_cave = sig::code_cave_16.find(rng.begin, rng.end);

		if (!code_cave)
			return nullptr;

		code_cave_hk = hook::create(code_cave, vmexit_detour);

		return code_cave;
	}

	void hook_vmexit_handler(std::uint8_t* const vmexit_handler, const std::uint8_t* const trampoline) noexcept
	{
		const sig::rel& rel = vmexit_rel();

		util::patch_rel(vmexit_handler, trampoline, rel.rva_off, rel.rip_off);
	}

	[[nodiscard]] std::uint32_t find_curr_cpu_id_gs_off(const mem::code_range& rng) noexcept
	{
		const auto base = sig::curr_cpu_id_gs_off.find(rng.begin, rng.end);

		if (!base)
			return 0;

		std::uint32_t gs_off = 0;

		cstd::crt::memcpy(&gs_off, base + sig::curr_cpu_id_gs_off.rel->rva_off, sizeof(gs_off));

		return gs_off;
	}

	[[nodiscard]] boot_info form_boot_info(const mem::code_range& rng, std::uint8_t* const vmexit_handler) noexcept
	{
		const boot_info bi = {
			.orig_vmexit_handler = resolve_orig_vmexit_handler(vmexit_handler),
			.vmcb_gadget = find_amd_vmcb_gadget(rng),
			.boot_img = {
				.base = reinterpret_cast<std::uintptr_t>(efi::curr_phys_base),
				.size = efi::curr_img_size,
			},
			.heap_range = {
				.base = mem::heap::base(),
				.size = mem::heap::size(),
			},
			.usable_heap_base = mem::heap::curr(),
			.curr_cpu_id_gs_off = find_curr_cpu_id_gs_off(rng),
			.cpu_count = efi::cpu_count,
		};

		return bi;
	}
}

efi::status hyperv::place_hooks(void* const entry_point)
{
	const mem::code_range rng = mem::find_exec_range(entry_point);

	std::uint8_t* const vmexit_handler = find_vmexit_handler(rng);

	if (!vmexit_handler)
		return efi::not_found;

	const boot_info bi = form_boot_info(rng, vmexit_handler);

	std::uint8_t* const vmexit_detour = hva::call_entry_point(bi);

	if (!vmexit_detour)
		return efi::not_found;

	std::uint8_t* const trampoline = setup_near_trampoline(rng, vmexit_detour);

	if (!trampoline)
		return efi::not_found;

	hook_vmexit_handler(vmexit_handler, trampoline);

	return efi::success;
}
