#include "hvloader.hpp"
#include "../hook/hook.hpp"
#include "../hyperv/hyperv.hpp"
#include "../sig/sig.hpp"
#include "../mem/page_tables.hpp"

using launch_hv_fn = void(*)(::cr3, void*, void*, ::cr3);

namespace
{
	hook launch_hv_hk;

	pml4e_64 populate_page_tables(const cr3 hyperv_cr3) noexcept
	{
		const pml4e_64 orig_pml4e = mem::pt::insert_identity_pml4e(hyperv_cr3, 0);

		mem::pt::insert_identity_pml4e(hyperv_cr3, hva_identity_map_pml4e);

		return orig_pml4e;
	}

	void partially_restore_page_tables(const cr3 hyperv_cr3, const pml4e_64 orig_pml4e) noexcept
	{
		mem::pt::insert_pml4e(hyperv_cr3, orig_pml4e, 0);
	}

	void launch_hv_detour(const ::cr3 hyperv_cr3, void* const hyperv_entry_point, void* const jmp_gadget,
	                      const ::cr3 kernel_cr3) noexcept
	{
		launch_hv_hk.disable();

		const ::cr3 orig_cr3 = mem::pt::load_identity_cr3();

		const pml4e_64 orig_pml4e = populate_page_tables(hyperv_cr3);

		arch::set_cr3(hyperv_cr3);

		hyperv::place_hooks(hyperv_entry_point);

		mem::pt::load_identity_cr3();

		partially_restore_page_tables(hyperv_cr3, orig_pml4e);

		arch::set_cr3(orig_cr3);

		launch_hv_hk.target<launch_hv_fn>()(hyperv_cr3, hyperv_entry_point, jmp_gadget, kernel_cr3);
	}
}

efi::status hvloader::place_hooks(pe::image* const img)
{
	const auto target = sig::hvloader_launch_hv.find(img);

	if (!target)
		return efi::not_found;

	launch_hv_hk = hook::create(target, reinterpret_cast<void*>(&launch_hv_detour));

	return efi::success;
}
