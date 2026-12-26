#include "split.hpp"
#include "../../../arch/backend.hpp"
#include "../../mem/map.hpp"
#include "../../mem/alloc/page.hpp"

namespace
{
	bool split_2mb(slat_entry& pde) noexcept
	{
		const auto& backend = arch::current();
		const slat_entry large = pde;

		auto* const pt = static_cast<slat_entry*>(mem::page::alloc());
		if (!pt)
			return false;

		for (std::uint64_t i = 0; i < paging_entry_count; i++)
			backend.slat_init_split_pte(pt[i], large, i);

		backend.slat_set_table_pde(pde, mem::pfn_for_map(pt));
		return true;
	}

	bool split_1gb(slat_entry& pdpte) noexcept
	{
		const auto& backend = arch::current();
		const slat_entry large = pdpte;

		auto* const pd = static_cast<slat_entry*>(mem::page::alloc());
		if (!pd)
			return false;

		for (std::uint64_t i = 0; i < paging_entry_count; i++)
			backend.slat_init_split_pde(pd[i], large, i);

		backend.slat_set_table_pdpte(pdpte, mem::pfn_for_map(pd));
		return true;
	}
}

slat_entry* slat::cr3::find_split_leaf(const ::cr3 slat_cr3, const phys_addr gpa) noexcept
{
	const auto& backend = arch::current();
	const virt_addr va{ .val = gpa };

	auto* const pml4 = mem::map_phys<slat_entry*>(
		slat_cr3.address_of_page_directory << page_shift);
	auto& pml4e = pml4[va.pml4e];

	if (!backend.slat_is_present(pml4e))
		return nullptr;

	auto* const pdpt = mem::map_phys<slat_entry*>(
		backend.slat_pfn(pml4e) << page_shift);
	auto& pdpte = pdpt[va.pdpte];

	if (!backend.slat_is_present(pdpte))
		return nullptr;

	if (backend.slat_is_large(pdpte))
	{
		if (!split_1gb(pdpte))
			return nullptr;
	}

	auto* const pd = mem::map_phys<slat_entry*>(
		backend.slat_pfn(pdpte) << page_shift);
	auto& pde = pd[va.pde];

	if (!backend.slat_is_present(pde))
		return nullptr;

	if (backend.slat_is_large(pde))
	{
		if (!split_2mb(pde))
			return nullptr;
	}

	auto* const pt = mem::map_phys<slat_entry*>(
		backend.slat_pfn(pde) << page_shift);

	return &pt[va.pte];
}

bool slat::cr3::merge(const ::cr3 slat_cr3, const phys_addr gpa) noexcept
{
	const auto& backend = arch::current();
	const virt_addr va{ .val = gpa };

	auto* const pml4 = mem::map_phys<slat_entry*>(
		slat_cr3.address_of_page_directory << page_shift);
	auto& pml4e = pml4[va.pml4e];

	if (!backend.slat_is_present(pml4e))
		return false;

	auto* const pdpt = mem::map_phys<slat_entry*>(
		backend.slat_pfn(pml4e) << page_shift);
	auto& pdpte = pdpt[va.pdpte];

	if (!backend.slat_is_present(pdpte) || backend.slat_is_large(pdpte))
		return false;

	auto* const pd = mem::map_phys<slat_entry*>(
		backend.slat_pfn(pdpte) << page_shift);
	auto& pde = pd[va.pde];

	if (!backend.slat_is_present(pde) || backend.slat_is_large(pde))
		return true;

	const auto pt_phys = backend.slat_pfn(pde) << page_shift;
	auto* const pt = mem::map_phys<slat_entry*>(pt_phys);

	backend.slat_init_merge_pde(pde, pt[va.pte]);

	mem::page::free(mem::map_phys(pt_phys));
	return true;
}
