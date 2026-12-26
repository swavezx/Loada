#include "cr3.hpp"
#include "deep_copy.hpp"
#include "../../../arch/backend.hpp"
#include "../../mem/map.hpp"
#include "../../mem/alloc/page.hpp"

void slat::cr3::init() noexcept
{
	hyperv = arch::current().slat_cr3();
}

void slat::cr3::init_shadow() noexcept
{
	const auto* const src_pml4 = mem::map_phys<const slat_entry*>(
		hyperv.address_of_page_directory << page_shift);

	auto* const dest_pml4 = static_cast<slat_entry*>(mem::page::alloc());
	if (!dest_pml4)
		return;

	if (!deep_copy(src_pml4, dest_pml4))
	{
		mem::page::free(dest_pml4);
		return;
	}

	shadow = hyperv;
	shadow.address_of_page_directory = mem::pfn_for_map(dest_pml4);
}
