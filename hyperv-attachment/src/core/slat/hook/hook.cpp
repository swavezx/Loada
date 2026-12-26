#include "hook.hpp"
#include "info.hpp"
#include "../cr3/cr3.hpp"
#include "../cr3/split.hpp"
#include "../../../arch/backend.hpp"
#include "../../mem/alloc/page.hpp"
#include "../../mem/map.hpp"
#include "cache.hpp"

namespace
{
	constexpr phys_addr large_page_2mb_mask = (1ULL << large_page_shift) - 1;

	bool hook_in_merge_range(const phys_addr gpa) noexcept
	{
		const auto base = gpa & ~large_page_2mb_mask;

		for (const auto& entry : slat::hook::list)
		{
			if ((entry.gpa & ~large_page_2mb_mask) == base)
				return true;
		}

		return false;
	}

	cstd::mutex shadow_mtx;

	bool ensure_shadow() noexcept
	{
		cstd::lock_guard guard(shadow_mtx);

		if (slat::cr3::shadow.flags)
			return true;

		slat::cr3::init_shadow();

		if (!slat::cr3::shadow.flags)
			return false;

		return slat::hook::hide_heap();
	}
}

void slat::hook::init(const boot_info& bi) noexcept
{
	init_hide(bi);
}

bool slat::hook::add(const phys_addr gpa, const phys_addr shadow_hpa) noexcept
{
	if (!ensure_shadow())
		return false;

	{
		cstd::lock_guard guard(hook::mtx);
		const auto& backend = arch::current();

		auto* orig_pte = cr3::find_split_leaf(cr3::hyperv, gpa);
		if (!orig_pte)
			return false;

		auto* shadow_pte = cr3::find_split_leaf(cr3::shadow, gpa);
		if (!shadow_pte)
			return false;

		const auto original_hpa = backend.slat_pfn(*orig_pte) << page_shift;

		backend.slat_set_perm(*orig_pte, page_perm::rw);

		backend.slat_set_pfn(*shadow_pte, shadow_hpa >> page_shift);
		backend.slat_set_perm(*shadow_pte, page_perm::rwx);

		list.push_front({ gpa, original_hpa, shadow_hpa });
	}

	cache::flush_all();
	return true;
}

bool slat::hook::remove(const phys_addr gpa) noexcept
{
	bool found = false;

	{
		cstd::lock_guard guard(hook::mtx);

		list.remove_if([gpa, &found](const info& entry)
		{
			if (entry.gpa != gpa)
				return false;

			found = true;
			const auto& backend = arch::current();

			if (auto* orig_pte = cr3::find_split_leaf(cr3::hyperv, gpa))
				backend.slat_set_perm(*orig_pte, page_perm::rwx);

			if (auto* shadow_pte = cr3::find_split_leaf(cr3::shadow, gpa))
			{
				backend.slat_set_pfn(*shadow_pte, entry.original_hpa >> page_shift);
				backend.slat_set_perm(*shadow_pte, page_perm::rwx);
			}

			return true;
		});

		if (found && !hook_in_merge_range(gpa))
		{
			cr3::merge(cr3::hyperv, gpa);
			cr3::merge(cr3::shadow, gpa);
		}
	}

	if (found)
		cache::flush_all();

	return found;
}
