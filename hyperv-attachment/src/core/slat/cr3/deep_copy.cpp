#include "deep_copy.hpp"
#include "../../../arch/backend.hpp"
#include "../../mem/map.hpp"
#include "../../mem/alloc/page.hpp"

namespace
{
	template <int Level>
	void free_level(slat_entry* const table) noexcept
	{
		const auto& backend = arch::current();

		if constexpr (Level < 3)
		{
			for (std::size_t i = 0; i < paging_entry_count; i++)
			{
				const auto& entry = table[i];

				if (!backend.slat_is_present(entry))
					continue;

				if constexpr (Level == 1 || Level == 2)
				{
					if (backend.slat_is_large(entry))
						continue;
				}

				auto* const child = mem::map_phys<slat_entry*>(
					backend.slat_pfn(entry) << page_shift);

				free_level<Level + 1>(child);
			}
		}

		mem::page::free(table);
	}

	template <int Level>
	void rollback_entries(slat_entry* const table, const std::size_t count) noexcept
	{
		const auto& backend = arch::current();

		for (std::size_t j = 0; j < count; j++)
		{
			auto& entry = table[j];

			if (!backend.slat_is_present(entry))
				continue;

			if constexpr (Level == 1 || Level == 2)
			{
				if (backend.slat_is_large(entry))
				{
					entry.flags = 0;
					continue;
				}
			}

			if constexpr (Level < 3)
			{
				auto* const child = mem::map_phys<slat_entry*>(
					backend.slat_pfn(entry) << page_shift);

				free_level<Level + 1>(child);
			}

			entry.flags = 0;
		}
	}

	template <int Level>
	bool copy_level(const slat_entry* const src, slat_entry* const dest) noexcept
	{
		const auto& backend = arch::current();

		for (std::size_t i = 0; i < paging_entry_count; i++)
		{
			const auto& src_entry = src[i];
			auto& dest_entry = dest[i];

			dest_entry.flags = src_entry.flags;

			if (!backend.slat_is_present(src_entry))
				continue;

			if constexpr (Level == 1 || Level == 2)
			{
				if (backend.slat_is_large(src_entry))
				{
					const auto perm = backend.slat_perm(dest_entry) & ~page_perm::execute;
					backend.slat_set_perm(dest_entry, perm);
					continue;
				}
			}

			if constexpr (Level == 3)
			{
				const auto perm = backend.slat_perm(dest_entry) & ~page_perm::execute;
				backend.slat_set_perm(dest_entry, perm);
			}
			else
			{
				const auto* const src_child = mem::map_phys<const slat_entry*>(
					backend.slat_pfn(src_entry) << page_shift);

				auto* const dest_child = static_cast<slat_entry*>(mem::page::alloc());
				if (!dest_child)
				{
					dest_entry.flags = 0;
					rollback_entries<Level>(dest, i);
					return false;
				}

				backend.slat_set_pfn(dest_entry, mem::pfn_for_map(dest_child));

				if (!copy_level<Level + 1>(src_child, dest_child))
				{
					mem::page::free(dest_child);
					dest_entry.flags = 0;
					rollback_entries<Level>(dest, i);
					return false;
				}
			}
		}

		return true;
	}
}

bool slat::cr3::deep_copy(const slat_entry* const src_pml4,
                          slat_entry* const dest_pml4) noexcept
{
	return copy_level<0>(src_pml4, dest_pml4);
}
