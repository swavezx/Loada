#pragma once
#include "../backend.hpp"
#include "defs.hpp"

namespace svm
{
	struct backend
	{
		static bool init(const boot_info& bi) noexcept;
		static vmcb* get_vmcb() noexcept;

		static guest_regs get_guest_regs(std::uint64_t, const std::uint64_t a2) noexcept
		{
			auto regs = **reinterpret_cast<guest_regs**>(a2);
			regs.rax = get_vmcb()->save_state.rax;
			regs.rsp = get_vmcb()->save_state.rsp;
			return regs;
		}

		static void set_guest_regs(std::uint64_t, const std::uint64_t a2, const guest_regs& regs) noexcept
		{
			**reinterpret_cast<guest_regs**>(a2) = regs;
			get_vmcb()->save_state.rax = regs.rax;
			get_vmcb()->save_state.rsp = regs.rsp;
		}

		static std::uint64_t rip() noexcept
		{
			return get_vmcb()->save_state.rip;
		}

		static void set_rip(const std::uint64_t val) noexcept
		{
			get_vmcb()->save_state.rip = val;
		}

		static void advance_rip() noexcept
		{
			get_vmcb()->save_state.rip = get_vmcb()->control.next_rip;
		}

		static cr3 guest_cr3() noexcept
		{
			return cr3{ .flags = get_vmcb()->save_state.cr3 };
		}

		static cr3 slat_cr3() noexcept
		{
			return get_vmcb()->control.nested_cr3;
		}

		static void set_slat_cr3(const cr3 val) noexcept
		{
			get_vmcb()->control.nested_cr3 = val;
			get_vmcb()->control.clean.nested_paging = 0;
		}

		static void flush_slat_cache() noexcept
		{
			get_vmcb()->control.tlb_control = tlb_control::flush_entire_tlb;
		}

		static exit_reason get_exit_reason() noexcept
		{
			switch (get_vmcb()->control.vmexit_reason)
			{
			case exit_reason_cpuid:
				return exit_reason::cpuid;
			case exit_reason_npf:
				return exit_reason::slat_violation;
			case exit_reason_physical_nmi:
				return exit_reason::nmi;
			default:
				return exit_reason::unknown;
			}
		}

		static bool slat_is_present(const slat_entry& entry) noexcept
		{
			const pte_64 val{ .flags = entry.flags };
			return val.present != 0;
		}

		static page_perm slat_perm(const slat_entry& entry) noexcept
		{
			const pte_64 val{ .flags = entry.flags };
			page_perm perm = page_perm::none;
			if (val.present)
				perm |= page_perm::read;
			if (val.write)
				perm |= page_perm::write;
			if (!val.execute_disable)
				perm |= page_perm::execute;
			return perm;
		}

		static void slat_set_perm(slat_entry& entry, const page_perm perm) noexcept
		{
			pte_64 val{ .flags = entry.flags };
			val.present = (perm & page_perm::read) != page_perm::none;
			val.write = (perm & page_perm::write) != page_perm::none;
			val.execute_disable = (perm & page_perm::execute) == page_perm::none;
			entry.flags = val.flags;
		}

		static bool slat_is_large(const slat_entry& entry) noexcept
		{
			const pde_64 val{ .flags = entry.flags };
			return val.large_page != 0;
		}

		static std::uint64_t slat_pfn(const slat_entry& entry) noexcept
		{
			const pte_64 val{ .flags = entry.flags };
			return val.page_frame_number;
		}

		static void slat_set_pfn(slat_entry& entry, const std::uint64_t pfn) noexcept
		{
			pte_64 val{ .flags = entry.flags };
			val.page_frame_number = pfn;
			entry.flags = val.flags;
		}

		static void slat_init_split_pte(slat_entry& pte, const slat_entry& large, const std::uint64_t idx) noexcept
		{
			const pde_2mb_64 large_entry{ .flags = large.flags };
			pte_64 pte_entry{};
			pte_entry.execute_disable = large_entry.execute_disable;
			pte_entry.present = large_entry.present;
			pte_entry.write = large_entry.write;
			pte_entry.supervisor = large_entry.supervisor;
			pte_entry.page_level_write_through = large_entry.page_level_write_through;
			pte_entry.page_level_cache_disable = large_entry.page_level_cache_disable;
			pte_entry.global = large_entry.global;
			pte_entry.pat = large_entry.pat;
			pte_entry.protection_key = large_entry.protection_key;
			pte_entry.accessed = large_entry.accessed;
			pte_entry.dirty = large_entry.dirty;
			pte_entry.page_frame_number = (large_entry.page_frame_number << 9) + idx;
			pte.flags = pte_entry.flags;
		}

		static void slat_init_split_pde(slat_entry& pde, const slat_entry& large, const std::uint64_t idx) noexcept
		{
			const pdpte_1gb_64 large_entry{ .flags = large.flags };
			pde_2mb_64 pde_entry{};
			pde_entry.execute_disable = large_entry.execute_disable;
			pde_entry.present = large_entry.present;
			pde_entry.write = large_entry.write;
			pde_entry.supervisor = large_entry.supervisor;
			pde_entry.page_level_write_through = large_entry.page_level_write_through;
			pde_entry.page_level_cache_disable = large_entry.page_level_cache_disable;
			pde_entry.global = large_entry.global;
			pde_entry.pat = large_entry.pat;
			pde_entry.protection_key = large_entry.protection_key;
			pde_entry.accessed = large_entry.accessed;
			pde_entry.dirty = large_entry.dirty;
			pde_entry.page_frame_number = (large_entry.page_frame_number << 9) + idx;
			pde_entry.large_page = 1;
			pde.flags = pde_entry.flags;
		}

		static void slat_set_table_pde(slat_entry& entry, const std::uint64_t child_pfn) noexcept
		{
			pde_64 tmp{};
			tmp.present = 1;
			tmp.write = 1;
			tmp.supervisor = 1;
			tmp.page_frame_number = child_pfn;
			entry.flags = tmp.flags;
		}

		static void slat_set_table_pdpte(slat_entry& entry, const std::uint64_t child_pfn) noexcept
		{
			pdpte_64 tmp{};
			tmp.present = 1;
			tmp.write = 1;
			tmp.supervisor = 1;
			tmp.page_frame_number = child_pfn;
			entry.flags = tmp.flags;
		}

		static void slat_init_merge_pde(slat_entry& large, const slat_entry& pte) noexcept
		{
			const pte_64 pte_entry{ .flags = pte.flags };
			pde_2mb_64 tmp{};
			tmp.execute_disable = pte_entry.execute_disable;
			tmp.present = pte_entry.present;
			tmp.write = pte_entry.write;
			tmp.supervisor = pte_entry.supervisor;
			tmp.page_level_write_through = pte_entry.page_level_write_through;
			tmp.page_level_cache_disable = pte_entry.page_level_cache_disable;
			tmp.global = pte_entry.global;
			tmp.pat = pte_entry.pat;
			tmp.protection_key = pte_entry.protection_key;
			tmp.accessed = pte_entry.accessed;
			tmp.dirty = pte_entry.dirty;
			tmp.page_frame_number = pte_entry.page_frame_number >> 9;
			tmp.large_page = 1;
			large.flags = tmp.flags;
		}

		static slat_violation get_slat_violation() noexcept
		{
			const npf_exit_info info{ .flags = get_vmcb()->control.first_exit_info };

			page_perm access = page_perm::none;
			if (info.present)
				access |= page_perm::read;
			if (info.write_access)
				access |= page_perm::write;
			if (info.execute_access)
				access |= page_perm::execute;

			return {
				.gpa = get_vmcb()->control.second_exit_info,
				.access = access,
				.caused_by_translation = static_cast<bool>(info.present),
			};
		}

		static bool supports_nmi_ipi() noexcept
		{
			return false;
		}
	};
}

static_assert(arch::backend_impl<svm::backend>);
