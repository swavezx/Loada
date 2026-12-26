#pragma once
#include "../backend.hpp"
#include <ia32.hpp>
#include <intrin.h>

extern "C" void vmx_invept_all(invept_type type, const invept_descriptor& descriptor);

namespace vmx
{
	template <class T>
	concept has_flags = requires(T val) { val.flags; };

	struct backend
	{
		static bool init(const boot_info&) noexcept
		{
			return true;
		}

		static std::uint64_t vmread(const std::uint64_t field) noexcept
		{
			std::uint64_t val = 0;
			__vmx_vmread(field, &val);
			return val;
		}

		static void vmwrite(const std::uint64_t field, const std::uint64_t val) noexcept
		{
			__vmx_vmwrite(field, val);
		}

		template <has_flags T>
		static T vmread(const std::uint64_t field) noexcept
		{
			return T{ .flags = static_cast<decltype(T::flags)>(vmread(field)) };
		}

		template <has_flags T>
		static void vmwrite(const std::uint64_t field, const T& val) noexcept
		{
			vmwrite(field, val.flags);
		}

		static guest_regs get_guest_regs(const std::uint64_t a1, std::uint64_t) noexcept
		{
			auto regs = **reinterpret_cast<guest_regs**>(a1);
			regs.rsp = vmread(VMCS_GUEST_RSP);
			return regs;
		}

		static void set_guest_regs(const std::uint64_t a1, std::uint64_t, const guest_regs& regs) noexcept
		{
			**reinterpret_cast<guest_regs**>(a1) = regs;
			vmwrite(VMCS_GUEST_RSP, regs.rsp);
		}

		static std::uint64_t rip() noexcept
		{
			return vmread(VMCS_GUEST_RIP);
		}

		static void set_rip(const std::uint64_t val) noexcept
		{
			vmwrite(VMCS_GUEST_RIP, val);
		}

		static void advance_rip() noexcept
		{
			set_rip(rip() + vmread(VMCS_VMEXIT_INSTRUCTION_LENGTH));
		}

		static cr3 guest_cr3() noexcept
		{
			return vmread<cr3>(VMCS_GUEST_CR3);
		}

		static cr3 slat_cr3() noexcept
		{
			return vmread<cr3>(VMCS_CTRL_EPT_POINTER);
		}

		static void set_slat_cr3(const cr3 val) noexcept
		{
			vmwrite(VMCS_CTRL_EPT_POINTER, val);
		}

		static void flush_slat_cache() noexcept
		{
			alignas(16) const invept_descriptor descriptor{};
			vmx_invept_all(invept_type::invept_all_context, descriptor);
		}

		static exit_reason get_exit_reason() noexcept
		{
			const auto reason = vmread(VMCS_EXIT_REASON) & 0xFFFF;

			switch (reason)
			{
			case VMX_EXIT_REASON_EXECUTE_CPUID:
				return exit_reason::cpuid;
			case VMX_EXIT_REASON_EPT_VIOLATION:
				return exit_reason::slat_violation;
			case VMX_EXIT_REASON_EXCEPTION_OR_NMI:
			{
				const auto info = vmread<vmexit_interrupt_information>(VMCS_VMEXIT_INTERRUPTION_INFORMATION);
				if (info.interruption_type == interruption_type::non_maskable_interrupt)
					return exit_reason::nmi;
				return exit_reason::unknown;
			}
			default:
				return exit_reason::unknown;
			}
		}

		static bool slat_is_present(const slat_entry& entry) noexcept
		{
			const ept_pte val{ .flags = entry.flags };
			return val.read_access || val.write_access || val.execute_access;
		}

		static page_perm slat_perm(const slat_entry& entry) noexcept
		{
			const ept_pte val{ .flags = entry.flags };
			page_perm perm = page_perm::none;
			if (val.read_access)
				perm |= page_perm::read;
			if (val.write_access)
				perm |= page_perm::write;
			if (val.execute_access)
				perm |= page_perm::execute;
			return perm;
		}

		static void slat_set_perm(slat_entry& entry, const page_perm perm) noexcept
		{
			ept_pte val{ .flags = entry.flags };
			val.read_access = (perm & page_perm::read) != page_perm::none;
			val.write_access = (perm & page_perm::write) != page_perm::none;
			val.execute_access = (perm & page_perm::execute) != page_perm::none;
			entry.flags = val.flags;
		}

		static bool slat_is_large(const slat_entry& entry) noexcept
		{
			const ept_pde_2mb val{ .flags = entry.flags };
			return val.large_page != 0;
		}

		static std::uint64_t slat_pfn(const slat_entry& entry) noexcept
		{
			const ept_pte val{ .flags = entry.flags };
			return val.page_frame_number;
		}

		static void slat_set_pfn(slat_entry& entry, const std::uint64_t pfn) noexcept
		{
			ept_pte val{ .flags = entry.flags };
			val.page_frame_number = pfn;
			entry.flags = val.flags;
		}

		static void slat_init_split_pte(slat_entry& pte, const slat_entry& large, const std::uint64_t idx) noexcept
		{
			const ept_pde_2mb large_entry{ .flags = large.flags };
			ept_pte pte_entry{};
			pte_entry.read_access = large_entry.read_access;
			pte_entry.write_access = large_entry.write_access;
			pte_entry.execute_access = large_entry.execute_access;
			pte_entry.memory_type = large_entry.memory_type;
			pte_entry.ignore_pat = large_entry.ignore_pat;
			pte_entry.user_mode_execute = large_entry.user_mode_execute;
			pte_entry.verify_guest_paging = large_entry.verify_guest_paging;
			pte_entry.paging_write_access = large_entry.paging_write_access;
			pte_entry.supervisor_shadow_stack = large_entry.supervisor_shadow_stack;
			pte_entry.suppress_ve = large_entry.suppress_ve;
			pte_entry.accessed = large_entry.accessed;
			pte_entry.dirty = large_entry.dirty;
			pte_entry.page_frame_number = (large_entry.page_frame_number << 9) + idx;
			pte.flags = pte_entry.flags;
		}

		static void slat_init_split_pde(slat_entry& pde, const slat_entry& large, const std::uint64_t idx) noexcept
		{
			const ept_pdpte_1gb large_entry{ .flags = large.flags };
			ept_pde_2mb pde_entry{};
			pde_entry.read_access = large_entry.read_access;
			pde_entry.write_access = large_entry.write_access;
			pde_entry.execute_access = large_entry.execute_access;
			pde_entry.memory_type = large_entry.memory_type;
			pde_entry.ignore_pat = large_entry.ignore_pat;
			pde_entry.user_mode_execute = large_entry.user_mode_execute;
			pde_entry.verify_guest_paging = large_entry.verify_guest_paging;
			pde_entry.paging_write_access = large_entry.paging_write_access;
			pde_entry.supervisor_shadow_stack = large_entry.supervisor_shadow_stack;
			pde_entry.suppress_ve = large_entry.suppress_ve;
			pde_entry.accessed = large_entry.accessed;
			pde_entry.dirty = large_entry.dirty;
			pde_entry.page_frame_number = (large_entry.page_frame_number << 9) + idx;
			pde_entry.large_page = 1;
			pde.flags = pde_entry.flags;
		}

		static void slat_set_table_pde(slat_entry& entry, const std::uint64_t child_pfn) noexcept
		{
			ept_pde tmp{};
			tmp.read_access = 1;
			tmp.write_access = 1;
			tmp.execute_access = 1;
			tmp.user_mode_execute = 1;
			tmp.page_frame_number = child_pfn;
			entry.flags = tmp.flags;
		}

		static void slat_set_table_pdpte(slat_entry& entry, const std::uint64_t child_pfn) noexcept
		{
			ept_pdpte tmp{};
			tmp.read_access = 1;
			tmp.write_access = 1;
			tmp.execute_access = 1;
			tmp.user_mode_execute = 1;
			tmp.page_frame_number = child_pfn;
			entry.flags = tmp.flags;
		}

		static void slat_init_merge_pde(slat_entry& large, const slat_entry& pte) noexcept
		{
			const ept_pte pte_entry{ .flags = pte.flags };
			ept_pde_2mb tmp{};
			tmp.read_access = pte_entry.read_access;
			tmp.write_access = pte_entry.write_access;
			tmp.execute_access = pte_entry.execute_access;
			tmp.memory_type = pte_entry.memory_type;
			tmp.ignore_pat = pte_entry.ignore_pat;
			tmp.user_mode_execute = pte_entry.user_mode_execute;
			tmp.verify_guest_paging = pte_entry.verify_guest_paging;
			tmp.paging_write_access = pte_entry.paging_write_access;
			tmp.supervisor_shadow_stack = pte_entry.supervisor_shadow_stack;
			tmp.suppress_ve = pte_entry.suppress_ve;
			tmp.page_frame_number = pte_entry.page_frame_number >> 9;
			tmp.large_page = 1;
			large.flags = tmp.flags;
		}

		static slat_violation get_slat_violation() noexcept
		{
			const vmx_exit_qualification_ept_violation qual{
				.flags = vmread(VMCS_EXIT_QUALIFICATION)
			};

			page_perm access = page_perm::none;
			if (qual.read_access)
				access |= page_perm::read;
			if (qual.write_access)
				access |= page_perm::write;
			if (qual.execute_access)
				access |= page_perm::execute;

			return {
				.gpa = vmread(VMCS_GUEST_PHYSICAL_ADDRESS),
				.access = access,
				.caused_by_translation = static_cast<bool>(qual.caused_by_translation),
			};
		}

		static bool supports_nmi_ipi() noexcept
		{
			return true;
		}
	};
}

static_assert(arch::backend_impl<vmx::backend>);
