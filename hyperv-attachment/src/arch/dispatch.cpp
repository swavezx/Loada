#include "backend.hpp"
#include "vmx/backend.hpp"
#include "svm/backend.hpp"
#include <cpu_vendor.hpp>

namespace
{
	template <class Impl>
	[[nodiscard]] constexpr arch::ops make_ops() noexcept
	{
		return arch::ops{
			.init = &Impl::init,
			.get_guest_regs = &Impl::get_guest_regs,
			.set_guest_regs = &Impl::set_guest_regs,
			.guest_cr3 = &Impl::guest_cr3,
			.rip = &Impl::rip,
			.set_rip = &Impl::set_rip,
			.advance_rip = &Impl::advance_rip,
			.get_exit_reason = &Impl::get_exit_reason,
			.slat_is_present = &Impl::slat_is_present,
			.slat_perm = &Impl::slat_perm,
			.slat_set_perm = &Impl::slat_set_perm,
			.slat_is_large = &Impl::slat_is_large,
			.slat_pfn = &Impl::slat_pfn,
			.slat_set_pfn = &Impl::slat_set_pfn,
			.slat_init_split_pte = &Impl::slat_init_split_pte,
			.slat_init_split_pde = &Impl::slat_init_split_pde,
			.slat_set_table_pde = &Impl::slat_set_table_pde,
			.slat_set_table_pdpte = &Impl::slat_set_table_pdpte,
			.slat_init_merge_pde = &Impl::slat_init_merge_pde,
			.slat_cr3 = &Impl::slat_cr3,
			.set_slat_cr3 = &Impl::set_slat_cr3,
			.flush_slat_cache = &Impl::flush_slat_cache,
			.get_slat_violation = &Impl::get_slat_violation,
			.supports_nmi_ipi = &Impl::supports_nmi_ipi,
		};
	}

	constexpr arch::ops vmx_ops = make_ops<vmx::backend>();
	constexpr arch::ops svm_ops = make_ops<svm::backend>();

	const arch::ops* active_backend = nullptr;
}

bool arch::init(const boot_info& bi) noexcept
{
	const ops* selected = nullptr;

	switch (detect_cpu_vendor())
	{
	case cpu_vendor::intel:
		selected = &vmx_ops;
		break;
	case cpu_vendor::amd:
		selected = &svm_ops;
		break;
	default:
		return false;
	}

	if (!selected->init(bi))
		return false;

	active_backend = selected;
	return true;
}

const arch::ops& arch::current() noexcept
{
	return *active_backend;
}
