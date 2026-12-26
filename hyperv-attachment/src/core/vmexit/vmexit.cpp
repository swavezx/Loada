#include "vmexit.hpp"
#include "hypercall/hypercall.hpp"
#include "first/first.hpp"
#include "../../arch/backend.hpp"
#include "../slat/hook/cache.hpp"
#include "../slat/violation/violation.hpp"
#include "../intr/nmi.hpp"
#include <boot_info.hpp>

using handler_fn = std::uint64_t(*)(std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t);

namespace
{
	handler_fn orig_handler = nullptr;

	bool handle_vmexit(guest_regs& regs) noexcept
	{
		switch (arch::current().get_exit_reason())
		{
		case exit_reason::cpuid:
			return hc::handle(regs);
		case exit_reason::slat_violation:
			return slat::violation::handle();
		case exit_reason::nmi:
			intr::nmi::process();
			break;
		default:
			break;
		}

		return false;
	}
}

void vmexit::init(const boot_info& bi)
{
	orig_handler = reinterpret_cast<handler_fn>(bi.orig_vmexit_handler);
}

std::uint64_t vmexit::detour(const std::uint64_t a1, const std::uint64_t a2,
                              const std::uint64_t a3, const std::uint64_t a4)
{
	first::handle();
	first::handle_non_bsp();

	const auto& backend = arch::current();
	guest_regs regs = backend.get_guest_regs(a1, a2);

	const auto ret = orig_handler(a1, a2, a3, a4);

	if (handle_vmexit(regs))
		backend.set_guest_regs(a1, a2, regs);

	slat::cache::handle();

	return ret;
}
