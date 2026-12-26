#include "violation.hpp"
#include "../cr3/cr3.hpp"
#include "../hook/info.hpp"
#include "../hook/page_split.hpp"
#include "../../../arch/backend.hpp"
#include <mutex.hpp>

bool slat::violation::handle() noexcept
{
	const auto& backend = arch::current();
	const auto violation = backend.get_slat_violation();

	if (!violation.caused_by_translation)
		return false;

	if ((violation.access & page_perm::execute) == page_perm::none)
		return false;

	const auto page_gpa = violation.gpa & ~page_mask;

	if (backend.slat_cr3().flags != cr3::hyperv.flags)
	{
		hook::handle_page_split(page_gpa);

		backend.set_slat_cr3(cr3::hyperv);
		backend.flush_slat_cache();
		return true;
	}

	cstd::shared_lock guard(hook::mtx);

	for (const auto& hook : hook::list)
	{
		if ((hook.gpa & ~page_mask) != page_gpa)
			continue;

		backend.set_slat_cr3(cr3::shadow);
		backend.flush_slat_cache();
		return true;
	}

	return false;
}
