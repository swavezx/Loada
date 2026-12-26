#include "cache.hpp"
#include "../../vcpu/vcpu.hpp"
#include "../../../arch/backend.hpp"
#include "../../intr/nmi.hpp"

#include <atomic.hpp>

namespace
{
	cstd::atomic<std::uint64_t> global_flush_seq{ 0 };
}

void slat::cache::handle() noexcept
{
	const auto target = global_flush_seq.load(cstd::memory_order::acquire);
	auto& cpu = vcpu::curr();

	if (cpu.flush_needed.exchange(false) || cpu.flush_seq.load(cstd::memory_order::relaxed) != target)
	{
		cpu.flush_seq.store(target, cstd::memory_order::relaxed);
		arch::current().flush_slat_cache();
	}
}

void slat::cache::flush_all() noexcept
{
	const auto seq = global_flush_seq.fetch_add(1, cstd::memory_order::acq_rel) + 1;

	auto& self = vcpu::curr();
	self.flush_needed.store(false, cstd::memory_order::relaxed);
	self.flush_seq.store(seq, cstd::memory_order::relaxed);

	arch::current().flush_slat_cache();

	vcpu::foreach_but_self([](vcpu& cpu, std::size_t)
	{
		cpu.flush_needed.store(true);
	});

	intr::nmi::send_all_but_self();
}
