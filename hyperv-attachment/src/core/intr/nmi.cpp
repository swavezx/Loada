#include "nmi.hpp"
#include "idt.hpp"
#include "../../arch/backend.hpp"
#include "../slat/hook/cache.hpp"
#include <apic.h>

namespace
{
	apic::controller* apic_inst = nullptr;
}

void intr::nmi::init() noexcept
{
	if (!arch::current().supports_nmi_ipi())
		return;

	apic_inst = apic::controller::create_instance();
	idt::hook_nmi();
}

void intr::nmi::process() noexcept
{
	slat::cache::handle();
}

void intr::nmi::send_all_but_self() noexcept
{
	if (!arch::current().supports_nmi_ipi())
		return;

	if (apic_inst)
		apic_inst->send_nmi(apic::icr_destination_shorthand::all_but_self);
}
