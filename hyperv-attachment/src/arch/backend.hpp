#pragma once
#include "defs.hpp"
#include "exit_reason.hpp"
#include <guest_regs.hpp>
#include <type_traits.hpp>
#include <ia32.hpp>
#include <cstdint>

struct boot_info;

namespace arch
{
	struct ops
	{
		bool (*init)(const boot_info&) noexcept;

		guest_regs (*get_guest_regs)(std::uint64_t, std::uint64_t) noexcept;
		void (*set_guest_regs)(std::uint64_t, std::uint64_t, const guest_regs&) noexcept;
		cr3 (*guest_cr3)() noexcept;
		std::uint64_t (*rip)() noexcept;
		void (*set_rip)(std::uint64_t) noexcept;
		void (*advance_rip)() noexcept;
		exit_reason (*get_exit_reason)() noexcept;

		bool (*slat_is_present)(const slat_entry&) noexcept;
		page_perm (*slat_perm)(const slat_entry&) noexcept;
		void (*slat_set_perm)(slat_entry&, page_perm) noexcept;
		bool (*slat_is_large)(const slat_entry&) noexcept;
		std::uint64_t (*slat_pfn)(const slat_entry&) noexcept;
		void (*slat_set_pfn)(slat_entry&, std::uint64_t) noexcept;
		void (*slat_init_split_pte)(slat_entry&, const slat_entry&, std::uint64_t) noexcept;
		void (*slat_init_split_pde)(slat_entry&, const slat_entry&, std::uint64_t) noexcept;
		void (*slat_set_table_pde)(slat_entry&, std::uint64_t) noexcept;
		void (*slat_set_table_pdpte)(slat_entry&, std::uint64_t) noexcept;
		void (*slat_init_merge_pde)(slat_entry&, const slat_entry&) noexcept;
		cr3 (*slat_cr3)() noexcept;
		void (*set_slat_cr3)(cr3) noexcept;
		void (*flush_slat_cache)() noexcept;
		slat_violation (*get_slat_violation)() noexcept;

		bool (*supports_nmi_ipi)() noexcept;
	};

	template <typename T>
	concept backend_impl = requires(const boot_info& bi,
		slat_entry entry, std::uint64_t value, page_perm perm, cr3 cr3_value) {
		{ T::init(bi) } -> cstd::same_as<bool>;
		{ T::get_guest_regs(std::uint64_t{}, std::uint64_t{}) } -> cstd::same_as<guest_regs>;
		{ T::set_guest_regs(std::uint64_t{}, std::uint64_t{}, guest_regs{}) } -> cstd::same_as<void>;
		{ T::guest_cr3() } -> cstd::same_as<cr3>;
		{ T::rip() } -> cstd::same_as<std::uint64_t>;
		{ T::set_rip(value) } -> cstd::same_as<void>;
		{ T::advance_rip() } -> cstd::same_as<void>;
		{ T::get_exit_reason() } -> cstd::same_as<exit_reason>;
		{ T::slat_is_present(entry) } -> cstd::same_as<bool>;
		{ T::slat_perm(entry) } -> cstd::same_as<page_perm>;
		{ T::slat_set_perm(entry, perm) } -> cstd::same_as<void>;
		{ T::slat_is_large(entry) } -> cstd::same_as<bool>;
		{ T::slat_pfn(entry) } -> cstd::same_as<std::uint64_t>;
		{ T::slat_set_pfn(entry, value) } -> cstd::same_as<void>;
		{ T::slat_init_split_pte(entry, entry, value) } -> cstd::same_as<void>;
		{ T::slat_init_split_pde(entry, entry, value) } -> cstd::same_as<void>;
		{ T::slat_set_table_pde(entry, value) } -> cstd::same_as<void>;
		{ T::slat_set_table_pdpte(entry, value) } -> cstd::same_as<void>;
		{ T::slat_init_merge_pde(entry, entry) } -> cstd::same_as<void>;
		{ T::slat_cr3() } -> cstd::same_as<cr3>;
		{ T::set_slat_cr3(cr3_value) } -> cstd::same_as<void>;
		{ T::flush_slat_cache() } -> cstd::same_as<void>;
		{ T::get_slat_violation() } -> cstd::same_as<slat_violation>;
		{ T::supports_nmi_ipi() } -> cstd::same_as<bool>;
	};

	bool init(const boot_info& bi) noexcept;
	const ops& current() noexcept;
}
