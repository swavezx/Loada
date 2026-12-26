#include "splash.hpp"
#include "splash_data.hpp"

#include <cstddef>
#include <cstdint>

extern "C" {
#include <Uefi.h>
#include <Guid/Acpi.h>
#include <IndustryStandard/Acpi.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/AcpiTable.h>
#include <Protocol/GraphicsOutput.h>
}

namespace
{
#pragma pack(push, 1)
	struct bmp_file_header
	{
		UINT16 type;
		UINT32 size;
		UINT16 reserved1;
		UINT16 reserved2;
		UINT32 off_bits;
	};

	struct bmp_info_header
	{
		UINT32 size;
		INT32 width;
		INT32 height;
		UINT16 planes;
		UINT16 bit_count;
		UINT32 compression;
		UINT32 size_image;
		INT32 x_pels_per_meter;
		INT32 y_pels_per_meter;
		UINT32 clr_used;
		UINT32 clr_important;
	};
#pragma pack(pop)

	struct parsed_bmp
	{
		UINTN width;
		UINTN height;
		UINT32 row_stride;
		bool top_down;
		const std::uint8_t* pixels;
	};

	[[nodiscard]] bool parse_bmp(parsed_bmp& out) noexcept
	{
		if (splash::bmp_size < sizeof(bmp_file_header) + sizeof(bmp_info_header))
			return false;

		const auto* fh = reinterpret_cast<const bmp_file_header*>(splash::bmp_data);
		const auto* ih = reinterpret_cast<const bmp_info_header*>(splash::bmp_data + sizeof(bmp_file_header));

		if (fh->type != 0x4D42 || ih->size < sizeof(bmp_info_header))
			return false;

		if (ih->planes != 1 || ih->bit_count != 24 || ih->compression != 0)
			return false;

		if (ih->width <= 0 || ih->height == 0)
			return false;

		const bool top_down = ih->height < 0;
		const UINTN width = static_cast<UINTN>(ih->width);
		const UINTN height = static_cast<UINTN>(top_down ? -ih->height : ih->height);
		const UINT32 row_stride = static_cast<UINT32>(((width * 3u) + 3u) & ~3u);

		if (fh->off_bits > splash::bmp_size)
			return false;

		if (static_cast<std::size_t>(row_stride) * height > splash::bmp_size - fh->off_bits)
			return false;

		out.width = width;
		out.height = height;
		out.row_stride = row_stride;
		out.top_down = top_down;
		out.pixels = splash::bmp_data + fh->off_bits;

		return true;
	}

	[[nodiscard]] bool guids_equal(const EFI_GUID& a, const EFI_GUID& b) noexcept
	{
		if (a.Data1 != b.Data1 || a.Data2 != b.Data2 || a.Data3 != b.Data3)
			return false;

		for (std::size_t i = 0; i < 8; ++i)
		{
			if (a.Data4[i] != b.Data4[i])
				return false;
		}

		return true;
	}

	void compute_placement(const EFI_GRAPHICS_OUTPUT_PROTOCOL* const gop, const UINTN img_w, const UINTN img_h,
	                       UINTN& dest_x, UINTN& dest_y) noexcept
	{
		if (!gop || !gop->Mode || !gop->Mode->Info)
		{
			dest_x = 0;
			dest_y = 0;
			return;
		}

		const UINTN screen_w = gop->Mode->Info->HorizontalResolution;
		const UINTN screen_h = gop->Mode->Info->VerticalResolution;

		dest_x = (screen_w > img_w) ? (screen_w - img_w) / 2 : 0;
		dest_y = (screen_h > img_h) ? ((screen_h - img_h) * 2) / 5 : 0;
	}

	void draw_gop_splash(EFI_GRAPHICS_OUTPUT_PROTOCOL* const gop, const parsed_bmp& bmp,
	                     const UINTN dest_x, const UINTN dest_y) noexcept
	{
		if (!gop || !gop->Mode || !gop->Mode->Info)
			return;

		if (gST && gST->ConOut)
			gST->ConOut->EnableCursor(gST->ConOut, FALSE);

		const UINTN screen_w = gop->Mode->Info->HorizontalResolution;
		const UINTN screen_h = gop->Mode->Info->VerticalResolution;

		EFI_GRAPHICS_OUTPUT_BLT_PIXEL black{ 0, 0, 0, 0 };
		gop->Blt(gop, &black, EfiBltVideoFill, 0, 0, 0, 0, screen_w, screen_h, 0);

		const UINTN draw_w = (screen_w > bmp.width) ? bmp.width : screen_w;
		const UINTN draw_h = (screen_h > bmp.height) ? bmp.height : screen_h;

		EFI_GRAPHICS_OUTPUT_BLT_PIXEL* blt = nullptr;
		const UINTN blt_bytes = bmp.width * bmp.height * sizeof(EFI_GRAPHICS_OUTPUT_BLT_PIXEL);

		if (gBS->AllocatePool(EfiBootServicesData, blt_bytes, reinterpret_cast<void**>(&blt)) != EFI_SUCCESS || !blt)
			return;

		for (UINTN y = 0; y < bmp.height; ++y)
		{
			const UINTN src_y = bmp.top_down ? y : (bmp.height - 1 - y);
			const std::uint8_t* src_row = bmp.pixels + src_y * bmp.row_stride;
			EFI_GRAPHICS_OUTPUT_BLT_PIXEL* dst_row = blt + y * bmp.width;

			for (UINTN x = 0; x < bmp.width; ++x)
			{
				dst_row[x].Blue = src_row[x * 3 + 0];
				dst_row[x].Green = src_row[x * 3 + 1];
				dst_row[x].Red = src_row[x * 3 + 2];
				dst_row[x].Reserved = 0;
			}
		}

		gop->Blt(gop, blt, EfiBltBufferToVideo, 0, 0, dest_x, dest_y,
		         draw_w, draw_h, bmp.width * sizeof(EFI_GRAPHICS_OUTPUT_BLT_PIXEL));

		gBS->FreePool(blt);
	}

	void update_acpi_checksum(EFI_ACPI_DESCRIPTION_HEADER* const hdr) noexcept
	{
		hdr->Checksum = 0;
		UINT8 sum = 0;
		const auto* bytes = reinterpret_cast<const UINT8*>(hdr);

		for (UINT32 i = 0; i < hdr->Length; ++i)
			sum = static_cast<UINT8>(sum + bytes[i]);

		hdr->Checksum = static_cast<UINT8>(0 - sum);
	}

	[[nodiscard]] const EFI_ACPI_2_0_ROOT_SYSTEM_DESCRIPTION_POINTER* find_rsdp() noexcept
	{
		if (!gST || !gST->ConfigurationTable)
			return nullptr;

		constexpr EFI_GUID acpi20_guid = EFI_ACPI_20_TABLE_GUID;
		constexpr EFI_GUID acpi10_guid = ACPI_10_TABLE_GUID;

		const void* acpi10_rsdp = nullptr;

		for (UINTN i = 0; i < gST->NumberOfTableEntries; ++i)
		{
			const EFI_CONFIGURATION_TABLE& entry = gST->ConfigurationTable[i];

			if (guids_equal(entry.VendorGuid, acpi20_guid))
				return static_cast<const EFI_ACPI_2_0_ROOT_SYSTEM_DESCRIPTION_POINTER*>(entry.VendorTable);

			if (guids_equal(entry.VendorGuid, acpi10_guid))
				acpi10_rsdp = entry.VendorTable;
		}

		return static_cast<const EFI_ACPI_2_0_ROOT_SYSTEM_DESCRIPTION_POINTER*>(acpi10_rsdp);
	}

	[[nodiscard]] EFI_ACPI_5_0_BOOT_GRAPHICS_RESOURCE_TABLE* find_existing_bgrt() noexcept
	{
		const auto* rsdp = find_rsdp();

		if (!rsdp || rsdp->Signature != EFI_ACPI_2_0_ROOT_SYSTEM_DESCRIPTION_POINTER_SIGNATURE)
			return nullptr;

		const bool use_xsdt = (rsdp->Revision >= EFI_ACPI_2_0_ROOT_SYSTEM_DESCRIPTION_POINTER_REVISION) &&
			(rsdp->XsdtAddress != 0);

		const auto* root_hdr = use_xsdt
			? reinterpret_cast<const EFI_ACPI_DESCRIPTION_HEADER*>(static_cast<UINTN>(rsdp->XsdtAddress))
			: reinterpret_cast<const EFI_ACPI_DESCRIPTION_HEADER*>(static_cast<UINTN>(rsdp->RsdtAddress));

		if (!root_hdr || root_hdr->Length < sizeof(EFI_ACPI_DESCRIPTION_HEADER))
			return nullptr;

		const UINTN entry_size = use_xsdt ? sizeof(UINT64) : sizeof(UINT32);
		const UINTN entry_count = (root_hdr->Length - sizeof(EFI_ACPI_DESCRIPTION_HEADER)) / entry_size;
		const auto* entries = reinterpret_cast<const UINT8*>(root_hdr) + sizeof(EFI_ACPI_DESCRIPTION_HEADER);

		for (UINTN i = 0; i < entry_count; ++i)
		{
			UINT64 addr = 0;
			gBS->CopyMem(&addr, const_cast<UINT8*>(entries + i * entry_size), entry_size);

			if (addr == 0)
				continue;

			auto* hdr = reinterpret_cast<EFI_ACPI_DESCRIPTION_HEADER*>(static_cast<UINTN>(addr));

			if (hdr->Signature == EFI_ACPI_5_0_BOOT_GRAPHICS_RESOURCE_TABLE_SIGNATURE &&
			    hdr->Length >= sizeof(EFI_ACPI_5_0_BOOT_GRAPHICS_RESOURCE_TABLE))
			{
				return reinterpret_cast<EFI_ACPI_5_0_BOOT_GRAPHICS_RESOURCE_TABLE*>(hdr);
			}
		}

		return nullptr;
	}

	void populate_bgrt_fields(EFI_ACPI_5_0_BOOT_GRAPHICS_RESOURCE_TABLE* const bgrt,
	                          const EFI_PHYSICAL_ADDRESS bmp_phys, const UINTN dest_x, const UINTN dest_y) noexcept
	{
		bgrt->Version = EFI_ACPI_5_0_BGRT_VERSION;
		bgrt->Status = EFI_ACPI_5_0_BGRT_STATUS_VALID;
		bgrt->ImageType = EFI_ACPI_5_0_BGRT_IMAGE_TYPE_BMP;
		bgrt->ImageAddress = static_cast<UINT64>(bmp_phys);
		bgrt->ImageOffsetX = static_cast<UINT32>(dest_x);
		bgrt->ImageOffsetY = static_cast<UINT32>(dest_y);
		update_acpi_checksum(&bgrt->Header);
	}

	void install_or_patch_bgrt(const UINTN dest_x, const UINTN dest_y) noexcept
	{
		const UINTN pages = (splash::bmp_size + 0xFFF) / 0x1000;
		EFI_PHYSICAL_ADDRESS bmp_phys = 0;

		if (gBS->AllocatePages(AllocateAnyPages, EfiACPIReclaimMemory, pages, &bmp_phys) != EFI_SUCCESS)
			return;

		gBS->CopyMem(reinterpret_cast<void*>(static_cast<UINTN>(bmp_phys)),
		             const_cast<std::uint8_t*>(splash::bmp_data), splash::bmp_size);

		if (auto* existing = find_existing_bgrt())
		{
			populate_bgrt_fields(existing, bmp_phys, dest_x, dest_y);
			return;
		}

		constexpr EFI_GUID acpi_table_guid = EFI_ACPI_TABLE_PROTOCOL_GUID;
		EFI_ACPI_TABLE_PROTOCOL* acpi_table = nullptr;

		if (gBS->LocateProtocol(const_cast<EFI_GUID*>(&acpi_table_guid), nullptr,
		                        reinterpret_cast<void**>(&acpi_table)) != EFI_SUCCESS || !acpi_table)
		{
			gBS->FreePages(bmp_phys, pages);
			return;
		}

		EFI_ACPI_5_0_BOOT_GRAPHICS_RESOURCE_TABLE bgrt{};
		bgrt.Header.Signature = EFI_ACPI_5_0_BOOT_GRAPHICS_RESOURCE_TABLE_SIGNATURE;
		bgrt.Header.Length = sizeof(EFI_ACPI_5_0_BOOT_GRAPHICS_RESOURCE_TABLE);
		bgrt.Header.Revision = EFI_ACPI_5_0_BOOT_GRAPHICS_RESOURCE_TABLE_REVISION;
		constexpr UINT8 oem_id[6] = { 'C', 'R', 'Y', 'T', 'H', 'O' };
		gBS->CopyMem(bgrt.Header.OemId, const_cast<UINT8*>(oem_id), sizeof(oem_id));
		bgrt.Header.OemTableId = 0x524544414F4C4243ULL;
		bgrt.Header.OemRevision = 1;
		bgrt.Header.CreatorId = 0x48545952;
		bgrt.Header.CreatorRevision = 1;

		populate_bgrt_fields(&bgrt, bmp_phys, dest_x, dest_y);

		UINTN table_key = 0;
		if (acpi_table->InstallAcpiTable(acpi_table, &bgrt, sizeof(bgrt), &table_key) != EFI_SUCCESS)
			gBS->FreePages(bmp_phys, pages);
	}
}

void splash::apply() noexcept
{
	parsed_bmp bmp{};

	if (!parse_bmp(bmp))
		return;

	constexpr EFI_GUID gop_guid = EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID;
	EFI_GRAPHICS_OUTPUT_PROTOCOL* gop = nullptr;
	gBS->LocateProtocol(const_cast<EFI_GUID*>(&gop_guid), nullptr, reinterpret_cast<void**>(&gop));

	UINTN dest_x = 0;
	UINTN dest_y = 0;
	compute_placement(gop, bmp.width, bmp.height, dest_x, dest_y);

	draw_gop_splash(gop, bmp, dest_x, dest_y);
	install_or_patch_bgrt(dest_x, dest_y);
}
